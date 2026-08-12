interface RateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  ORIGIN_URL: string;
  MAX_REQUEST_BYTES?: string;
  CLIENT_TOKEN_SHA256: string;
  ORIGIN_TOKEN: string;
  CF_ACCESS_CLIENT_ID?: string;
  CF_ACCESS_CLIENT_SECRET?: string;
  RATE_LIMITER?: RateLimiter;
}

type Fetcher = (request: Request) => Promise<Response>;

const REQUEST_HEADER_BLOCKLIST = new Set([
  "authorization",
  "x-api-key",
  "x-privacy-origin-token",
  "cf-access-client-id",
  "cf-access-client-secret",
  "cf-access-jwt-assertion",
  "cf-connecting-ip",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-real-ip",
]);

const RESPONSE_HEADER_BLOCKLIST = new Set([
  "set-cookie",
  "transfer-encoding",
  "connection",
]);

const ALLOWED_PREFIXES = ["/openai/v1/", "/anthropic/v1/"];
const ALLOWED_EXACT_PATHS = new Set(["/scan", "/ready"]);

function jsonError(status: number, code: string, message: string): Response {
  return Response.json(
    { error: { type: code, message } },
    { status, headers: { "cache-control": "no-store" } },
  );
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function fixedTimeEqual(left: string, right: string): boolean {
  if (left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

async function authenticate(request: Request, env: Env): Promise<string | null> {
  const authorization = request.headers.get("authorization") ?? "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : (request.headers.get("x-api-key") ?? "");
  if (!token) return null;
  const fingerprint = await sha256Hex(token);
  const accepted = env.CLIENT_TOKEN_SHA256.split(",")
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean)
    .some((expected) => fixedTimeEqual(fingerprint, expected));
  return accepted ? fingerprint : null;
}

function isAllowedPath(pathname: string): boolean {
  return (
    ALLOWED_EXACT_PATHS.has(pathname) ||
    ALLOWED_PREFIXES.some((prefix) => pathname.startsWith(prefix))
  );
}

function originUrl(requestUrl: URL, configuredOrigin: string): URL {
  const base = new URL(configuredOrigin);
  if (base.protocol !== "https:") {
    throw new Error("ORIGIN_URL must use HTTPS");
  }
  return new URL(`${requestUrl.pathname}${requestUrl.search}`, base);
}

export async function handleRequest(
  request: Request,
  env: Env,
  fetcher: Fetcher = (outbound) => fetch(outbound),
): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/health") {
    return Response.json(
      { status: "ok", service: "edge" },
      { headers: { "cache-control": "no-store" } },
    );
  }
  if (!isAllowedPath(url.pathname)) {
    return jsonError(404, "not_found", "Unknown privacy gateway endpoint");
  }

  if (!env.ORIGIN_URL || !env.ORIGIN_TOKEN || !env.CLIENT_TOKEN_SHA256) {
    return jsonError(500, "edge_misconfigured", "Privacy gateway edge is not configured");
  }

  const fingerprint = await authenticate(request, env);
  if (!fingerprint) {
    return jsonError(401, "invalid_token", "Invalid privacy gateway token");
  }

  if (env.RATE_LIMITER) {
    const { success } = await env.RATE_LIMITER.limit({ key: fingerprint.slice(0, 32) });
    if (!success) {
      return jsonError(429, "rate_limited", "Privacy gateway rate limit exceeded");
    }
  }

  const maximum = Number(env.MAX_REQUEST_BYTES ?? "20971520");
  if (!Number.isFinite(maximum) || maximum <= 0) {
    return jsonError(500, "edge_misconfigured", "MAX_REQUEST_BYTES is invalid");
  }
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > maximum) {
    return jsonError(413, "request_too_large", "Request exceeds privacy scan limit");
  }

  const hasAccessId = Boolean(env.CF_ACCESS_CLIENT_ID);
  const hasAccessSecret = Boolean(env.CF_ACCESS_CLIENT_SECRET);
  if (hasAccessId !== hasAccessSecret) {
    return jsonError(500, "edge_misconfigured", "Cloudflare Access credentials are incomplete");
  }

  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (!REQUEST_HEADER_BLOCKLIST.has(name.toLowerCase())) headers.set(name, value);
  }
  headers.set("x-privacy-origin-token", env.ORIGIN_TOKEN);
  headers.set("x-privacy-request-id", request.headers.get("x-privacy-request-id") ?? crypto.randomUUID());
  if (env.CF_ACCESS_CLIENT_ID && env.CF_ACCESS_CLIENT_SECRET) {
    headers.set("cf-access-client-id", env.CF_ACCESS_CLIENT_ID);
    headers.set("cf-access-client-secret", env.CF_ACCESS_CLIENT_SECRET);
  }

  let target: URL;
  try {
    target = originUrl(url, env.ORIGIN_URL);
  } catch {
    return jsonError(500, "edge_misconfigured", "Privacy gateway origin is invalid");
  }

  let upstream: Response;
  try {
    const forwarded = new Request(target, request);
    upstream = await fetcher(new Request(forwarded, { headers, redirect: "manual" }));
  } catch {
    return jsonError(502, "origin_unavailable", "Privacy gateway origin is unavailable");
  }

  const responseHeaders = new Headers();
  for (const [name, value] of upstream.headers) {
    if (!RESPONSE_HEADER_BLOCKLIST.has(name.toLowerCase())) responseHeaders.set(name, value);
  }
  responseHeaders.set("cache-control", "no-store");
  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers: responseHeaders,
  });
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
