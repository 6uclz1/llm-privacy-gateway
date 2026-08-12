import { describe, expect, it, vi } from "vitest";

import { type Env, handleRequest, sha256Hex } from "../src/index";

async function environment(overrides: Partial<Env> = {}): Promise<Env> {
  return {
    ORIGIN_URL: "https://privacy-origin.example.com",
    CLIENT_TOKEN_SHA256: await sha256Hex("client-secret"),
    ORIGIN_TOKEN: "origin-secret",
    ...overrides,
  };
}

describe("edge worker", () => {
  it("serves an edge-only health check without credentials", async () => {
    const response = await handleRequest(
      new Request("https://gateway.example.com/health"),
      await environment(),
    );
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "ok", service: "edge" });
  });

  it("rejects an invalid client token before contacting the origin", async () => {
    const fetcher = vi.fn();
    const response = await handleRequest(
      new Request("https://gateway.example.com/openai/v1/responses", {
        method: "POST",
        headers: { authorization: "Bearer wrong" },
        body: "{}",
      }),
      await environment(),
      fetcher,
    );
    expect(response.status).toBe(401);
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("fails explicitly when required secrets are absent", async () => {
    const response = await handleRequest(
      new Request("https://gateway.example.com/scan", {
        method: "POST",
        headers: { authorization: "Bearer client-secret" },
        body: "{}",
      }),
      await environment({ ORIGIN_TOKEN: "" }),
    );
    expect(response.status).toBe(500);
    expect(await response.text()).toContain("edge_misconfigured");
  });

  it("strips client credentials and streams the origin response", async () => {
    let forwarded: Request | undefined;
    const fetcher = vi.fn(async (request: Request) => {
      forwarded = request;
      return new Response('data: {"type":"response.completed"}\n\n', {
        headers: { "content-type": "text/event-stream", "set-cookie": "secret=value" },
      });
    });
    const response = await handleRequest(
      new Request("https://gateway.example.com/openai/v1/responses", {
        method: "POST",
        headers: {
          authorization: "Bearer client-secret",
          "content-type": "application/json",
          "cf-connecting-ip": "203.0.113.10",
        },
        body: '{"input":"hello"}',
      }),
      await environment({
        CF_ACCESS_CLIENT_ID: "service.access",
        CF_ACCESS_CLIENT_SECRET: "access-secret",
      }),
      fetcher,
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("set-cookie")).toBeNull();
    expect(await response.text()).toContain("response.completed");
    expect(forwarded?.url).toBe("https://privacy-origin.example.com/openai/v1/responses");
    expect(forwarded?.headers.get("authorization")).toBeNull();
    expect(forwarded?.headers.get("cf-connecting-ip")).toBeNull();
    expect(forwarded?.headers.get("x-privacy-origin-token")).toBe("origin-secret");
    expect(forwarded?.headers.get("cf-access-client-id")).toBe("service.access");
    expect(await forwarded?.text()).toBe('{"input":"hello"}');
  });

  it("enforces the optional edge rate limiter", async () => {
    const fetcher = vi.fn();
    const response = await handleRequest(
      new Request("https://gateway.example.com/scan", {
        method: "POST",
        headers: { authorization: "Bearer client-secret", "content-length": "2" },
        body: "{}",
      }),
      await environment({ RATE_LIMITER: { limit: async () => ({ success: false }) } }),
      fetcher,
    );
    expect(response.status).toBe(429);
    expect(fetcher).not.toHaveBeenCalled();
  });
});
