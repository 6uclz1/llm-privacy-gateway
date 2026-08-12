# Server architecture

For an interactive Japanese overview intended for new contributors, open
[`architecture.html`](architecture.html) in a browser.

The server profile separates the public edge, provider proxy, privacy inference, and local
agent configuration. The separation is deliberate: the 2.7 GB model does not fit a Worker,
and neither model weights nor provider keys belong at the public edge.

```mermaid
flowchart TD
    Client["Codex / Claude Code"] -->|"TLS + bearer token"| Edge["Cloudflare Worker"]
    Edge -->|"Access + origin token"| Tunnel["Cloudflare Access + Tunnel"]
    Tunnel --> API["Gateway API"]
    API -->|"batched text spans"| Inference["OPF inference service"]
    API -->|"sanitized request / SSE"| Provider["OpenAI / Anthropic"]
```

## Responsibilities and trust boundaries

| Layer | Owns | Must not own |
|---|---|---|
| Local client | Agent configuration and the per-device Edge token | Provider keys or OPF weights |
| Cloudflare Worker | TLS endpoint, token fingerprint authentication, permissive rate limiting, route allowlist, streaming relay | Provider keys, policy evaluation, request logs containing bodies |
| Cloudflare Access/Tunnel | Machine-to-machine protection and a private route to the API | Privacy decisions or provider credentials |
| Gateway API | JSON extraction, privacy policy, pseudonymization, provider credentials, upstream streaming, metadata-only audit | Public Internet listener or model weights |
| Inference service | OPF loading and typed span detection | Provider credentials, policy, public routes, audit logs |

Cloudflare terminates TLS, so plaintext request bodies are visible to Cloudflare infrastructure while
they traverse the Worker. Use the local profile when the requirement is that prompt plaintext must
never leave the machine before filtering. The server profile protects data before it reaches the LLM
provider, not before it reaches Cloudflare.

## Request flow and failure behavior

1. The client sends an OpenAI-compatible or Anthropic-compatible request to the Worker.
2. The Worker hashes the bearer token and compares it to configured SHA-256 fingerprints. It never
   forwards the client token.
3. The Worker applies a per-token Cloudflare rate limiter, restricts paths, strips spoofable headers,
   and streams the request to the Access-protected Tunnel origin.
4. The API verifies an independent `X-Privacy-Origin-Token`, extracts textual JSON fields, and sends
   one batch to the inference service.
5. The inference service returns typed spans. It does not redact and does not contact LLM providers.
6. The API applies `audit`, `deny`, or `redact`. A detector error fails closed with HTTP 503.
7. Only an allowed or sanitized request reaches the provider. SSE bytes stream back without buffering.

The Worker rate limiter is intentionally a first-line abuse control and is permissive/eventually
consistent. Use Cloudflare WAF rules or an external quota service when exact global accounting is
required.

## Deployment

### 1. Start the private origin

Copy and edit the server environment file:

```bash
cd deploy/server
cp .env.server.example .env.server
docker compose build
docker compose --profile model-init run --rm model-init
docker compose up -d
```

Create a dashboard-managed Cloudflare Tunnel and route an origin-only hostname such as
`privacy-origin.example.com` to `http://api:8080`. Put this hostname behind a Cloudflare Access
self-hosted application with a Service Auth policy. Store its tunnel token in `TUNNEL_TOKEN`.

The one-shot `model-init` profile downloads the model through the egress network and exits. The
`backend` Docker network is internal. Only `api` and `inference` share it. The running inference
service is never published and has no egress network.

For a strictly offline inference container, pre-populate the `opf-model` volume or mount a read-only
checkpoint and set `INFERENCE_CHECKPOINT`.

### 2. Configure Cloudflare Access

Create a Service Token for the Edge Worker and add it to the origin application's Service Auth
policy. Store the ID and secret as Worker secrets:

```bash
cd cloudflare/worker
npx wrangler secret put CF_ACCESS_CLIENT_ID
npx wrangler secret put CF_ACCESS_CLIENT_SECRET
```

Also store the API origin token. Its value must equal `PRIVACY_ORIGIN_TOKEN` in `.env.server`:

```bash
npx wrangler secret put ORIGIN_TOKEN
```

### 3. Configure client authentication and deploy the Worker

Generate a random client token, but store only its SHA-256 fingerprint at the Edge:

```bash
CLIENT_TOKEN="$(openssl rand -hex 32)"
printf %s "$CLIENT_TOKEN" | sha256sum
npx wrangler secret put CLIENT_TOKEN_SHA256
```

Comma-separated fingerprints support overlap during rotation. Keep the plaintext client token in
the local password manager or environment only. Edit `ORIGIN_URL` and the rate-limit namespace in
`wrangler.jsonc`, then deploy:

```bash
npm ci
npm test
npm run check
npm run deploy
```

Attach a custom hostname such as `privacy.example.com` to the Worker. Do not attach the API container
or inference service directly to a public port.

### 4. Configure agents

```bash
export PRIVACY_GATEWAY_TOKEN="$CLIENT_TOKEN"
uv run privacy-gateway config codex --base-url https://privacy.example.com
uv run privacy-gateway config claude --base-url https://privacy.example.com
uv run privacy-gateway config claude-hooks --base-url https://privacy.example.com
```

The Codex and Claude configurations continue using a single bearer token. Cloudflare Access service
credentials remain only in Worker secrets.

## Operations

- Rotate client tokens by adding a second fingerprint, updating clients, then removing the first.
- Rotate the Access service token and origin token independently from client tokens.
- Back up only metadata audit logs; never add request or detected text to logs.
- Alert on Edge 401/429/502, API 401/503, inference readiness failures, and provider 429/5xx.
- Pin the `cloudflared` image digest in production after validating the chosen release.
- Scale the inference service vertically first. Multiple replicas need enough RAM for one complete
  model copy each and a load balancer on the private network.
