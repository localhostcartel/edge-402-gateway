# edge-402-gateway

[![CI](https://github.com/localhostcartel/edge-402-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/localhostcartel/edge-402-gateway/actions/workflows/ci.yml)

**Live Gateway:** `https://gateway.apexsubnet.uk`

A lightweight, sub-millisecond **HTTP `402 Payment Required`** machine-payable edge gateway built on **Cloudflare Workers**, **Web Crypto API (`HMAC-SHA256`)**, and **Workers KV**.

`edge-402-gateway` sits in front of protected routes, passes human browser traffic seamlessly, challenges automated scrapers and AI agents with standardized machine-readable `402` payment challenges, and unlocks origin access once a cryptographically signed micropayment receipt is presented.

---

## Architecture & Request Flow

```mermaid
flowchart TD
    A["Incoming HTTP Request"] --> B{"Route Check"}
    B -->|"GET /health"| C["200 OK Health JSON"]
    B -->|"POST /v1/demo/mint"| D["Sign Demo Receipt (HMAC-SHA256)"]
    B -->|"Other Path"| E["Traffic Classifier Middleware"]

    E -->|"Unprotected Path"| F["Origin Handler (ALLOW_PUBLIC)"]
    E -->|"Human Browser"| G["Origin Handler (ALLOW_HUMAN)"]
    E -->|"Automated / AI Bot (No Receipt)"| H["402 Payment Required + Nonce Challenge"]
    E -->|"X-Payment-Receipt Present"| I["Web Crypto HMAC-SHA256 Verifier"]

    I -->|"Invalid / Malformed"| J["401 REJECT_INVALID_TOKEN"]
    I -->|"Expired"| K["401 REJECT_EXPIRED_TOKEN"]
    I -->|"Scope / Price Mismatch"| L["403 REJECT_SCOPE_MISMATCH"]
    I -->|"Valid Signature & Claims"| M{"KV Nonce Replay Check"}

    M -->|"Spent Nonce (single-use)"| N["401 REJECT_REPLAY"]
    M -->|"Fresh Nonce / Metered"| O{"KV Rate Limiter"}

    O -->|"Quota Exhausted"| P["429 RATE_LIMITED + Retry-After"]
    O -->|"Quota Available"| Q["Origin Handler (ALLOW_PAID + Telemetry Headers)"]
```

## Key Engineering Highlights

- **Zero-Dependency Cryptography (`<1ms` Edge Verification):** Receipt tokens (`<base64url(claims)>.<base64url(hmac-sha256)>`) are signed and verified using native `crypto.subtle` (`HMAC-SHA256`), verifying cryptographic integrity *before* parsing JSON claims.
- **Price-Floor & Scope Enforcement:** Tokens are bound to route scopes (`/v1/data/sample` or `/v1/data/*`) and paid USD micro-unit amounts (`amt`), blocking cross-route price downgrade attacks.
- **KV Replay Protection & Metered Quotas:** Supports both `single-use` (nonce burn via `nonce:<jti>` with Cloudflare KV's 60s minimum TTL floor) and `metered` fixed-window rate limiting (`rl:<client>:<bucket>`).
- **100% Cloudflare Workers Free Tier Compatible:** Zero Durable Objects, zero external runtime dependencies, ~8.6 KiB gzipped bundle, designed for `<10ms` CPU budget and `100k req/day`.
- **Dual Origin Modes:** Runs standalone with deterministic JSON demo feeds (`ORIGIN_MODE="mock"`) or forwards verified requests to a configurable `UPSTREAM_ORIGIN` (`ORIGIN_MODE="proxy"`) while stripping `X-Payment-Receipt` and optionally injecting `X-Origin-Auth`.

---

## Project Layout

```text
src/
├── config/       # Protocol headers, KV prefixes, bot signatures, env loader
├── crypto/       # Base64url + Web Crypto HMAC-SHA256 signer & verifier
├── handlers/     # 402 challenge generator, POST /v1/demo/mint, origin proxy/mock
├── middleware/   # Traffic classifier + KV replay & fixed-window rate limiter
├── types/        # Strict TypeScript interfaces for Env, claims, & telemetry
└── index.ts      # Worker fetch entrypoint
test/
└── gateway.spec.ts  # Miniflare / @cloudflare/vitest-pool-workers integration suite
```

---

## Local Development & Quickstart

### 1. Install & Configure Secrets

```bash
npm install
cp .dev.vars.example .dev.vars
```

Generate a 256-bit HMAC secret and set `GATEWAY_HMAC_SECRET` in `.dev.vars`:

```bash
openssl rand -hex 32
```

### 2. Run Tests & Local Worker

```bash
npm run check   # Runs tsc --noEmit and Vitest Workers test suite
npm run dev     # Starts local Wrangler dev server (default: http://127.0.0.1:8787)
```

---

## Live `curl` Demo Walkthrough

Test directly against the live Cloudflare Workers deployment at `https://gateway.apexsubnet.uk` (or substitute `http://127.0.0.1:8787` when running `npm run dev` locally):

```bash
export GATEWAY_URL="https://gateway.apexsubnet.uk"
```

### 1. Health Check
```bash
curl -s "$GATEWAY_URL/health" | jq
```

### 2. Automated Request Triggers `402 Payment Required`
```bash
curl -i "$GATEWAY_URL/v1/data/sample"
```
Response includes `402 Payment Required`, `X-Edge-Decision: CHALLENGE_402`, `X-Challenge-Nonce`, `X-Payment-Amount-Micros`, and JSON minting instructions.

### 3. Simulate Payment & Mint a Short-Lived Receipt
```bash
RECEIPT=$(curl -s -X POST "$GATEWAY_URL/v1/demo/mint" \
  -H "Content-Type: application/json" \
  -d '{"path":"/v1/data/sample","clientLabel":"reviewer-curl"}' \
  | node -e "const d = JSON.parse(require('fs').readFileSync(0,'utf8')); console.log(d.receipt);")
```

### 4. Unlock Protected Origin Access
```bash
curl -i -H "X-Payment-Receipt: $RECEIPT" "$GATEWAY_URL/v1/data/sample"
```
Response returns `200 OK` with edge telemetry headers:
- `X-Edge-Decision: ALLOW_PAID`
- `X-Traffic-Class: paid_agent`
- `X-Verify-Latency-Ms: <ms>`
- `X-Quota-Remaining: <remaining>`

### 5. Replay Same Single-Use Receipt (`401 REJECT_REPLAY`)
```bash
curl -i -H "X-Payment-Receipt: $RECEIPT" "$GATEWAY_URL/v1/data/sample"
```

### 6. Human Browser Pass-Through
```bash
curl -i "$GATEWAY_URL/v1/data/sample" \
  -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/133.0.0.0 Safari/537.36" \
  -H "Accept: text/html,application/xhtml+xml" \
  -H "Accept-Language: en-US,en;q=0.9" \
  -H "Sec-Fetch-Mode: navigate"
```

---

## Deploying to Cloudflare Workers (`gateway.apexsubnet.uk`)

1. Create KV namespaces and update `wrangler.toml`:
   ```bash
   npx wrangler kv namespace create GATEWAY_KV --env production
   npx wrangler kv namespace create GATEWAY_KV
   npx wrangler kv namespace create GATEWAY_KV --preview
   ```
2. Provision production secrets (never commit secrets to `wrangler.toml`):
   ```bash
   npx wrangler secret put GATEWAY_HMAC_SECRET --env production
   ```
3. Deploy:
   ```bash
   npm run deploy:prod
   ```

---

## Observability Headers

| Header | Description |
| :--- | :--- |
| `X-Edge-Decision` | `ALLOW_HUMAN`, `ALLOW_PUBLIC`, `ALLOW_PAID`, `CHALLENGE_402`, `REJECT_INVALID_TOKEN`, `REJECT_EXPIRED_TOKEN`, `REJECT_SCOPE_MISMATCH`, `REJECT_REPLAY`, `RATE_LIMITED`, `DEMO_MINT`, `ORIGIN_ERROR` |
| `X-Traffic-Class` | `human`, `automated`, or `paid_agent` |
| `X-Verify-Latency-Ms` | Stateless Web Crypto signature + claim verification time in milliseconds |
| `X-Quota-Remaining` | Remaining requests in the current KV fixed window |
| `X-Payment-Required` | Challenge scheme, micro-USD price, nonce, and expiration |

---

## Security & License

- **Security Policy:** See [SECURITY.md](./SECURITY.md) for the cryptographic model, KV consistency trade-offs, secret hygiene, and vulnerability reporting. Note: set `ALLOW_DEMO_MINT = "false"` when protecting commercial origins.
- **License:** Released under the [MIT License](./LICENSE).
