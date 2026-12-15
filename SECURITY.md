# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report suspected vulnerabilities privately via GitHub Security Advisories:
- https://github.com/localhostcartel/edge-402-gateway/security/advisories/new

Please include:
- A description of the vulnerability and affected component/route
- Minimal reproduction steps or proof-of-concept request
- Any suggested remediation

---

## Security Architecture & Operator Guidelines

- **Cryptographic Receipt Verification:** All `X-Payment-Receipt` tokens are verified using native Web Crypto `HMAC-SHA256` (`crypto.subtle.verify`) *before* base64url payload decoding or JSON parsing.
- **Scope & Price-Floor Binding:** Receipts bind both route `scope` and paid USD micro-units (`amt`), preventing cross-route price downgrade attacks.
- **Replay Protection:** Single-use receipts record spent `jti` nonces in Workers KV (`nonce:<jti>`) for the remaining token lifetime (minimum 60s KV TTL). Note that Workers KV is eventually consistent across edge PoPs by design; high-value strict-serializability workloads should pair this pattern with Durable Objects.
- **Secret Hygiene:** Never commit `.dev.vars`, `.env`, private keys, or API tokens. Provision production secrets exclusively via `wrangler secret put`.
- **Disabling Demo Mint in Commercial Production:** `ALLOW_DEMO_MINT="true"` is intended for portfolio evaluation and local testing. Set `ALLOW_DEMO_MINT="false"` in `wrangler.toml` before monetizing live upstream origins.
