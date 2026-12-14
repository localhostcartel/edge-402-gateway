/**
 * Cloudflare Worker environment bindings and runtime secrets.
 * Non-secret configuration comes from `wrangler.toml [vars]`;
 * secrets must be provisioned via `.dev.vars` locally or `wrangler secret put`.
 */
export interface Env {
  /** KV namespace for short-TTL nonce replay protection and metered rate limiting. */
  readonly GATEWAY_KV: KVNamespace;

  /** HMAC-SHA256 signing secret (64+ hex chars recommended). */
  readonly GATEWAY_HMAC_SECRET: string;

  /** Optional shared secret sent to upstream origin via X-Origin-Auth. */
  readonly ORIGIN_SHARED_SECRET?: string;

  /** Deployment environment identifier ("development" | "production" | string). */
  readonly ENVIRONMENT?: string;

  /** Origin mode: "mock" serves built-in JSON demo data; "proxy" forwards upstream. */
  readonly ORIGIN_MODE?: string;

  /** Base URL of upstream origin when ORIGIN_MODE="proxy". */
  readonly UPSTREAM_ORIGIN?: string;

  /** Comma-separated path prefixes protected by the HTTP 402 classifier. */
  readonly PROTECTED_PATH_PREFIXES?: string;

  /** Challenge validity duration in seconds. */
  readonly CHALLENGE_TTL_SECONDS?: string;

  /** Signed payment receipt lifetime in seconds. */
  readonly RECEIPT_TTL_SECONDS?: string;

  /** Default request price in USD micro-units (1_000 = $0.001). */
  readonly DEFAULT_PRICE_USD_MICROS?: string;

  /** Token enforcement policy: "single-use" or "metered". */
  readonly TOKEN_USAGE_MODE?: string;

  /** Maximum requests per client window for KV rate limiting. */
  readonly RATE_LIMIT_MAX_REQUESTS?: string;

  /** Rate limit window duration in seconds. */
  readonly RATE_LIMIT_WINDOW_SECONDS?: string;

  /** Enables POST /v1/demo/mint for interactive portfolio verification. */
  readonly ALLOW_DEMO_MINT?: string;
}
