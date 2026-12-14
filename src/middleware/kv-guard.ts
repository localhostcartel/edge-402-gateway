import { KV_PREFIXES } from "../config/index.js";
import type { GatewayConfig, QuotaCheckResult, ReceiptClaims } from "../types/index.js";

/** Cloudflare Workers KV enforces a minimum expirationTtl of 60 seconds. */
const KV_MIN_TTL_SECONDS = 60;

export interface ReplayCheckResult {
  readonly accepted: boolean;
  readonly reason?: "REPLAY_DETECTED";
}

/**
 * Enforces single-use nonce consumption in Workers KV when `claims.mode === "single-use"`.
 * In `"metered"` mode, tokens may be reused until expiration within KV rate limits.
 *
 * Note: Workers KV is eventually consistent across edge PoPs, matching Free Tier constraints
 * without requiring Durable Objects.
 */
export async function enforceNonceReplayProtection(
  kv: KVNamespace,
  claims: ReceiptClaims,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): Promise<ReplayCheckResult> {
  if (claims.mode !== "single-use") {
    return { accepted: true };
  }

  const nonceKey = `${KV_PREFIXES.SPENT_NONCE}${claims.jti}`;
  const existing = await kv.get(nonceKey);
  if (existing !== null) {
    return { accepted: false, reason: "REPLAY_DETECTED" };
  }

  const remainingLifetime = Math.max(KV_MIN_TTL_SECONDS, claims.exp - nowSeconds);
  await kv.put(nonceKey, String(nowSeconds), {
    expirationTtl: remainingLifetime,
  });

  return { accepted: true };
}

/**
 * Fixed-window per-client metered rate limiter backed by Workers KV.
 * Returns remaining quota for `X-Quota-Remaining` telemetry.
 */
export async function checkAndIncrementRateLimit(
  kv: KVNamespace,
  clientKey: string,
  config: GatewayConfig,
  nowSeconds: number = Math.floor(Date.now() / 1000)
): Promise<QuotaCheckResult> {
  const windowSeconds = config.rateLimitWindowSeconds;
  const limit = config.rateLimitMaxRequests;
  const bucket = Math.floor(nowSeconds / windowSeconds);
  const resetAt = (bucket + 1) * windowSeconds;
  const kvKey = `${KV_PREFIXES.RATE_LIMIT}${clientKey}:${bucket}`;

  const rawCount = await kv.get(kvKey);
  const parsedCount = rawCount ? Number.parseInt(rawCount, 10) : 0;
  const currentCount = Number.isFinite(parsedCount) && parsedCount > 0 ? parsedCount : 0;

  if (currentCount >= limit) {
    return {
      allowed: false,
      remaining: 0,
      limit,
      resetAt,
    };
  }

  const nextCount = currentCount + 1;
  const ttlSeconds = Math.max(KV_MIN_TTL_SECONDS, windowSeconds + 10);
  await kv.put(kvKey, String(nextCount), {
    expirationTtl: ttlSeconds,
  });

  return {
    allowed: true,
    remaining: Math.max(0, limit - nextCount),
    limit,
    resetAt,
  };
}
