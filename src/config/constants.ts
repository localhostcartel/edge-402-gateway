/**
 * Protocol constants, HTTP header names, KV key namespaces,
 * and endpoint paths for edge-402-gateway.
 */

export const PROTOCOL_VERSION = "edge-402/v1" as const;

export const HEADERS = {
  /** Request header carrying the signed micropayment receipt token. */
  PAYMENT_RECEIPT: "X-Payment-Receipt",
  /** Response header indicating 402 payment requirement & scheme. */
  PAYMENT_REQUIRED: "X-Payment-Required",
  /** Response header echoing the generated challenge nonce. */
  CHALLENGE_NONCE: "X-Challenge-Nonce",
  /** Response header communicating price in USD micro-units. */
  PAYMENT_AMOUNT_MICROS: "X-Payment-Amount-Micros",
  /** Response header communicating ISO/epoch expiration of challenge. */
  PAYMENT_EXPIRES_AT: "X-Payment-Expires-At",
  /** Edge telemetry: final policy decision for the request. */
  EDGE_DECISION: "X-Edge-Decision",
  /** Edge telemetry: Web Crypto verification latency in milliseconds. */
  VERIFY_LATENCY_MS: "X-Verify-Latency-Ms",
  /** Edge telemetry: remaining metered requests in the active KV window. */
  QUOTA_REMAINING: "X-Quota-Remaining",
  /** Edge telemetry: traffic classification assigned at ingress. */
  TRAFFIC_CLASS: "X-Traffic-Class",
  /** Optional header sent to protected upstream origins when ORIGIN_SHARED_SECRET is set. */
  ORIGIN_AUTH: "X-Origin-Auth",
} as const;

export const ENDPOINTS = {
  HEALTH: "/health",
  DEMO_MINT: "/v1/demo/mint",
  MOCK_DATA_PREFIX: "/v1/data",
} as const;

export const KV_PREFIXES = {
  /** Single-use spent nonce key: nonce:<jti> */
  SPENT_NONCE: "nonce:",
  /** Fixed-window rate limit counter key: rl:<clientId>:<windowBucket> */
  RATE_LIMIT: "rl:",
} as const;
