/**
 * Core domain types for HTTP 402 traffic classification, challenges,
 * cryptographic payment receipts, KV metering, and edge telemetry.
 */

export type OriginMode = "mock" | "proxy";

export type TokenUsageMode = "single-use" | "metered";

/** High-level classification assigned by the traffic classifier middleware. */
export type TrafficClass = "human" | "automated" | "paid_agent";

/** Canonical edge routing decision emitted via X-Edge-Decision. */
export type EdgeDecision =
  | "ALLOW_HUMAN"
  | "ALLOW_PUBLIC"
  | "ALLOW_PAID"
  | "CHALLENGE_402"
  | "REJECT_INVALID_TOKEN"
  | "REJECT_EXPIRED_TOKEN"
  | "REJECT_SCOPE_MISMATCH"
  | "REJECT_REPLAY"
  | "RATE_LIMITED"
  | "DEMO_MINT"
  | "ORIGIN_ERROR";

/** Signals gathered by the classifier to explain why a request was gated or passed. */
export interface ClassificationResult {
  readonly trafficClass: TrafficClass;
  readonly isProtectedRoute: boolean;
  readonly hasPaymentReceipt: boolean;
  readonly matchedSignals: readonly string[];
  readonly confidence: number;
  readonly clientId: string;
}

/** Per-route pricing rule in USD micro-units (1 USD = 1_000_000 micros). */
export interface RoutePricingRule {
  readonly prefix: string;
  readonly priceUsdMicros: number;
  readonly description: string;
}

/** Standardized HTTP 402 payment challenge returned to unauthenticated bots/agents. */
export interface PaymentChallenge {
  readonly protocol: string;
  readonly status: 402;
  readonly error: "payment_required";
  readonly message: string;
  readonly challenge: {
    readonly nonce: string;
    readonly path: string;
    readonly method: string;
    readonly amountUsdMicros: number;
    readonly currency: "USD";
    readonly issuedAt: number;
    readonly expiresAt: number;
    readonly usageMode: TokenUsageMode;
  };
  readonly instructions: {
    readonly receiptHeader: string;
    readonly demoMintEndpoint: string;
    readonly samplePayload: {
      readonly nonce: string;
      readonly path: string;
    };
  };
}

/** Signed claims embedded inside an edge micropayment receipt token. */
export interface ReceiptClaims {
  /** Key/protocol version identifier (e.g., "v1"). */
  readonly ver: "v1";
  /** Unique token ID / challenge nonce used for KV replay protection. */
  readonly jti: string;
  /** Client identifier (e.g., hashed IP or agent label) bound at mint time. */
  readonly sub: string;
  /** Authorized route prefix or exact path scope. */
  readonly scope: string;
  /** Paid amount in USD micro-units. */
  readonly amt: number;
  /** Unix epoch timestamp (seconds) when minted. */
  readonly iat: number;
  /** Unix epoch timestamp (seconds) when expired. */
  readonly exp: number;
  /** Enforcement mode captured at mint time. */
  readonly mode: TokenUsageMode;
}

export type TokenFailureReason =
  | "MALFORMED_TOKEN"
  | "INVALID_SIGNATURE"
  | "TOKEN_EXPIRED"
  | "SCOPE_MISMATCH"
  | "REPLAY_DETECTED"
  | "MISSING_SECRET";

/** Result of stateless Web Crypto verification (before or after KV replay check). */
export type TokenVerificationResult =
  | {
      readonly valid: true;
      readonly claims: ReceiptClaims;
      readonly verifyLatencyMs: number;
    }
  | {
      readonly valid: false;
      readonly reason: TokenFailureReason;
      readonly detail: string;
      readonly verifyLatencyMs: number;
    };

/** Result of KV-backed metered rate limiting / quota check. */
export interface QuotaCheckResult {
  readonly allowed: boolean;
  readonly remaining: number;
  readonly limit: number;
  readonly resetAt: number;
}

/** Request body accepted by POST /v1/demo/mint. */
export interface DemoMintRequest {
  readonly nonce?: string;
  readonly path?: string;
  readonly clientLabel?: string;
}

/** Response body returned by POST /v1/demo/mint. */
export interface DemoMintResponse {
  readonly protocol: string;
  readonly receipt: string;
  readonly headerName: string;
  readonly claims: ReceiptClaims;
  readonly curlExample: string;
}

/** Validated runtime configuration derived from Cloudflare `Env` + defaults. */
export interface GatewayConfig {
  readonly environment: string;
  readonly originMode: OriginMode;
  readonly upstreamOrigin: string | null;
  readonly protectedPathPrefixes: readonly string[];
  readonly routePricing: readonly RoutePricingRule[];
  readonly challengeTtlSeconds: number;
  readonly receiptTtlSeconds: number;
  readonly defaultPriceUsdMicros: number;
  readonly tokenUsageMode: TokenUsageMode;
  readonly rateLimitMaxRequests: number;
  readonly rateLimitWindowSeconds: number;
  readonly allowDemoMint: boolean;
}
