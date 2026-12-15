import { ENDPOINTS, HEADERS, loadGatewayConfig, PROTOCOL_VERSION } from "./config/index.js";
import { verifyReceiptToken } from "./crypto/index.js";
import {
  createPaymentChallengeResponse,
  handleDemoMint,
  handleOriginRequest,
} from "./handlers/index.js";
import {
  checkAndIncrementRateLimit,
  classifyRequest,
  enforceNonceReplayProtection,
  resolveRoutePrice,
} from "./middleware/index.js";
import type {
  EdgeDecision,
  Env,
  TokenFailureReason,
} from "./types/index.js";

function mapTokenFailureToDecision(reason: TokenFailureReason): EdgeDecision {
  switch (reason) {
    case "TOKEN_EXPIRED":
      return "REJECT_EXPIRED_TOKEN";
    case "SCOPE_MISMATCH":
      return "REJECT_SCOPE_MISMATCH";
    case "REPLAY_DETECTED":
      return "REJECT_REPLAY";
    case "MALFORMED_TOKEN":
    case "INVALID_SIGNATURE":
    case "MISSING_SECRET":
      return "REJECT_INVALID_TOKEN";
  }
}

function mapTokenFailureToStatus(reason: TokenFailureReason): number {
  switch (reason) {
    case "SCOPE_MISMATCH":
      return 403;
    case "MISSING_SECRET":
      return 500;
    case "MALFORMED_TOKEN":
    case "INVALID_SIGNATURE":
    case "TOKEN_EXPIRED":
    case "REPLAY_DETECTED":
      return 401;
  }
}

/**
 * Cloudflare Worker entrypoint:
 * 1. Health & demo receipt minting endpoints
 * 2. Ingress traffic classification (human vs automated vs paid_agent)
 * 3. HTTP 402 challenge generation for unauthenticated bots/scrapers
 * 4. Stateless Web Crypto receipt verification + KV replay protection + metered rate limiting
 * 5. Mock/upstream origin proxy with edge telemetry headers
 */
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const config = loadGatewayConfig(env);
    const url = new URL(request.url);

    if (url.pathname === ENDPOINTS.HEALTH) {
      return Response.json(
        {
          status: "ok",
          protocol: PROTOCOL_VERSION,
          environment: config.environment,
          originMode: config.originMode,
          tokenUsageMode: config.tokenUsageMode,
        },
        {
          status: 200,
          headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
          },
        }
      );
    }

    if (url.pathname === ENDPOINTS.DEMO_MINT) {
      return handleDemoMint(request, env, config);
    }

    const classification = classifyRequest(request, config);

    if (!classification.isProtectedRoute) {
      return handleOriginRequest(request, env, config, {
        decision: "ALLOW_PUBLIC",
        trafficClass: classification.trafficClass,
      });
    }

    if (classification.trafficClass === "human") {
      return handleOriginRequest(request, env, config, {
        decision: "ALLOW_HUMAN",
        trafficClass: "human",
      });
    }

    if (classification.trafficClass === "automated") {
      return createPaymentChallengeResponse(request, config);
    }

    // classification.trafficClass === "paid_agent"
    const receiptToken = request.headers.get(HEADERS.PAYMENT_RECEIPT)?.trim() ?? "";
    const { amountUsdMicros } = resolveRoutePrice(url.pathname, config);

    const verification = await verifyReceiptToken(
      receiptToken,
      url.pathname,
      env.GATEWAY_HMAC_SECRET ?? "",
      { minAmountMicros: amountUsdMicros }
    );

    if (!verification.valid) {
      const decision = mapTokenFailureToDecision(verification.reason);
      const status = mapTokenFailureToStatus(verification.reason);

      return Response.json(
        {
          protocol: PROTOCOL_VERSION,
          error: "invalid_payment_receipt",
          reason: verification.reason,
          message: verification.detail,
        },
        {
          status,
          headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            [HEADERS.EDGE_DECISION]: decision,
            [HEADERS.TRAFFIC_CLASS]: "paid_agent",
            [HEADERS.VERIFY_LATENCY_MS]: String(verification.verifyLatencyMs),
          },
        }
      );
    }

    const nowSeconds = Math.floor(Date.now() / 1000);
    const replayResult = await enforceNonceReplayProtection(
      env.GATEWAY_KV,
      verification.claims,
      nowSeconds
    );

    if (!replayResult.accepted) {
      return Response.json(
        {
          protocol: PROTOCOL_VERSION,
          error: "receipt_replay_detected",
          reason: "REPLAY_DETECTED",
          message:
            "This single-use payment receipt nonce has already been redeemed.",
        },
        {
          status: 401,
          headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            [HEADERS.EDGE_DECISION]: "REJECT_REPLAY",
            [HEADERS.TRAFFIC_CLASS]: "paid_agent",
            [HEADERS.VERIFY_LATENCY_MS]: String(verification.verifyLatencyMs),
          },
        }
      );
    }

    const quota = await checkAndIncrementRateLimit(
      env.GATEWAY_KV,
      verification.claims.sub,
      config,
      nowSeconds
    );

    if (!quota.allowed) {
      const retryAfterSeconds = Math.max(1, quota.resetAt - nowSeconds);
      return Response.json(
        {
          protocol: PROTOCOL_VERSION,
          error: "rate_limit_exceeded",
          message: `Metered quota of ${quota.limit} requests per ${config.rateLimitWindowSeconds}s window exceeded.`,
          resetAt: quota.resetAt,
        },
        {
          status: 429,
          headers: {
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Retry-After": String(retryAfterSeconds),
            [HEADERS.EDGE_DECISION]: "RATE_LIMITED",
            [HEADERS.TRAFFIC_CLASS]: "paid_agent",
            [HEADERS.VERIFY_LATENCY_MS]: String(verification.verifyLatencyMs),
            [HEADERS.QUOTA_REMAINING]: "0",
          },
        }
      );
    }

    return handleOriginRequest(request, env, config, {
      decision: "ALLOW_PAID",
      trafficClass: "paid_agent",
      verifyLatencyMs: verification.verifyLatencyMs,
      quotaRemaining: quota.remaining,
    });
  },
} satisfies ExportedHandler<Env>;
