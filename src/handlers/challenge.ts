import { ENDPOINTS, HEADERS, PROTOCOL_VERSION } from "../config/index.js";
import { resolveRoutePrice } from "../middleware/index.js";
import type { GatewayConfig, PaymentChallenge } from "../types/index.js";

/**
 * Generates a cryptographically random URL-safe nonce (128 bits of entropy).
 */
export function generateChallengeNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Builds a standardized HTTP 402 Payment Required challenge payload and headers
 * for automated agents/scrapers hitting a protected route without a receipt.
 */
export function createPaymentChallengeResponse(
  request: Request,
  config: GatewayConfig
): Response {
  const url = new URL(request.url);
  const { amountUsdMicros } = resolveRoutePrice(url.pathname, config);
  const issuedAt = Math.floor(Date.now() / 1000);
  const expiresAt = issuedAt + config.challengeTtlSeconds;
  const nonce = generateChallengeNonce();

  const body: PaymentChallenge = {
    protocol: PROTOCOL_VERSION,
    status: 402,
    error: "payment_required",
    message:
      "Automated access to this route requires a signed micropayment receipt.",
    challenge: {
      nonce,
      path: url.pathname,
      method: request.method,
      amountUsdMicros,
      currency: "USD",
      issuedAt,
      expiresAt,
      usageMode: config.tokenUsageMode,
    },
    instructions: {
      receiptHeader: HEADERS.PAYMENT_RECEIPT,
      demoMintEndpoint: `${url.origin}${ENDPOINTS.DEMO_MINT}`,
      samplePayload: {
        nonce,
        path: url.pathname,
      },
    },
  };

  const challengeHeaderValue = `${PROTOCOL_VERSION}; amount=${amountUsdMicros}; currency=USD; nonce=${nonce}; expires=${expiresAt}`;

  return Response.json(body, {
    status: 402,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      [HEADERS.PAYMENT_REQUIRED]: challengeHeaderValue,
      [HEADERS.CHALLENGE_NONCE]: nonce,
      [HEADERS.PAYMENT_AMOUNT_MICROS]: String(amountUsdMicros),
      [HEADERS.PAYMENT_EXPIRES_AT]: String(expiresAt),
      [HEADERS.EDGE_DECISION]: "CHALLENGE_402",
      [HEADERS.TRAFFIC_CLASS]: "automated",
    },
  });
}
