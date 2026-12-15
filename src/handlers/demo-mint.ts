import { HEADERS, PROTOCOL_VERSION } from "../config/index.js";
import { signReceiptToken } from "../crypto/index.js";
import { deriveClientId, resolveRoutePrice } from "../middleware/index.js";
import type {
  DemoMintRequest,
  DemoMintResponse,
  Env,
  GatewayConfig,
  ReceiptClaims,
} from "../types/index.js";
import { generateChallengeNonce } from "./challenge.js";

const NONCE_PATTERN = /^[A-Za-z0-9_-]{8,128}$/;
const CLIENT_LABEL_PATTERN = /^[A-Za-z0-9._:-]{1,64}$/;

function jsonError(status: number, error: string, message: string): Response {
  return Response.json(
    {
      protocol: PROTOCOL_VERSION,
      error,
      message,
    },
    {
      status,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    }
  );
}

/**
 * Handles `POST /v1/demo/mint`: simulates settling a 402 payment challenge
 * and returns a short-lived, HMAC-SHA256 signed receipt for `curl` / agent testing.
 */
export async function handleDemoMint(
  request: Request,
  env: Env,
  config: GatewayConfig
): Promise<Response> {
  if (!config.allowDemoMint) {
    return jsonError(
      403,
      "demo_mint_disabled",
      "The demo receipt minting endpoint is disabled in this environment."
    );
  }

  if (request.method !== "POST") {
    return new Response(
      JSON.stringify({
        protocol: PROTOCOL_VERSION,
        error: "method_not_allowed",
        message: "Use POST /v1/demo/mint to mint a demo payment receipt.",
      }),
      {
        status: 405,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          Allow: "POST",
          "Cache-Control": "no-store",
        },
      }
    );
  }

  if (!env.GATEWAY_HMAC_SECRET?.trim()) {
    return jsonError(
      500,
      "misconfigured_secret",
      "GATEWAY_HMAC_SECRET is not configured in this Worker environment."
    );
  }

  let body: DemoMintRequest = {};
  const rawBody = await request.text();
  if (rawBody.trim().length > 0) {
    try {
      const parsed: unknown = JSON.parse(rawBody);
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        return jsonError(400, "invalid_request", "Request body must be a JSON object.");
      }
      body = parsed as DemoMintRequest;
    } catch {
      return jsonError(400, "invalid_json", "Malformed JSON request body.");
    }
  }

  const targetPath = typeof body.path === "string" && body.path.trim().length > 0
    ? body.path.trim()
    : "/v1/data/sample";

  if (!targetPath.startsWith("/") || targetPath.length > 512 || /[\s?#]/.test(targetPath)) {
    return jsonError(
      400,
      "invalid_path",
      "Field 'path' must be a clean relative path starting with '/' (no query, fragment, or whitespace; max 512 chars)."
    );
  }

  let nonce: string;
  if (typeof body.nonce === "string" && body.nonce.trim().length > 0) {
    const candidate = body.nonce.trim();
    if (!NONCE_PATTERN.test(candidate)) {
      return jsonError(
        400,
        "invalid_nonce",
        "Field 'nonce' must be 8-128 alphanumeric, '-' or '_' characters."
      );
    }
    nonce = candidate;
  } else {
    nonce = generateChallengeNonce();
  }

  let subject = deriveClientId(request);
  if (typeof body.clientLabel === "string" && body.clientLabel.trim().length > 0) {
    const label = body.clientLabel.trim();
    if (!CLIENT_LABEL_PATTERN.test(label)) {
      return jsonError(
        400,
        "invalid_client_label",
        "Field 'clientLabel' must be 1-64 characters matching [A-Za-z0-9._:-]."
      );
    }
    subject = `demo:${label}`;
  }

  const { amountUsdMicros } = resolveRoutePrice(targetPath, config);
  const nowSeconds = Math.floor(Date.now() / 1000);

  const claims: ReceiptClaims = {
    ver: "v1",
    jti: nonce,
    sub: subject,
    scope: targetPath,
    amt: amountUsdMicros,
    iat: nowSeconds,
    exp: nowSeconds + config.receiptTtlSeconds,
    mode: config.tokenUsageMode,
  };

  const receipt = await signReceiptToken(claims, env.GATEWAY_HMAC_SECRET);
  const origin = new URL(request.url).origin;

  const responsePayload: DemoMintResponse = {
    protocol: PROTOCOL_VERSION,
    receipt,
    headerName: HEADERS.PAYMENT_RECEIPT,
    claims,
    curlExample: `curl -i -H "${HEADERS.PAYMENT_RECEIPT}: ${receipt}" "${origin}${targetPath}"`,
  };

  return Response.json(responsePayload, {
    status: 200,
    headers: {
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      [HEADERS.EDGE_DECISION]: "DEMO_MINT",
    },
  });
}
