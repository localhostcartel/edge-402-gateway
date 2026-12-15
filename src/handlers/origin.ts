import { HEADERS, PROTOCOL_VERSION } from "../config/index.js";
import type {
  EdgeDecision,
  Env,
  GatewayConfig,
  TrafficClass,
} from "../types/index.js";

export interface TelemetryHeaders {
  readonly decision: EdgeDecision;
  readonly trafficClass: TrafficClass;
  readonly verifyLatencyMs?: number;
  readonly quotaRemaining?: number;
}

function applyTelemetryHeaders(
  headers: Headers,
  telemetry: TelemetryHeaders
): Headers {
  headers.set(HEADERS.EDGE_DECISION, telemetry.decision);
  headers.set(HEADERS.TRAFFIC_CLASS, telemetry.trafficClass);

  if (telemetry.verifyLatencyMs !== undefined) {
    headers.set(HEADERS.VERIFY_LATENCY_MS, String(telemetry.verifyLatencyMs));
  }
  if (telemetry.quotaRemaining !== undefined) {
    headers.set(HEADERS.QUOTA_REMAINING, String(telemetry.quotaRemaining));
  }

  return headers;
}

function buildMockPayload(pathname: string, config: GatewayConfig): unknown {
  const timestamp = new Date().toISOString();

  if (pathname.startsWith("/v1/data/premium")) {
    return {
      protocol: PROTOCOL_VERSION,
      tier: "premium",
      servedBy: "edge-402-mock-origin",
      environment: config.environment,
      path: pathname,
      generatedAt: timestamp,
      data: {
        dataset: "edge-threat-intel-v1",
        signals: [
          { asn: 13335, classification: "verified_cdn", confidence: 0.99 },
          { asn: 15169, classification: "cloud_crawler", confidence: 0.94 },
        ],
      },
    };
  }

  if (pathname.startsWith("/v1/data") || pathname.startsWith("/api/")) {
    return {
      protocol: PROTOCOL_VERSION,
      tier: "standard",
      servedBy: "edge-402-mock-origin",
      environment: config.environment,
      path: pathname,
      generatedAt: timestamp,
      data: {
        message: "Authorized access granted by edge-402-gateway.",
        sampleMetrics: {
          edgeRegion: "global-anycast",
          cryptoPrimitive: "HMAC-SHA256-WebCrypto",
          freeTierBudget: "100k req/day",
        },
      },
    };
  }

  return {
    protocol: PROTOCOL_VERSION,
    servedBy: "edge-402-mock-origin",
    environment: config.environment,
    path: pathname,
    generatedAt: timestamp,
    message: "Public route served by edge-402-gateway.",
  };
}

/**
 * Serves the authorized request from either the built-in standalone mock JSON origin
 * or a configured `UPSTREAM_ORIGIN`, attaching edge observability headers.
 */
export async function handleOriginRequest(
  request: Request,
  env: Env,
  config: GatewayConfig,
  telemetry: TelemetryHeaders
): Promise<Response> {
  const requestUrl = new URL(request.url);

  if (config.originMode === "mock") {
    const headers = applyTelemetryHeaders(
      new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      }),
      telemetry
    );

    return new Response(
      JSON.stringify(buildMockPayload(requestUrl.pathname, config), null, 2),
      { status: 200, headers }
    );
  }

  if (!config.upstreamOrigin) {
    const errorHeaders = applyTelemetryHeaders(
      new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      }),
      {
        ...telemetry,
        decision: "ORIGIN_ERROR",
      }
    );

    return new Response(
      JSON.stringify({
        protocol: PROTOCOL_VERSION,
        error: "invalid_upstream_origin",
        message:
          "ORIGIN_MODE is 'proxy' but UPSTREAM_ORIGIN is missing or invalid.",
      }),
      { status: 502, headers: errorHeaders }
    );
  }

  const upstreamUrl = new URL(
    `${requestUrl.pathname}${requestUrl.search}`,
    config.upstreamOrigin
  );

  const forwardHeaders = new Headers(request.headers);
  // Strip gateway-internal payment receipt before forwarding to upstream origin.
  forwardHeaders.delete(HEADERS.PAYMENT_RECEIPT);
  if (env.ORIGIN_SHARED_SECRET?.trim()) {
    forwardHeaders.set(HEADERS.ORIGIN_AUTH, env.ORIGIN_SHARED_SECRET.trim());
  }

  const hasBody = request.method !== "GET" && request.method !== "HEAD";
  const upstreamRequest = new Request(upstreamUrl.toString(), {
    method: request.method,
    headers: forwardHeaders,
    body: hasBody ? request.body : null,
    redirect: "manual",
  });

  try {
    const upstreamResponse = await fetch(upstreamRequest);
    const responseHeaders = applyTelemetryHeaders(
      new Headers(upstreamResponse.headers),
      telemetry
    );

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });
  } catch {
    const errorHeaders = applyTelemetryHeaders(
      new Headers({
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "no-store",
      }),
      {
        ...telemetry,
        decision: "ORIGIN_ERROR",
      }
    );

    return new Response(
      JSON.stringify({
        protocol: PROTOCOL_VERSION,
        error: "upstream_unreachable",
        message: "Failed to reach configured upstream origin.",
      }),
      { status: 502, headers: errorHeaders }
    );
  }
}
