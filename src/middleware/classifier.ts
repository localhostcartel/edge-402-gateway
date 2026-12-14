import { AUTOMATED_USER_AGENT_SIGNATURES, ENDPOINTS, HEADERS } from "../config/index.js";
import type {
  ClassificationResult,
  GatewayConfig,
  RoutePricingRule,
} from "../types/index.js";

const AUTOMATED_CONFIDENCE_THRESHOLD = 0.5;

/**
 * Derives a normalized client identifier from Cloudflare edge headers
 * for rate limiting and receipt subject binding.
 */
export function deriveClientId(request: Request): string {
  const cfIp = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIp) {
    return `ip:${cfIp}`;
  }

  const forwardedFor = request.headers.get("X-Forwarded-For");
  if (forwardedFor) {
    const firstHop = forwardedFor.split(",")[0]?.trim();
    if (firstHop) {
      return `ip:${firstHop}`;
    }
  }

  return "ip:anonymous";
}

/**
 * Checks whether the request path falls under a configured protected prefix,
 * excluding built-in gateway control endpoints (/health, /v1/demo/mint).
 */
export function isProtectedPath(pathname: string, config: GatewayConfig): boolean {
  if (pathname === ENDPOINTS.HEALTH || pathname === ENDPOINTS.DEMO_MINT) {
    return false;
  }

  return config.protectedPathPrefixes.some((prefix) => {
    if (prefix.endsWith("/")) {
      return pathname.startsWith(prefix);
    }
    return pathname === prefix || pathname.startsWith(`${prefix}/`);
  });
}

/**
 * Resolves the per-request price in USD micro-units by finding the most specific
 * (longest) matching prefix rule, falling back to `config.defaultPriceUsdMicros`.
 */
export function resolveRoutePrice(
  pathname: string,
  config: GatewayConfig
): { readonly amountUsdMicros: number; readonly rule: RoutePricingRule | null } {
  let bestRule: RoutePricingRule | null = null;

  for (const rule of config.routePricing) {
    const matches = rule.prefix.endsWith("/")
      ? pathname.startsWith(rule.prefix)
      : pathname === rule.prefix || pathname.startsWith(`${rule.prefix}/`);

    if (matches && (!bestRule || rule.prefix.length > bestRule.prefix.length)) {
      bestRule = rule;
    }
  }

  return {
    amountUsdMicros: bestRule ? bestRule.priceUsdMicros : config.defaultPriceUsdMicros,
    rule: bestRule,
  };
}

/**
 * Classifies an incoming request as:
 * - `paid_agent`: carries a non-empty `X-Payment-Receipt` header
 * - `automated`: matches known AI crawler / HTTP client User-Agent or headless header heuristics
 * - `human`: standard browser request
 */
export function classifyRequest(
  request: Request,
  config: GatewayConfig
): ClassificationResult {
  const url = new URL(request.url);
  const protectedRoute = isProtectedPath(url.pathname, config);
  const clientId = deriveClientId(request);

  const receiptHeader = request.headers.get(HEADERS.PAYMENT_RECEIPT)?.trim() ?? "";
  const hasPaymentReceipt = receiptHeader.length > 0;

  const signals: string[] = [];
  let confidence = 0;

  const rawUa = request.headers.get("User-Agent")?.trim() ?? "";
  if (!rawUa) {
    signals.push("missing_user_agent");
    confidence += 0.75;
  } else {
    const normalizedUa = rawUa.toLowerCase();
    const matchedSig = AUTOMATED_USER_AGENT_SIGNATURES.find((sig) =>
      normalizedUa.includes(sig)
    );
    if (matchedSig) {
      signals.push(`ua_signature:${matchedSig}`);
      confidence += 0.85;
    }
  }

  const acceptLanguage = request.headers.get("Accept-Language")?.trim() ?? "";
  if (!acceptLanguage) {
    signals.push("missing_accept_language");
    confidence += 0.35;
  }

  const accept = request.headers.get("Accept")?.trim() ?? "";
  if (!accept) {
    signals.push("missing_accept_header");
    confidence += 0.25;
  } else if (
    accept.toLowerCase().includes("application/json") &&
    !accept.toLowerCase().includes("text/html") &&
    !request.headers.get("Sec-Fetch-Mode")
  ) {
    signals.push("programmatic_accept_json");
    confidence += 0.25;
  }

  const hasSecFetch =
    request.headers.has("Sec-Fetch-Mode") ||
    request.headers.has("Sec-Fetch-Site") ||
    request.headers.has("Sec-Fetch-Dest");
  if (!hasSecFetch) {
    signals.push("missing_sec_fetch_headers");
    confidence += 0.15;
  }

  const clampedConfidence = Math.min(1, Number(confidence.toFixed(2)));

  if (hasPaymentReceipt) {
    signals.push("payment_receipt_present");
    return {
      trafficClass: "paid_agent",
      isProtectedRoute: protectedRoute,
      hasPaymentReceipt: true,
      matchedSignals: signals,
      confidence: clampedConfidence,
      clientId,
    };
  }

  const isAutomated = clampedConfidence >= AUTOMATED_CONFIDENCE_THRESHOLD;

  return {
    trafficClass: isAutomated ? "automated" : "human",
    isProtectedRoute: protectedRoute,
    hasPaymentReceipt: false,
    matchedSignals: signals,
    confidence: clampedConfidence,
    clientId,
  };
}
