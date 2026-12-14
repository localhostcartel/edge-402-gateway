import type {
  Env,
  GatewayConfig,
  OriginMode,
  RoutePricingRule,
  TokenUsageMode,
} from "../types/index.js";

/**
 * Known AI crawler, scraper, and programmatic HTTP client User-Agent substrings
 * (matched case-insensitively).
 */
export const AUTOMATED_USER_AGENT_SIGNATURES: readonly string[] = [
  "gptbot",
  "chatgpt-user",
  "oai-searchbot",
  "claudebot",
  "claude-web",
  "anthropic-ai",
  "perplexitybot",
  "perplexity-user",
  "google-extended",
  "ccbot",
  "bytespider",
  "amazonbot",
  "applebot-extended",
  "meta-externalagent",
  "diffbot",
  "cohere-ai",
  "scrapy",
  "curl/",
  "wget/",
  "httpie/",
  "python-requests",
  "python-urllib",
  "httpx",
  "aiohttp",
  "go-http-client",
  "axios/",
  "node-fetch",
  "undici",
  "headlesschrome",
  "playwright",
  "puppeteer",
  "selenium",
];

/** Default route-level pricing overrides (matched by longest prefix). */
export const DEFAULT_ROUTE_PRICING: readonly RoutePricingRule[] = [
  {
    prefix: "/v1/data/premium",
    priceUsdMicros: 5000,
    description: "High-value curated dataset feed ($0.005/req)",
  },
  {
    prefix: "/v1/data",
    priceUsdMicros: 1000,
    description: "Standard machine-readable data endpoint ($0.001/req)",
  },
  {
    prefix: "/api/",
    priceUsdMicros: 2000,
    description: "Protected JSON API namespace ($0.002/req)",
  },
];

const DEFAULT_PROTECTED_PREFIXES = ["/v1/data", "/api/"] as const;

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  min = 1,
  max = 86_400
): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw.trim(), 10);
  if (!Number.isFinite(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
}

function parseBoolean(raw: string | undefined, fallback: boolean): boolean {
  if (!raw) return fallback;
  const normalized = raw.trim().toLowerCase();
  if (normalized === "true" || normalized === "1" || normalized === "yes") {
    return true;
  }
  if (normalized === "false" || normalized === "0" || normalized === "no") {
    return false;
  }
  return fallback;
}

function parseOriginMode(raw: string | undefined): OriginMode {
  return raw?.trim().toLowerCase() === "proxy" ? "proxy" : "mock";
}

function parseTokenUsageMode(raw: string | undefined): TokenUsageMode {
  return raw?.trim().toLowerCase() === "metered" ? "metered" : "single-use";
}

function parseProtectedPrefixes(raw: string | undefined): readonly string[] {
  if (!raw) return DEFAULT_PROTECTED_PREFIXES;
  const prefixes = raw
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.startsWith("/"));
  return prefixes.length > 0 ? prefixes : DEFAULT_PROTECTED_PREFIXES;
}

function parseUpstreamOrigin(
  raw: string | undefined,
  mode: OriginMode
): string | null {
  if (mode !== "proxy" || !raw) return null;
  const trimmed = raw.trim().replace(/\/+$/, "");
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      return null;
    }
    return url.origin;
  } catch {
    return null;
  }
}

/**
 * Loads and normalizes runtime gateway configuration from Cloudflare `Env` bindings.
 * Pure and allocation-light for sub-millisecond execution per Worker invocation.
 */
export function loadGatewayConfig(env: Env): GatewayConfig {
  const originMode = parseOriginMode(env.ORIGIN_MODE);

  return {
    environment: env.ENVIRONMENT?.trim() || "development",
    originMode,
    upstreamOrigin: parseUpstreamOrigin(env.UPSTREAM_ORIGIN, originMode),
    protectedPathPrefixes: parseProtectedPrefixes(env.PROTECTED_PATH_PREFIXES),
    routePricing: DEFAULT_ROUTE_PRICING,
    challengeTtlSeconds: parsePositiveInt(env.CHALLENGE_TTL_SECONDS, 300, 30, 3600),
    receiptTtlSeconds: parsePositiveInt(env.RECEIPT_TTL_SECONDS, 300, 30, 3600),
    defaultPriceUsdMicros: parsePositiveInt(
      env.DEFAULT_PRICE_USD_MICROS,
      1000,
      1,
      10_000_000
    ),
    tokenUsageMode: parseTokenUsageMode(env.TOKEN_USAGE_MODE),
    rateLimitMaxRequests: parsePositiveInt(env.RATE_LIMIT_MAX_REQUESTS, 30, 1, 100_000),
    rateLimitWindowSeconds: parsePositiveInt(
      env.RATE_LIMIT_WINDOW_SECONDS,
      60,
      10,
      86_400
    ),
    allowDemoMint: parseBoolean(env.ALLOW_DEMO_MINT, true),
  };
}
