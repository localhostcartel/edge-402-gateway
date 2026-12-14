import type {
  ReceiptClaims,
  TokenFailureReason,
  TokenUsageMode,
  TokenVerificationResult,
} from "../types/index.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const MAX_CLOCK_SKEW_SECONDS = 60;

export interface VerifyReceiptOptions {
  readonly nowSeconds?: number;
  readonly minAmountMicros?: number;
}

/**
 * Encodes raw bytes into unpadded base64url (RFC 4648 Section 5).
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/**
 * Decodes unpadded base64url string into raw bytes, returning null on invalid input.
 */
export function decodeBase64Url(input: string): Uint8Array | null {
  if (!input || !/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLength = (4 - (padded.length % 4)) % 4;
  const base64 = padded + "=".repeat(padLength);

  try {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

/**
 * Imports an HMAC-SHA256 Web Crypto key from the configured secret string.
 */
export async function importHmacKey(
  secret: string,
  usages: readonly ("sign" | "verify")[]
): Promise<CryptoKey> {
  const trimmed = secret.trim();
  if (!trimmed) {
    throw new Error("GATEWAY_HMAC_SECRET must not be empty.");
  }

  return crypto.subtle.importKey(
    "raw",
    textEncoder.encode(trimmed),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [...usages]
  );
}

/**
 * Signs `ReceiptClaims` into a compact `<payloadB64Url>.<sigB64Url>` token
 * using native Web Crypto HMAC-SHA256.
 */
export async function signReceiptToken(
  claims: ReceiptClaims,
  secret: string
): Promise<string> {
  const payloadBytes = textEncoder.encode(JSON.stringify(claims));
  const payloadB64 = encodeBase64Url(payloadBytes);

  const key = await importHmacKey(secret, ["sign"]);
  const signatureBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(payloadB64)
  );
  const sigB64 = encodeBase64Url(new Uint8Array(signatureBuffer));

  return `${payloadB64}.${sigB64}`;
}

function measureLatencyMs(startMs: number): number {
  return Math.max(0, Number((performance.now() - startMs).toFixed(3)));
}

function fail(
  reason: TokenFailureReason,
  detail: string,
  startMs: number
): TokenVerificationResult {
  return {
    valid: false,
    reason,
    detail,
    verifyLatencyMs: measureLatencyMs(startMs),
  };
}

function isValidUsageMode(value: unknown): value is TokenUsageMode {
  return value === "single-use" || value === "metered";
}

function parseValidatedClaims(raw: unknown): ReceiptClaims | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as Record<string, unknown>;

  if (
    obj["ver"] !== "v1" ||
    typeof obj["jti"] !== "string" ||
    obj["jti"].length < 8 ||
    typeof obj["sub"] !== "string" ||
    obj["sub"].length === 0 ||
    typeof obj["scope"] !== "string" ||
    !obj["scope"].startsWith("/") ||
    typeof obj["amt"] !== "number" ||
    !Number.isFinite(obj["amt"]) ||
    obj["amt"] <= 0 ||
    typeof obj["iat"] !== "number" ||
    !Number.isFinite(obj["iat"]) ||
    typeof obj["exp"] !== "number" ||
    !Number.isFinite(obj["exp"]) ||
    !isValidUsageMode(obj["mode"])
  ) {
    return null;
  }

  return {
    ver: "v1",
    jti: obj["jti"],
    sub: obj["sub"],
    scope: obj["scope"],
    amt: obj["amt"],
    iat: obj["iat"],
    exp: obj["exp"],
    mode: obj["mode"],
  };
}

/**
 * Checks whether a receipt's scope authorizes the requested pathname.
 * Supports exact paths (`/v1/data/sample`) and explicit wildcard suffixes (`/v1/data/*`).
 */
export function isScopeAuthorized(scope: string, requestPath: string): boolean {
  if (scope.endsWith("/*")) {
    const prefix = scope.slice(0, -1);
    return requestPath.startsWith(prefix);
  }
  if (scope.endsWith("/")) {
    return requestPath.startsWith(scope);
  }
  return requestPath === scope;
}

/**
 * Statelessly verifies a receipt token using native Web Crypto HMAC-SHA256,
 * checking cryptographic integrity before decoding claims, expiry, and route scope.
 */
export async function verifyReceiptToken(
  token: string,
  requestPath: string,
  secret: string,
  options: VerifyReceiptOptions = {}
): Promise<TokenVerificationResult> {
  const startMs = performance.now();

  if (!secret || !secret.trim()) {
    return fail("MISSING_SECRET", "GATEWAY_HMAC_SECRET is not configured.", startMs);
  }

  const trimmedToken = token.trim();
  const dotIndex = trimmedToken.indexOf(".");
  if (
    dotIndex <= 0 ||
    dotIndex === trimmedToken.length - 1 ||
    trimmedToken.indexOf(".", dotIndex + 1) !== -1
  ) {
    return fail(
      "MALFORMED_TOKEN",
      "Receipt token must have exactly two base64url segments.",
      startMs
    );
  }

  const payloadB64 = trimmedToken.slice(0, dotIndex);
  const sigB64 = trimmedToken.slice(dotIndex + 1);

  const sigBytes = decodeBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 32) {
    return fail("MALFORMED_TOKEN", "Invalid signature encoding or length.", startMs);
  }

  let signatureValid = false;
  try {
    const key = await importHmacKey(secret, ["verify"]);
    signatureValid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes,
      textEncoder.encode(payloadB64)
    );
  } catch {
    return fail("INVALID_SIGNATURE", "Cryptographic verification failed.", startMs);
  }

  if (!signatureValid) {
    return fail("INVALID_SIGNATURE", "Receipt signature mismatch.", startMs);
  }

  const payloadBytes = decodeBase64Url(payloadB64);
  if (!payloadBytes) {
    return fail("MALFORMED_TOKEN", "Invalid payload base64url encoding.", startMs);
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    return fail("MALFORMED_TOKEN", "Receipt payload is not valid JSON.", startMs);
  }

  const claims = parseValidatedClaims(parsedJson);
  if (!claims) {
    return fail("MALFORMED_TOKEN", "Receipt claims failed schema validation.", startMs);
  }

  const nowSeconds = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (claims.exp <= nowSeconds) {
    return fail("TOKEN_EXPIRED", "Payment receipt has expired.", startMs);
  }
  if (claims.iat > nowSeconds + MAX_CLOCK_SKEW_SECONDS) {
    return fail("MALFORMED_TOKEN", "Receipt issued-at timestamp is in the future.", startMs);
  }

  if (!isScopeAuthorized(claims.scope, requestPath)) {
    return fail(
      "SCOPE_MISMATCH",
      `Receipt scope '${claims.scope}' does not authorize '${requestPath}'.`,
      startMs
    );
  }

  if (
    options.minAmountMicros !== undefined &&
    claims.amt < options.minAmountMicros
  ) {
    return fail(
      "SCOPE_MISMATCH",
      `Receipt amount (${claims.amt}) is below route price (${options.minAmountMicros}).`,
      startMs
    );
  }

  return {
    valid: true,
    claims,
    verifyLatencyMs: measureLatencyMs(startMs),
  };
}
