import { env, fetchMock, SELF } from "cloudflare:test";
import { afterEach, describe, expect, it } from "vitest";
import { HEADERS, PROTOCOL_VERSION } from "../src/config/index.js";
import { signReceiptToken } from "../src/crypto/index.js";
import worker from "../src/index.js";
import type {
  DemoMintResponse,
  Env,
  PaymentChallenge,
  ReceiptClaims,
} from "../src/types/index.js";

const BROWSER_HEADERS = {
  "User-Agent":
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
  Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  "Accept-Language": "en-US,en;q=0.9",
  "Sec-Fetch-Mode": "navigate",
};

const BOT_HEADERS = {
  "User-Agent": "GPTBot/1.0 (+https://openai.com/gptbot)",
  Accept: "application/json",
};

afterEach(() => {
  fetchMock.deactivate();
});

describe("edge-402-gateway", () => {
  it("serves health diagnostics on GET /health", async () => {
    const res = await SELF.fetch("https://gateway.example.com/health");
    expect(res.status).toBe(200);

    const body = (await res.json()) as Record<string, unknown>;
    expect(body["status"]).toBe("ok");
    expect(body["protocol"]).toBe(PROTOCOL_VERSION);
    expect(body["originMode"]).toBe("mock");
  });

  it("allows public routes without gating", async () => {
    const res = await SELF.fetch("https://gateway.example.com/public/status", {
      headers: BOT_HEADERS,
    });
    expect(res.status).toBe(200);
    expect(res.headers.get(HEADERS.EDGE_DECISION)).toBe("ALLOW_PUBLIC");
  });

  it("passes human browser traffic through protected routes", async () => {
    const res = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: BROWSER_HEADERS,
    });

    expect(res.status).toBe(200);
    expect(res.headers.get(HEADERS.EDGE_DECISION)).toBe("ALLOW_HUMAN");
    expect(res.headers.get(HEADERS.TRAFFIC_CLASS)).toBe("human");

    const body = (await res.json()) as Record<string, unknown>;
    expect(body["servedBy"]).toBe("edge-402-mock-origin");
  });

  it("issues HTTP 402 Payment Required challenge to automated crawlers/clients", async () => {
    const res = await SELF.fetch("https://gateway.example.com/v1/data/premium", {
      headers: BOT_HEADERS,
    });

    expect(res.status).toBe(402);
    expect(res.headers.get(HEADERS.EDGE_DECISION)).toBe("CHALLENGE_402");
    expect(res.headers.get(HEADERS.TRAFFIC_CLASS)).toBe("automated");
    expect(res.headers.get(HEADERS.PAYMENT_AMOUNT_MICROS)).toBe("5000");
    expect(res.headers.get(HEADERS.CHALLENGE_NONCE)).toBeTruthy();
    expect(res.headers.get(HEADERS.PAYMENT_REQUIRED)).toContain(PROTOCOL_VERSION);

    const payload = (await res.json()) as PaymentChallenge;
    expect(payload.status).toBe(402);
    expect(payload.error).toBe("payment_required");
    expect(payload.challenge.path).toBe("/v1/data/premium");
    expect(payload.challenge.amountUsdMicros).toBe(5000);
    expect(payload.instructions.receiptHeader).toBe(HEADERS.PAYMENT_RECEIPT);
  });

  it("mints a valid demo receipt via POST /v1/demo/mint and unlocks protected origin access", async () => {
    const challengeRes = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: { "User-Agent": "curl/8.7.1" },
    });
    expect(challengeRes.status).toBe(402);
    const challenge = (await challengeRes.json()) as PaymentChallenge;

    const mintRes = await SELF.fetch("https://gateway.example.com/v1/demo/mint", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        nonce: challenge.challenge.nonce,
        path: "/v1/data/sample",
        clientLabel: "vitest-agent",
      }),
    });

    expect(mintRes.status).toBe(200);
    expect(mintRes.headers.get(HEADERS.EDGE_DECISION)).toBe("DEMO_MINT");
    const minted = (await mintRes.json()) as DemoMintResponse;
    expect(minted.claims.jti).toBe(challenge.challenge.nonce);
    expect(minted.claims.amt).toBe(1000);

    const unlockedRes = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
      },
    });

    expect(unlockedRes.status).toBe(200);
    expect(unlockedRes.headers.get(HEADERS.EDGE_DECISION)).toBe("ALLOW_PAID");
    expect(unlockedRes.headers.get(HEADERS.TRAFFIC_CLASS)).toBe("paid_agent");
    expect(Number(unlockedRes.headers.get(HEADERS.VERIFY_LATENCY_MS))).toBeGreaterThanOrEqual(0);
    expect(Number(unlockedRes.headers.get(HEADERS.QUOTA_REMAINING))).toBe(29);
  });

  it("rejects tampered and malformed payment receipts", async () => {
    const mintRes = await SELF.fetch("https://gateway.example.com/v1/demo/mint", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "/v1/data/sample" }),
    });
    const minted = (await mintRes.json()) as DemoMintResponse;

    const [payloadB64, sigB64] = minted.receipt.split(".");
    const flippedLastChar = sigB64!.endsWith("A") ? "B" : "A";
    const tamperedReceipt = `${payloadB64}.${sigB64!.slice(0, -1)}${flippedLastChar}`;

    const tamperedRes = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: tamperedReceipt,
      },
    });

    expect(tamperedRes.status).toBe(401);
    expect(tamperedRes.headers.get(HEADERS.EDGE_DECISION)).toBe("REJECT_INVALID_TOKEN");

    const malformedRes = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: "not-a-valid-token",
      },
    });
    expect(malformedRes.status).toBe(401);
    expect(malformedRes.headers.get(HEADERS.EDGE_DECISION)).toBe("REJECT_INVALID_TOKEN");
  });

  it("rejects expired receipts", async () => {
    const nowSeconds = Math.floor(Date.now() / 1000);
    const expiredClaims: ReceiptClaims = {
      ver: "v1",
      jti: "expired-nonce-123456",
      sub: "agent:expired",
      scope: "/v1/data/sample",
      amt: 1000,
      iat: nowSeconds - 600,
      exp: nowSeconds - 10,
      mode: "single-use",
    };

    const expiredToken = await signReceiptToken(
      expiredClaims,
      env.GATEWAY_HMAC_SECRET
    );

    const res = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: expiredToken,
      },
    });

    expect(res.status).toBe(401);
    expect(res.headers.get(HEADERS.EDGE_DECISION)).toBe("REJECT_EXPIRED_TOKEN");
  });

  it("rejects scope mismatch and price downgrade attempts", async () => {
    const mintRes = await SELF.fetch("https://gateway.example.com/v1/demo/mint", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "/v1/data/sample" }),
    });
    const minted = (await mintRes.json()) as DemoMintResponse;

    const wrongPathRes = await SELF.fetch(
      "https://gateway.example.com/v1/data/premium",
      {
        headers: {
          ...BOT_HEADERS,
          [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
        },
      }
    );
    expect(wrongPathRes.status).toBe(403);
    expect(wrongPathRes.headers.get(HEADERS.EDGE_DECISION)).toBe(
      "REJECT_SCOPE_MISMATCH"
    );

    // Wildcard token minted at standard price must still fail premium route's higher price floor
    const nowSeconds = Math.floor(Date.now() / 1000);
    const underpaidWildcard = await signReceiptToken(
      {
        ver: "v1",
        jti: "wildcard-underpaid-01",
        sub: "agent:wildcard",
        scope: "/v1/data/*",
        amt: 1000,
        iat: nowSeconds,
        exp: nowSeconds + 300,
        mode: "single-use",
      },
      env.GATEWAY_HMAC_SECRET
    );

    const downgradeRes = await SELF.fetch(
      "https://gateway.example.com/v1/data/premium",
      {
        headers: {
          ...BOT_HEADERS,
          [HEADERS.PAYMENT_RECEIPT]: underpaidWildcard,
        },
      }
    );
    expect(downgradeRes.status).toBe(403);
    expect(downgradeRes.headers.get(HEADERS.EDGE_DECISION)).toBe(
      "REJECT_SCOPE_MISMATCH"
    );
  });

  it("rejects replayed single-use receipts via KV nonce protection", async () => {
    const mintRes = await SELF.fetch("https://gateway.example.com/v1/demo/mint", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: "/v1/data/sample", clientLabel: "replay-bot" }),
    });
    const minted = (await mintRes.json()) as DemoMintResponse;

    const first = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
      },
    });
    expect(first.status).toBe(200);
    expect(first.headers.get(HEADERS.EDGE_DECISION)).toBe("ALLOW_PAID");

    const replay = await SELF.fetch("https://gateway.example.com/v1/data/sample", {
      headers: {
        ...BOT_HEADERS,
        [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
      },
    });
    expect(replay.status).toBe(401);
    expect(replay.headers.get(HEADERS.EDGE_DECISION)).toBe("REJECT_REPLAY");
  });

  it("enforces KV-backed metered rate limits and returns 429 with Retry-After", async () => {
    const meteredEnv: Env = {
      ...env,
      TOKEN_USAGE_MODE: "metered",
      RATE_LIMIT_MAX_REQUESTS: "2",
      RATE_LIMIT_WINDOW_SECONDS: "60",
    };

    const mintRes = await worker.fetch(
      new Request("https://gateway.example.com/v1/demo/mint", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          path: "/v1/data/sample",
          clientLabel: "metered-client",
        }),
      }),
      meteredEnv
    );
    expect(mintRes.status).toBe(200);
    const minted = (await mintRes.json()) as DemoMintResponse;

    const req = () =>
      new Request("https://gateway.example.com/v1/data/sample", {
        headers: {
          ...BOT_HEADERS,
          [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
        },
      });

    const r1 = await worker.fetch(req(), meteredEnv);
    expect(r1.status).toBe(200);
    expect(r1.headers.get(HEADERS.QUOTA_REMAINING)).toBe("1");

    const r2 = await worker.fetch(req(), meteredEnv);
    expect(r2.status).toBe(200);
    expect(r2.headers.get(HEADERS.QUOTA_REMAINING)).toBe("0");

    const r3 = await worker.fetch(req(), meteredEnv);
    expect(r3.status).toBe(429);
    expect(r3.headers.get(HEADERS.EDGE_DECISION)).toBe("RATE_LIMITED");
    expect(r3.headers.get(HEADERS.QUOTA_REMAINING)).toBe("0");
    expect(Number(r3.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);
  });

  it("proxies authorized requests in proxy mode while stripping payment receipt and adding origin auth", async () => {
    fetchMock.activate();
    fetchMock.disableNetConnect();

    const originPool = fetchMock.get("https://origin.internal.test");
    originPool
      .intercept({ path: "/api/items?limit=5", method: "GET" })
      .reply(200, (opts) => {
        const headers = opts.headers as Record<string, string>;
        expect(headers["x-payment-receipt"]).toBeUndefined();
        expect(headers["x-origin-auth"]).toBe("vitest-origin-shared-secret");
        return JSON.stringify({ upstream: true, ok: true });
      });

    const proxyEnv: Env = {
      ...env,
      ORIGIN_MODE: "proxy",
      UPSTREAM_ORIGIN: "https://origin.internal.test",
    };

    const mintRes = await worker.fetch(
      new Request("https://gateway.example.com/v1/demo/mint", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: "/api/items", clientLabel: "proxy-bot" }),
      }),
      proxyEnv
    );
    const minted = (await mintRes.json()) as DemoMintResponse;

    const proxyRes = await worker.fetch(
      new Request("https://gateway.example.com/api/items?limit=5", {
        headers: {
          ...BOT_HEADERS,
          [HEADERS.PAYMENT_RECEIPT]: minted.receipt,
        },
      }),
      proxyEnv
    );

    expect(proxyRes.status).toBe(200);
    expect(proxyRes.headers.get(HEADERS.EDGE_DECISION)).toBe("ALLOW_PAID");
    const body = (await proxyRes.json()) as Record<string, unknown>;
    expect(body["upstream"]).toBe(true);
  });

  it("respects ALLOW_DEMO_MINT=false and rejects non-POST demo mint requests", async () => {
    const getRes = await SELF.fetch("https://gateway.example.com/v1/demo/mint", {
      method: "GET",
    });
    expect(getRes.status).toBe(405);
    expect(getRes.headers.get("Allow")).toBe("POST");

    const disabledEnv: Env = { ...env, ALLOW_DEMO_MINT: "false" };
    const disabledRes = await worker.fetch(
      new Request("https://gateway.example.com/v1/demo/mint", { method: "POST" }),
      disabledEnv
    );
    expect(disabledRes.status).toBe(403);
  });
});
