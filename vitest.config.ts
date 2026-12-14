import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
  test: {
    poolOptions: {
      workers: {
        wrangler: { configPath: "./wrangler.toml" },
        miniflare: {
          bindings: {
            GATEWAY_HMAC_SECRET:
              "vitest-test-secret-0123456789abcdef0123456789abcdef0123456789abcdef",
            ORIGIN_SHARED_SECRET: "vitest-origin-shared-secret",
          },
        },
      },
    },
  },
});
