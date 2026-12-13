import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          ADAE_EMIT_WORKER_INTEROP_VECTOR: process.env.ADAE_EMIT_WORKER_INTEROP_VECTOR === "1" ? "1" : "0",
        },
      },
    }),
  ],
  test: {
    include: ["test/runtime.test.mjs"],
    testTimeout: 60000,
    hookTimeout: 60000,
  },
});
