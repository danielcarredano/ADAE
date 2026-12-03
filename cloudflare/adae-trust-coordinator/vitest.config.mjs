import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          ADAE_COORDINATOR_CONSUMER_ID: "cf-tenant-coordinator-test",
          ADAE_COORDINATOR_KEY_ID: "cf-coordinator-test-key-1",
          ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64: "MC4CAQAwBQYDK2VwBCIEIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f",
          ADAE_COORDINATOR_HMAC_KEY_B64: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
        }
      }
    })
  ],
  test: {
    include: ["test/**/*.test.mjs"],
    testTimeout: 15000,
    hookTimeout: 15000
  }
});
