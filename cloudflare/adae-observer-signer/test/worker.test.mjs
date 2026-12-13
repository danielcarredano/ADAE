import test from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.js";

const token = "t".repeat(48);

function request(path = "/v1/public-key", authorization = `Bearer ${token}`) {
  return new Request(`https://signer.example.workers.dev${path}`, {
    method: path === "/v1/sign" ? "POST" : "GET",
    headers: authorization === null ? {} : { Authorization: authorization },
  });
}

function environment(limitResult, calls, extra = {}) {
  return {
    OBSERVER_PROXY_TOKEN: token,
    OBSERVER_KEY_ID: "adae-observer-stg-2026-12",
    OBSERVER_ALGORITHM: "ML-DSA-65",
    OBSERVER_RATE_LIMITER: {
      async limit(input) {
        calls.push(input);
        if (limitResult instanceof Error) throw limitResult;
        return limitResult;
      },
    },
    ...extra,
  };
}

test("unauthenticated callers do not consume the signer quota", async () => {
  const calls = [];
  const response = await worker.fetch(request("/v1/public-key", "Bearer wrong"), environment({ success: true }, calls));
  assert.equal(response.status, 401);
  assert.deepEqual(calls, []);
});

test("the native limiter uses one stable key after bearer authentication", async () => {
  const calls = [];
  const response = await worker.fetch(request(), environment({ success: true }, calls));
  assert.deepEqual(calls, [{ key: "adae-observer-signer" }]);
  // No real ML-DSA private key is provided in this unit test, so the next
  // stage must fail closed after the limiter has accepted the request.
  assert.equal(response.status, 503);
});

test("rate-limited requests return 429 before any signing-key access", async () => {
  const calls = [];
  const response = await worker.fetch(request("/v1/sign"), environment({ success: false }, calls));
  assert.equal(response.status, 429);
  assert.deepEqual(calls, [{ key: "adae-observer-signer" }]);
  assert.deepEqual(await response.json(), { error: "rate_limited" });
});

test("missing limiter binding fails closed", async () => {
  const calls = [];
  const env = environment({ success: true }, calls);
  delete env.OBSERVER_RATE_LIMITER;
  const response = await worker.fetch(request(), env);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "rate_limiter_unavailable" });
});

test("limiter failures fail closed", async () => {
  const calls = [];
  const response = await worker.fetch(request(), environment(new Error("provider unavailable"), calls));
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "rate_limiter_unavailable" });
  assert.deepEqual(calls, [{ key: "adae-observer-signer" }]);
});

test("malformed limiter responses fail closed", async () => {
  const calls = [];
  const response = await worker.fetch(request(), environment({}, calls));
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "rate_limiter_unavailable" });
});
