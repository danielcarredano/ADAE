import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { handleRequest } from "./worker.mjs";

globalThis.crypto ??= webcrypto;

const env = {
  CF_ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
  CF_ACCESS_AUD: "adae-edge-audience",
  ADAE_ORIGIN: "https://adae-origin.example.net",
  ADAE_EDGE_SHARED_SECRET: "w".repeat(64),
};

async function signedAssertion(claimOverrides = {}) {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwk.kid = "test-key";
  jwk.use = "sig";
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const header = encode({ alg: "RS256", typ: "JWT", kid: "test-key" });
  const claims = encode({ iss: "https://example.cloudflareaccess.com", aud: ["adae-edge-audience"], sub: "user-1", exp: Math.floor(Date.now() / 1000) + 60, ...claimOverrides });
  const input = `${header}.${claims}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, new TextEncoder().encode(input));
  return { token: `${input}.${Buffer.from(signature).toString("base64url")}`, jwk };
}

test("rejects requests without a valid Cloudflare Access assertion", async () => {
  const response = await handleRequest(new Request("https://edge.example.net/mcp", { method: "POST" }), env, async () => new Response("unexpected"));
  assert.equal(response.status, 401);
});

test("only proxies a cryptographically verified Access assertion to the fixed origin", async () => {
  const { token, jwk } = await signedAssertion();
  let captured;
  const response = await handleRequest(new Request("https://edge.example.net/mcp?transport=streamable", {
    method: "POST", headers: { authorization: "Bearer customer-oidc-token", "cf-access-jwt-assertion": token, "content-type": "application/json" }, body: "{}",
  }), env, async (input) => {
    if (typeof input === "string") return Response.json({ keys: [jwk] });
    captured = input;
    return new Response("upstream-ok", { status: 200 });
  });
  assert.equal(response.status, 200);
  assert.equal(await response.text(), "upstream-ok");
  assert.equal(new URL(captured.url).origin, "https://adae-origin.example.net");
  assert.equal(captured.headers.get("authorization"), "Bearer customer-oidc-token");
  assert.equal(captured.headers.get("x-adae-edge-authorization"), env.ADAE_EDGE_SHARED_SECRET);
  assert.equal(captured.headers.has("cf-access-jwt-assertion"), false);
});

test("does not expose a configurable arbitrary origin", async () => {
  const { token, jwk } = await signedAssertion();
  const badEnv = { ...env, ADAE_ORIGIN: "http://127.0.0.1:8080" };
  const response = await handleRequest(new Request("https://edge.example.net/mcp", { method: "POST", headers: { "cf-access-jwt-assertion": token }, body: "{}" }), badEnv, async (input) => typeof input === "string" ? Response.json({ keys: [jwk] }) : new Response("bad"));
  assert.equal(response.status, 503);
});

test("rejects malformed not-before and issued-at claims", async () => {
  for (const claimOverrides of [{ nbf: "later" }, { iat: "now" }]) {
    const { token } = await signedAssertion(claimOverrides);
    const response = await handleRequest(new Request("https://edge.example.net/mcp", {
      method: "POST",
      headers: { "cf-access-jwt-assertion": token },
      body: "{}",
    }), env, async () => Response.json({ keys: [] }));
    assert.equal(response.status, 401);
  }
});

test("does not forward a caller-supplied Host header to the origin", async () => {
  const { token, jwk } = await signedAssertion();
  let captured;
  const response = await handleRequest(new Request("https://edge.example.net/mcp", {
    method: "POST",
    headers: {
      "cf-access-jwt-assertion": token,
      "host": "attacker.example.org",
    },
    body: "{}",
  }), env, async (input) => {
    if (typeof input === "string") return Response.json({ keys: [jwk] });
    captured = input;
    return new Response("ok");
  });
  assert.equal(response.status, 200);
  assert.equal(captured.headers.has("host"), false);
});

test("rejects an ADAE origin containing an unexpected path", async () => {
  const { token, jwk } = await signedAssertion();
  const badEnv = { ...env, ADAE_ORIGIN: "https://adae-origin.example.net/untrusted" };
  const response = await handleRequest(new Request("https://edge.example.net/mcp", {
    method: "POST",
    headers: { "cf-access-jwt-assertion": token },
    body: "{}",
  }), badEnv, async (input) => typeof input === "string" ? Response.json({ keys: [jwk] }) : new Response("bad"));
  assert.equal(response.status, 503);
});


test("refuses to proxy when the private origin secret is missing", async () => {
  const { token } = await signedAssertion();
  const missingSecretEnv = { ...env };
  delete missingSecretEnv.ADAE_EDGE_SHARED_SECRET;
  const response = await handleRequest(new Request("https://edge.example.net/mcp", {
    method: "POST",
    headers: { "cf-access-jwt-assertion": token },
    body: "{}",
  }), missingSecretEnv, async (input) => typeof input === "string" ? Response.json({ keys: [] }) : new Response("bad"));
  assert.equal(response.status, 503);
});

test("proxies only the exact OAuth protected-resource metadata route", async () => {
  const { token, jwk } = await signedAssertion();
  let captured;
  const response = await handleRequest(new Request("https://edge.example.net/.well-known/oauth-protected-resource/mcp", {
    method: "GET",
    headers: { "cf-access-jwt-assertion": token },
  }), env, async (input) => {
    if (typeof input === "string") return Response.json({ keys: [jwk] });
    captured = input;
    return Response.json({ resource: "https://adae-origin.example.net/mcp" });
  });
  assert.equal(response.status, 200);
  assert.equal(new URL(captured.url).pathname, "/.well-known/oauth-protected-resource/mcp");
  assert.equal(captured.headers.get("x-adae-edge-authorization"), env.ADAE_EDGE_SHARED_SECRET);
});

test("rejects non-GET metadata requests and unrelated well-known paths", async () => {
  const { token } = await signedAssertion();
  const options = await handleRequest(new Request("https://edge.example.net/.well-known/oauth-protected-resource/mcp", {
    method: "POST",
    headers: { "cf-access-jwt-assertion": token },
    body: "{}",
  }), env);
  const unrelated = await handleRequest(new Request("https://edge.example.net/.well-known/openid-configuration", {
    method: "GET",
    headers: { "cf-access-jwt-assertion": token },
  }), env);
  assert.equal(options.status, 404);
  assert.equal(unrelated.status, 404);
});

test("returns 401 for assertions whose header or claims are not JSON objects", async () => {
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const header = { alg: "RS256", kid: "test-key" };
  for (const [protectedHeader, claims] of [[null, {}], [header, null], [[], {}], [header, []]]) {
    const response = await handleRequest(new Request("https://edge.example.net/mcp", {
      headers: { "cf-access-jwt-assertion": `${encode(protectedHeader)}.${encode(claims)}.AA` },
    }), env, async () => assert.fail("invalid assertion must not trigger an upstream fetch"));
    assert.equal(response.status, 401);
    assert.deepEqual(await response.json(), { error: "access_denied" });
  }
});
