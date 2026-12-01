import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { handleRequest } from "./worker.mjs";

globalThis.crypto ??= webcrypto;

const env = {
  CF_ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com",
  CF_ACCESS_AUD: "adae-edge-audience",
  ADAE_ORIGIN: "https://adae-origin.example.net",
};

async function signedAssertion() {
  const pair = await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  jwk.kid = "test-key";
  jwk.use = "sig";
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const header = encode({ alg: "RS256", typ: "JWT", kid: "test-key" });
  const claims = encode({ iss: "https://example.cloudflareaccess.com", aud: ["adae-edge-audience"], sub: "user-1", exp: Math.floor(Date.now() / 1000) + 60 });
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
  assert.equal(captured.headers.has("cf-access-jwt-assertion"), false);
});

test("does not expose a configurable arbitrary origin", async () => {
  const { token, jwk } = await signedAssertion();
  const badEnv = { ...env, ADAE_ORIGIN: "http://127.0.0.1:8080" };
  const response = await handleRequest(new Request("https://edge.example.net/mcp", { method: "POST", headers: { "cf-access-jwt-assertion": token }, body: "{}" }), badEnv, async (input) => typeof input === "string" ? Response.json({ keys: [jwk] }) : new Response("bad"));
  assert.equal(response.status, 503);
});
