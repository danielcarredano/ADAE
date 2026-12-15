import { describe, expect, it } from "vitest";
import { env } from "cloudflare:test";
import worker from "../src/index.js";

const encoder = new TextEncoder();
const TOKEN = "runtime-test-token-".padEnd(48, "x");
const KEY_ID = "adae-runtime-test-key";
const ALGORITHM = "ML-DSA-65";

function makeEnvironment(signingKey, rateCalls = []) {
  return {
    OBSERVER_PROXY_TOKEN: TOKEN,
    OBSERVER_KEY_ID: KEY_ID,
    OBSERVER_ALGORITHM: ALGORITHM,
    OBSERVER_SIGNING_KEY: signingKey,
    OBSERVER_RATE_LIMITER: {
      async limit(input) {
        rateCalls.push(input);
        return { success: true };
      },
    },
  };
}

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

describe("ADAE observer signer in the Cloudflare Workers runtime", () => {
  it("advertises ML-DSA-65 and the timing-safe comparison primitive", () => {
    expect(SubtleCrypto.supports("sign", ALGORITHM)).toBe(true);
    expect(typeof crypto.subtle.timingSafeEqual).toBe("function");
    expect(crypto.subtle.timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 2]))).toBe(true);
    expect(crypto.subtle.timingSafeEqual(new Uint8Array([1, 2]), new Uint8Array([1, 3]))).toBe(false);
  });

  it("signs through the Worker with a non-extractable private sign-only key", async () => {
    const pair = await crypto.subtle.generateKey(ALGORITHM, false, ["sign", "verify"]);
    expect(pair.privateKey.type).toBe("private");
    expect(pair.privateKey.extractable).toBe(false);
    expect(pair.privateKey.usages).toEqual(["sign"]);

    const publicKey = await crypto.subtle.getPublicKey(pair.privateKey, ["verify"]);
    expect(publicKey.type).toBe("public");
    expect(publicKey.usages).toEqual(["verify"]);
    const publicJwk = await crypto.subtle.exportKey("jwk", publicKey);
    expect(publicJwk.kty).toBe("AKP");
    expect(publicJwk.alg).toBe(ALGORITHM);
    expect(publicJwk.pub).toEqual(expect.any(String));
    expect(publicJwk.priv).toBeUndefined();
    await expect(crypto.subtle.exportKey("jwk", pair.privateKey)).rejects.toThrow();

    const rateCalls = [];
    const env = makeEnvironment(pair.privateKey, rateCalls);
    const message = encoder.encode("ADAE ML-DSA-65 runtime interoperability test");
    const request = new Request("https://signer.test/v1/sign", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/octet-stream",
        "X-ADAE-Observer-KID": KEY_ID,
        "X-ADAE-Algorithm": ALGORITHM,
      },
      body: message,
    });

    const response = await worker.fetch(request, env);
    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload.kid).toBe(KEY_ID);
    expect(payload.algorithm).toBe(ALGORITHM);

    const signature = decodeBase64Url(payload.signature);
    expect(await crypto.subtle.verify(ALGORITHM, publicKey, signature, message)).toBe(true);
    expect(await crypto.subtle.verify(ALGORITHM, publicKey, signature, encoder.encode("tampered"))).toBe(false);
    expect(rateCalls).toEqual([{ key: "adae-observer-signer" }]);
  });

  it("serves only the derived public AKP JWK from the public-key endpoint", async () => {
    const pair = await crypto.subtle.generateKey(ALGORITHM, false, ["sign", "verify"]);
    const response = await worker.fetch(
      new Request("https://signer.test/v1/public-key", {
        headers: { Authorization: `Bearer ${TOKEN}` },
      }),
      makeEnvironment(pair.privateKey),
    );

    expect(response.status).toBe(200);
    const payload = await response.json();
    expect(payload).toMatchObject({ kid: KEY_ID, algorithm: ALGORITHM });
    expect(payload.public_key).toEqual(expect.any(String));
    expect(payload.public_key).not.toContain("priv");
  });

  it("fails closed for an extractable signing key", async () => {
    const pair = await crypto.subtle.generateKey(ALGORITHM, true, ["sign", "verify"]);
    const response = await worker.fetch(
      new Request("https://signer.test/v1/public-key", {
        headers: { Authorization: `Bearer ${TOKEN}` },
      }),
      makeEnvironment(pair.privateKey),
    );

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "observer_signer_unavailable" });
  });

  it("imports an AKP JWK as a non-extractable sign-only key", async () => {
    const generated = await crypto.subtle.generateKey(ALGORITHM, true, ["sign", "verify"]);
    const privateJwk = await crypto.subtle.exportKey("jwk", generated.privateKey);
    expect(privateJwk.kty).toBe("AKP");
    expect(privateJwk.alg).toBe(ALGORITHM);
    expect(privateJwk.priv).toEqual(expect.any(String));

    const imported = await crypto.subtle.importKey(
      "jwk",
      privateJwk,
      ALGORITHM,
      false,
      ["sign"],
    );
    expect(imported.type).toBe("private");
    expect(imported.extractable).toBe(false);
    expect(imported.usages).toEqual(["sign"]);
    await expect(crypto.subtle.exportKey("jwk", imported)).rejects.toThrow();

    const signature = await crypto.subtle.sign(ALGORITHM, imported, encoder.encode("import check"));
    const publicKey = await crypto.subtle.getPublicKey(imported, ["verify"]);
    expect(await crypto.subtle.verify(ALGORITHM, publicKey, signature, encoder.encode("import check"))).toBe(true);
  });
});

it("emits a verifier-compatible public-only ML-DSA interop vector", async () => {
  const pair = await crypto.subtle.generateKey(ALGORITHM, false, ["sign", "verify"]);
  const publicKey = await crypto.subtle.getPublicKey(pair.privateKey, ["verify"]);
  const publicJwk = await crypto.subtle.exportKey("jwk", publicKey);
  const message = encoder.encode("ADAE_WORKER_TO_GO_MLDSA65_INTEROP_V1");
  const response = await worker.fetch(
    new Request("https://signer.test/v1/sign", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/octet-stream",
        "X-ADAE-Observer-KID": KEY_ID,
        "X-ADAE-Algorithm": ALGORITHM,
      },
      body: message,
    }),
    makeEnvironment(pair.privateKey),
  );

  expect(response.status).toBe(200);
  const payload = await response.json();
  expect(payload.algorithm).toBe(ALGORITHM);
  const signature = decodeBase64Url(payload.signature);
  expect(await crypto.subtle.verify(ALGORITHM, publicKey, signature, message)).toBe(true);

  let messageBinary = "";
  for (const byte of message) messageBinary += String.fromCharCode(byte);
  const messageEncoded = btoa(messageBinary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  if (env.ADAE_EMIT_WORKER_INTEROP_VECTOR === "1") {
    console.log("ADAE_WORKER_INTEROP_VECTOR:" + JSON.stringify({
      algorithm: ALGORITHM,
      public_key: publicJwk.pub,
      signature: payload.signature,
      message: messageEncoded,
    }));
  }
});

it("emits a verifier-compatible public-only ML-DSA-87 interop vector", async () => {
  const algorithm = "ML-DSA-87";
  expect(SubtleCrypto.supports("sign", algorithm)).toBe(true);
  const pair = await crypto.subtle.generateKey(algorithm, false, ["sign", "verify"]);
  const publicKey = await crypto.subtle.getPublicKey(pair.privateKey, ["verify"]);
  const publicJwk = await crypto.subtle.exportKey("jwk", publicKey);
  const message = encoder.encode("ADAE_WORKER_TO_GO_MLDSA87_INTEROP_V1");
  const workerEnv = { ...makeEnvironment(pair.privateKey), OBSERVER_ALGORITHM: algorithm };
  const response = await worker.fetch(
    new Request("https://signer.test/v1/sign", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${TOKEN}`,
        "Content-Type": "application/octet-stream",
        "X-ADAE-Observer-KID": KEY_ID,
        "X-ADAE-Algorithm": algorithm,
      },
      body: message,
    }),
    workerEnv,
  );
  expect(response.status).toBe(200);
  const payload = await response.json();
  expect(payload.algorithm).toBe(algorithm);
  const signature = decodeBase64Url(payload.signature);
  expect(await crypto.subtle.verify(algorithm, publicKey, signature, message)).toBe(true);

  let messageBinary = "";
  for (const byte of message) messageBinary += String.fromCharCode(byte);
  const messageEncoded = btoa(messageBinary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  if (env.ADAE_EMIT_WORKER_INTEROP_VECTOR === "1") {
    console.log("ADAE_WORKER_INTEROP_VECTOR_87:" + JSON.stringify({
      algorithm,
      public_key: publicJwk.pub,
      signature: payload.signature,
      message: messageEncoded,
    }));
  }
});
