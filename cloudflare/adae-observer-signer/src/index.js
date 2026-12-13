const MAX_MESSAGE_BYTES = 4096;
const encoder = new TextEncoder();

function response(status, body) {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: {
      "Cache-Control": "no-store, max-age=0",
      "Content-Type": "application/json; charset=utf-8",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function validKeyId(value) {
  return typeof value === "string" &&
    value.length >= 1 &&
    value.length <= 128 &&
    /^[A-Za-z0-9._:-]+$/.test(value);
}

function getSigningKey(env) {
  const key = env.OBSERVER_SIGNING_KEY;
  const algorithm = env.OBSERVER_ALGORITHM;
  if (typeof SubtleCrypto === "undefined" ||
      typeof SubtleCrypto.supports !== "function" ||
      !SubtleCrypto.supports("sign", algorithm)) {
    throw new Error("the configured Workers runtime does not support the selected ML-DSA signing algorithm");
  }
  if (!key || typeof key !== "object" ||
      key.type !== "private" ||
      key.extractable !== false ||
      key.algorithm?.name !== algorithm ||
      !Array.isArray(key.usages) ||
      key.usages.length !== 1 ||
      key.usages[0] !== "sign") {
    throw new Error("signing key binding is missing or violates the signing-only key policy");
  }
  if (!["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"].includes(algorithm) ||
      !validKeyId(env.OBSERVER_KEY_ID)) {
    throw new Error("observer key metadata is invalid");
  }
  return key;
}

async function authenticated(request, env) {
  if (typeof env.OBSERVER_PROXY_TOKEN !== "string" ||
      env.OBSERVER_PROXY_TOKEN.length < 32) {
    return false;
  }
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) {
    return false;
  }
  const supplied = header.slice(7);
  const expectedBytes = encoder.encode(env.OBSERVER_PROXY_TOKEN);
  const suppliedBytes = encoder.encode(supplied);
  const lengthsMatch = suppliedBytes.byteLength === expectedBytes.byteLength;
  const [expectedDigest, suppliedDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", expectedBytes),
    crypto.subtle.digest("SHA-256", suppliedBytes),
  ]);
  const expected = new Uint8Array(expectedDigest);
  const actual = new Uint8Array(suppliedDigest);
  const digestsMatch = crypto.subtle.timingSafeEqual(expected, actual);
  return (Number(lengthsMatch) & Number(digestsMatch)) === 1;
}

async function consumeRateLimit(env) {
  const limiter = env.OBSERVER_RATE_LIMITER;
  if (!limiter || typeof limiter.limit !== "function") {
    throw new Error("the Cloudflare rate-limit binding is missing");
  }
  const result = await limiter.limit({ key: "adae-observer-signer" });
  if (!result || typeof result.success !== "boolean") {
    throw new Error("the Cloudflare rate-limit binding returned an invalid result");
  }
  return result.success;
}

async function readBoundedBody(request) {
  if (!request.body) {
    throw new Error("missing signing message");
  }
  const declaredLength = request.headers.get("Content-Length");
  if (declaredLength !== null &&
      (!/^\d+$/.test(declaredLength) || Number(declaredLength) > MAX_MESSAGE_BYTES)) {
    throw new Error("signing message exceeds its size limit");
  }
  const reader = request.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.byteLength;
      if (length > MAX_MESSAGE_BYTES) {
        await reader.cancel();
        throw new Error("signing message exceeds its size limit");
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (length < 1) {
    throw new Error("empty signing message");
  }
  const message = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    message.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return message;
}

async function publicKeyResponse(env, key) {
  const publicKey = await crypto.subtle.getPublicKey(key, ["verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", publicKey);
  if (jwk.kty !== "AKP" ||
      jwk.alg !== env.OBSERVER_ALGORITHM ||
      typeof jwk.pub !== "string" ||
      jwk.pub.length === 0 ||
      Object.prototype.hasOwnProperty.call(jwk, "priv")) {
    throw new Error("derived observer public key is not a valid public AKP JWK");
  }
  return response(200, {
    kid: env.OBSERVER_KEY_ID,
    algorithm: env.OBSERVER_ALGORITHM,
    public_key: jwk.pub,
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/v1/public-key" && url.pathname !== "/v1/sign") {
      return response(404, { error: "not_found" });
    }
    if (url.search !== "" || request.method !== (url.pathname === "/v1/sign" ? "POST" : "GET")) {
      return response(405, { error: "method_not_allowed" });
    }
    if (!(await authenticated(request, env))) {
      return response(401, { error: "unauthorized" });
    }
    let withinRateLimit;
    try {
      withinRateLimit = await consumeRateLimit(env);
    } catch {
      return response(503, { error: "rate_limiter_unavailable" });
    }
    if (!withinRateLimit) {
      return response(429, { error: "rate_limited" });
    }
    try {
      const key = getSigningKey(env);
      if (url.pathname === "/v1/public-key") {
        return await publicKeyResponse(env, key);
      }
      if (request.headers.get("Content-Type") !== "application/octet-stream" ||
          request.headers.has("Content-Encoding")) {
        return response(415, { error: "unsupported_media_type" });
      }
      if (request.headers.get("X-ADAE-Observer-KID") !== env.OBSERVER_KEY_ID ||
          request.headers.get("X-ADAE-Algorithm") !== env.OBSERVER_ALGORITHM) {
        return response(400, { error: "observer_key_mismatch" });
      }
      const message = await readBoundedBody(request);
      const signature = await crypto.subtle.sign(env.OBSERVER_ALGORITHM, key, message);
      return response(200, {
        kid: env.OBSERVER_KEY_ID,
        algorithm: env.OBSERVER_ALGORITHM,
        signature: encodeBase64URL(new Uint8Array(signature)),
      });
    } catch {
      return response(503, { error: "observer_signer_unavailable" });
    }
  },
};

function encodeBase64URL(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
