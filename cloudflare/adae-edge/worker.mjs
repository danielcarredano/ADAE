const ACCESS_CERTS_PATH = "/cdn-cgi/access/certs";
const MAX_POST_BYTES = 1_048_576;

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function decodeJsonPart(value) {
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(value)));
}

function constantTimeEqual(left, right) {
  const a = new TextEncoder().encode(left);
  const b = new TextEncoder().encode(right);
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let index = 0; index < a.length; index += 1) difference |= a[index] ^ b[index];
  return difference === 0;
}

async function verifyAccessAssertion(token, env, fetcher = fetch) {
  if (typeof token !== "string" || token.length > 16_384) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  let header;
  let claims;
  try {
    header = decodeJsonPart(parts[0]);
    claims = decodeJsonPart(parts[1]);
  } catch {
    return false;
  }
  if (header === null || typeof header !== "object" || Array.isArray(header)
    || claims === null || typeof claims !== "object" || Array.isArray(claims)) return false;
  if (header.alg !== "RS256" || typeof header.kid !== "string" || header.jku || header.x5u) return false;
  const teamDomain = String(env.CF_ACCESS_TEAM_DOMAIN || "").toLowerCase();
  const audience = String(env.CF_ACCESS_AUD || "");
  if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(teamDomain) || !audience) return false;
  const issuer = `https://${teamDomain}`;
  if (claims.iss !== issuer || !Array.isArray(claims.aud) || !claims.aud.some((item) => typeof item === "string" && constantTimeEqual(item, audience))) return false;
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isInteger(claims.exp) || claims.exp <= now) return false;
  if (claims.nbf !== undefined && (!Number.isInteger(claims.nbf) || claims.nbf > now + 5)) return false;
  if (claims.iat !== undefined && (!Number.isInteger(claims.iat) || claims.iat > now + 5)) return false;
  if (typeof claims.sub !== "string" || !claims.sub) return false;

  let response;
  try {
    response = await fetcher(`${issuer}${ACCESS_CERTS_PATH}`, { method: "GET", headers: { accept: "application/json" } });
  } catch {
    return false;
  }
  if (!response.ok) return false;
  let keySet;
  try {
    keySet = await response.json();
  } catch {
    return false;
  }
  const jwk = Array.isArray(keySet.keys) ? keySet.keys.find((key) => key.kid === header.kid && key.kty === "RSA" && key.use !== "enc") : undefined;
  if (!jwk) return false;
  try {
    const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, decodeBase64Url(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  } catch {
    return false;
  }
}

function jsonError(status, code) {
  return new Response(JSON.stringify({ error: code }), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

function resolveOrigin(value) {
  let origin;
  try {
    origin = new URL(value);
  } catch {
    throw new Error("ADAE_ORIGIN must be an absolute HTTPS URL");
  }
  if (origin.protocol !== "https:" || origin.pathname !== "/" || origin.username || origin.password || origin.search || origin.hash) {
    throw new Error("ADAE_ORIGIN must be HTTPS and must not contain credentials, query, or fragment");
  }
  return origin;
}

export async function handleRequest(request, env, fetcher = fetch) {
  const incoming = new URL(request.url);
  if (incoming.pathname === "/health/live" && request.method === "GET") {
    return new Response("ok", { headers: { "cache-control": "no-store" } });
  }
  const isMcpRoute = incoming.pathname === "/mcp";
  const isResourceMetadataRoute = incoming.pathname === "/.well-known/oauth-protected-resource/mcp";
  if ((!isMcpRoute && !isResourceMetadataRoute) || (isMcpRoute && !["POST", "GET", "DELETE"].includes(request.method)) || (isResourceMetadataRoute && request.method !== "GET")) return jsonError(404, "not_found");
  const length = Number(request.headers.get("content-length") || "0");
  if (isMcpRoute && request.method === "POST" && length > MAX_POST_BYTES) return jsonError(413, "request_too_large");
  const edgeSecret = env.ADAE_EDGE_SHARED_SECRET;
  if (typeof edgeSecret !== "string" || edgeSecret.length < 32 || Array.from(edgeSecret).some((character) => character.charCodeAt(0) < 33 || character.charCodeAt(0) > 126)) return jsonError(503, "edge_origin_auth_not_configured");
  const assertion = request.headers.get("cf-access-jwt-assertion");
  if (!(await verifyAccessAssertion(assertion, env, fetcher))) return jsonError(401, "access_denied");

  let origin;
  try {
    origin = resolveOrigin(env.ADAE_ORIGIN);
  } catch {
    return jsonError(503, "edge_origin_not_configured");
  }
  origin.pathname = incoming.pathname;
  origin.search = incoming.search;
  const headers = new Headers(request.headers);
  headers.delete("cf-access-jwt-assertion");
  headers.delete("x-adae-edge-authorization");
  headers.set("x-adae-edge-authorization", edgeSecret);
  headers.delete("host");
  for (const name of ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"]) headers.delete(name);
  headers.set("cache-control", "no-store");
  const upstream = new Request(origin, {
    method: request.method,
    headers,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
    redirect: "manual",
    duplex: "half",
  });
  try {
    return await fetcher(upstream);
  } catch {
    return jsonError(502, "origin_unavailable");
  }
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
