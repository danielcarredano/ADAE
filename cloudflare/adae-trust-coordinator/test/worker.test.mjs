import { describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { canonicalize } from "../src/worker.mjs";
import AUTH_VECTOR from "./fixtures/cloudflare_trust_v1.json";

const TENANT = "00000000-0000-4000-8000-000000000001";
const OTHER_TENANT = "00000000-0000-4000-8000-000000000002";
const PUBLIC_JWK = {
  kty: "OKP",
  crv: "Ed25519",
  x: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
  kid: "cf-coordinator-test-key-1",
  alg: "EdDSA",
  use: "sig",
};

function stubFor(tenant = TENANT) {
  const id = env.TENANT_TRUST.idFromName(tenant);
  return env.TENANT_TRUST.get(id);
}

function event(epoch, previous = null, suffix = String(epoch)) {
  return {
    tenant_id: TENANT,
    epoch,
    revoked_digest: String(epoch).padStart(64, "0"),
    reason_code: "operator_action",
    effective_at: "2026-12-02T00:00:00Z",
    event_digest: suffix.padStart(64, "0"),
    previous_epoch_digest: previous,
    signed_event: `signed-source-event-${epoch}-${suffix}`,
    created_at: "2026-12-02T00:00:01Z",
  };
}

function decodeJws(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("not compact JWS");
  return JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
}

async function signedRequest(path, method, payload) {
  const body = payload === undefined ? "" : JSON.stringify(payload);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const bodyDigest = Buffer.from(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)),
  ).toString("hex");
  const message = `${timestamp}\n${method}\n${path}\n${bodyDigest}`;
  const rawKey = Buffer.from("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=", "base64");
  const hmacKey = await crypto.subtle.importKey("raw", rawKey, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = Buffer.from(await crypto.subtle.sign("HMAC", hmacKey, new TextEncoder().encode(message))).toString("hex");
  return new Request(`https://coordinator.example${path}`, {
    method,
    headers: {
      "x-adae-request-timestamp": timestamp,
      "x-adae-request-signature": signature,
      ...(payload === undefined ? {} : { "content-type": "application/json" }),
    },
    ...(payload === undefined ? {} : { body }),
  });
}

async function verifyEd25519(token, expectedType) {
  const [protectedPart, payloadPart, signaturePart] = token.split(".");
  const header = JSON.parse(Buffer.from(protectedPart, "base64url").toString("utf8"));
  const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
  expect(header.alg).toBe("EdDSA");
  expect(header.kid).toBe(PUBLIC_JWK.kid);
  expect(header.typ).toBe(expectedType);
  const raw = Buffer.from(PUBLIC_JWK.x.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  const publicKey = await crypto.subtle.importKey("raw", raw, { name: "Ed25519" }, false, ["verify"]);
  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    publicKey,
    Buffer.from(signaturePart, "base64url"),
    new TextEncoder().encode(`${protectedPart}.${payloadPart}`),
  );
  expect(valid).toBe(true);
  return payload;
}

describe("ADAE tenant trust coordinator", () => {
  it("matches the shared cross-runtime HMAC and canonical JSON vector", async () => {
    const body = new TextEncoder().encode(canonicalize(AUTH_VECTOR.body));
    const bodyDigest = Buffer.from(await crypto.subtle.digest("SHA-256", body)).toString("hex");
    expect(new TextDecoder().decode(body)).toBe(AUTH_VECTOR.canonical_body);
    expect(bodyDigest).toBe(AUTH_VECTOR.body_sha256);
    const secret = Buffer.from(AUTH_VECTOR.secret_base64, "base64");
    const key = await crypto.subtle.importKey(
      "raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
    );
    const signature = Buffer.from(await crypto.subtle.sign(
      "HMAC",
      key,
      new TextEncoder().encode(AUTH_VECTOR.signing_input),
    )).toString("hex");
    expect(signature).toBe(AUTH_VECTOR.signature_hex);
  });

  it("accepts consecutive revocation epochs and emits a registered-key JWS acknowledgement", async () => {
    const stub = stubFor();
    const first = event(1);
    const second = event(2, first.event_digest);
    const resultOne = await stub.applyRevocation(TENANT, first);
    const resultTwo = await stub.applyRevocation(TENANT, second);
    expect(resultOne.applied_epoch).toBe(1);
    expect(resultTwo.applied_epoch).toBe(2);
    expect(await stub.isRevoked(TENANT, first.revoked_digest)).toMatchObject({ revoked: true, epoch: 1 });
    const ack = await verifyEd25519(resultTwo.signed_ack, "adae-revocation-ack+jws");
    expect(ack).toMatchObject({
      profile: "adae-revocation-ack/1",
      tenant_id: TENANT,
      consumer_id: "cf-tenant-coordinator-test",
      event_digest: second.event_digest,
      consumer_epoch: 2,
    });
  });

  it("treats an exact epoch delivery retry as idempotent but rejects a same-epoch fork", async () => {
    const stub = stubFor("tenant-idempotence");
    const first = { ...event(1), tenant_id: "tenant-idempotence" };
    const initial = await stub.applyRevocation("tenant-idempotence", first);
    const retry = await stub.applyRevocation("tenant-idempotence", first);
    expect(retry.idempotent).toBe(true);
    expect(decodeJws(retry.signed_ack).event_digest).toBe(first.event_digest);
    expect(initial.applied_epoch).toBe(1);
    const fork = { ...first, event_digest: "f".repeat(64), signed_event: "different-signed-event" };
    const rejected = await stub.applyRevocation("tenant-idempotence", fork);
    expect(rejected).toMatchObject({ rejected: true, error_code: "revocation_epoch_conflict_or_fork", status: 409 });
  });

  it("rejects epoch gaps, rollback and broken predecessor links without advancing head", async () => {
    const stub = stubFor("tenant-gap");
    const first = { ...event(1), tenant_id: "tenant-gap" };
    const gap = await stub.applyRevocation("tenant-gap", { ...event(2), tenant_id: "tenant-gap" });
    expect(gap).toMatchObject({ rejected: true, error_code: "revocation_sequence_gap_or_rollback", status: 409 });
    await stub.applyRevocation("tenant-gap", first);
    const skipped = await stub.applyRevocation("tenant-gap", { ...event(3, first.event_digest), tenant_id: "tenant-gap" });
    expect(skipped).toMatchObject({ rejected: true, error_code: "revocation_sequence_gap_or_rollback", status: 409 });
    const broken = await stub.applyRevocation("tenant-gap", { ...event(2, "f".repeat(64)), tenant_id: "tenant-gap" });
    expect(broken).toMatchObject({ rejected: true, error_code: "revocation_predecessor_chain_mismatch", status: 409 });
    expect(await stub.currentEpoch("tenant-gap")).toBe(1);
  });

  it("never reverses an already-effective revocation with a later-dated duplicate subject event", async () => {
    const stub = stubFor("tenant-revocation-monotonic");
    const subject = "a".repeat(64);
    const first = {
      ...event(1),
      tenant_id: "tenant-revocation-monotonic",
      revoked_digest: subject,
      effective_at: new Date(Date.now() - 60_000).toISOString(),
    };
    const second = {
      ...event(2, first.event_digest),
      tenant_id: "tenant-revocation-monotonic",
      revoked_digest: subject,
      effective_at: new Date(Date.now() + 60_000).toISOString(),
    };
    await stub.applyRevocation("tenant-revocation-monotonic", first);
    await stub.applyRevocation("tenant-revocation-monotonic", second);
    expect(await stub.isRevoked("tenant-revocation-monotonic", subject)).toMatchObject({
      revoked: true,
      epoch: 2,
    });
  });

  it("rejects non-canonical timestamp formats in source events", async () => {
    const stub = stubFor("tenant-bad-timestamp");
    const result = await stub.applyRevocation("tenant-bad-timestamp", {
      ...event(1),
      tenant_id: "tenant-bad-timestamp",
      effective_at: "2026-12-02 00:00:00 UTC",
    });
    expect(result).toMatchObject({ rejected: true, error_code: "invalid_effective_at", status: 400 });
  });

  it("keeps separate tenant projections isolated", async () => {
    const a = stubFor("tenant-a");
    const b = stubFor("tenant-b");
    await a.applyRevocation("tenant-a", { ...event(1), tenant_id: "tenant-a" });
    expect(await a.currentEpoch("tenant-a")).toBe(1);
    expect(await b.currentEpoch("tenant-b")).toBe(0);
  });

  it("emits a short-lived signed status snapshot bound to the durable head", async () => {
    const stub = stubFor("tenant-status");
    const first = { ...event(1), tenant_id: "tenant-status" };
    await stub.applyRevocation("tenant-status", first);
    const token = await stub.getStatus("tenant-status");
    const claims = await verifyEd25519(token, "adae-revocation-status+jws");
    expect(claims).toMatchObject({
      profile: "adae-revocation-status/1",
      tenant_id: "tenant-status",
      consumer_id: "cf-tenant-coordinator-test",
      current_epoch: 1,
      latest_event_digest: first.event_digest,
      chain_digest: first.event_digest,
    });
    expect(claims.expires_at - claims.issued_at).toBeLessThanOrEqual(5);
  });

  it("allows only one distinct attempt to claim a tenant action JTI", async () => {
    const stub = stubFor("tenant-replay");
    const input = {
      tenant_id: "tenant-replay",
      action_jti: "a".repeat(64),
      action_digest: "b".repeat(64),
      delegation_digest: "e".repeat(64),
      delegation_digests: ["f".repeat(64), "e".repeat(64)],
      attempt_id: "attempt-0001",
      principal_subject: "spiffe://example.org/agent-a",
      oauth_client_id: "client-1",
      executor_id: "spiffe://example.org/executor",
      retention_until: Math.floor(Date.now() / 1000) + 3600,
    };
    const results = await Promise.all([
      stub.claimReplay("tenant-replay", input),
      stub.claimReplay("tenant-replay", { ...input, attempt_id: "attempt-0002" }),
    ]);
    expect(results.filter((item) => !item.rejected)).toHaveLength(1);
    expect(results.filter((item) => item.rejected)).toHaveLength(1);
    expect(results.find((item) => item.rejected)).toMatchObject({
      error_code: "replay_claim_conflict", status: 409,
    });
  });

  it("reconciles the exact same execution attempt without issuing a second claim identity", async () => {
    const stub = stubFor("tenant-replay-idempotent");
    const input = {
      tenant_id: "tenant-replay-idempotent",
      action_jti: "c".repeat(64),
      action_digest: "d".repeat(64),
      delegation_digest: "e".repeat(64),
      delegation_digests: ["f".repeat(64), "e".repeat(64)],
      attempt_id: "attempt-same",
      principal_subject: "agent-a",
      oauth_client_id: "client-1",
      executor_id: "executor-a",
      retention_until: Math.floor(Date.now() / 1000) + 3600,
    };
    const first = await stub.claimReplay("tenant-replay-idempotent", input);
    const retry = await stub.claimReplay("tenant-replay-idempotent", input);
    const a = await verifyEd25519(first.signed_claim, "adae-replay-claim+jws");
    const b = await verifyEd25519(retry.signed_claim, "adae-replay-claim+jws");
    expect(b.claim_id).toBe(a.claim_id);
    expect(b.expires_at - b.issued_at).toBeLessThanOrEqual(5);
  });

  it("rejects an action when any upstream delegation in its chain has been revoked", async () => {
    const stub = stubFor("tenant-cascade");
    const ancestor = "f".repeat(64);
    await stub.applyRevocation("tenant-cascade", {
      ...event(1),
      tenant_id: "tenant-cascade",
      revoked_digest: ancestor,
    });
    const result = await stub.claimReplay("tenant-cascade", {
      tenant_id: "tenant-cascade",
      action_jti: "a".repeat(64),
      action_digest: "b".repeat(64),
      delegation_digest: "e".repeat(64),
      delegation_digests: [ancestor, "e".repeat(64)],
      attempt_id: "attempt-after-revoke",
      principal_subject: "agent-a",
      oauth_client_id: "client-1",
      executor_id: "executor-a",
      retention_until: Math.floor(Date.now() / 1000) + 3600,
    });
    expect(result).toMatchObject({
      rejected: true,
      error_code: "delegation_chain_revoked",
      status: 409,
    });
  });

  it("rejects a replay claim whose chain digest list does not terminate at the asserted delegation digest", async () => {
    const stub = stubFor("tenant-invalid-chain");
    const result = await stub.claimReplay("tenant-invalid-chain", {
      tenant_id: "tenant-invalid-chain",
      action_jti: "a".repeat(64),
      action_digest: "b".repeat(64),
      delegation_digest: "e".repeat(64),
      delegation_digests: ["f".repeat(64)],
      attempt_id: "attempt-invalid-chain",
      principal_subject: "agent-a",
      oauth_client_id: "client-1",
      executor_id: "executor-a",
      retention_until: Math.floor(Date.now() / 1000) + 3600,
    });
    expect(result).toMatchObject({ rejected: true, error_code: "invalid_delegation_chain", status: 400 });
  });

  it("rejects oversized streamed JSON before parsing or authentication", async () => {
    const request = new Request("https://coordinator.example/internal/v1/tenants/tenant-large/replay-claims", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ payload: "x".repeat(140 * 1024) }),
    });
    const response = await exports.default.fetch(request);
    expect(response.status).toBe(413);
    expect(await response.json()).toMatchObject({ error: "request_too_large" });
  });

  it("authenticates HTTP service requests and rejects a tampered body", async () => {
    const path = `/internal/v1/tenants/${TENANT}/revocations`;
    const payload = event(1);
    const good = await signedRequest(path, "POST", payload);
    const goodResponse = await exports.default.fetch(good);
    expect(goodResponse.status).toBe(200);
    const bad = new Request(`https://coordinator.example${path}`, {
      method: "POST",
      headers: good.headers,
      body: JSON.stringify({ ...payload, event_digest: "e".repeat(64) }),
    });
    const badResponse = await exports.default.fetch(bad);
    expect(badResponse.status).toBe(401);
  });

  it("rejects an unknown route and an expired/future request timestamp", async () => {
    const unknown = await exports.default.fetch(new Request("https://coordinator.example/internal/other"));
    expect(unknown.status).toBe(404);
    const stale = new Request("https://coordinator.example/internal/v1/tenants/tenant-time/status", {
      headers: {
        "x-adae-request-timestamp": String(Math.floor(Date.now() / 1000) - 600),
        "x-adae-request-signature": "0".repeat(64),
      },
    });
    expect((await exports.default.fetch(stale)).status).toBe(401);
  });
});
