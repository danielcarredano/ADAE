import { DurableObject } from "cloudflare:workers";

const encoder = new TextEncoder();
const HEX_256 = /^[a-f0-9]{64}$/;
const REASON = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_BODY_BYTES = 128 * 1024;
const MAX_CLOCK_SKEW_SECONDS = 30;
const DEFAULT_STATUS_TTL_SECONDS = 5;
const MAX_STATUS_TTL_SECONDS = 5;
const MAX_REPLAY_RETENTION_SECONDS = 7 * 24 * 60 * 60;

export class CoordinatorError extends Error {
  constructor(code, status = 400) {
    super(code);
    this.name = "CoordinatorError";
    this.code = code;
    this.status = status;
  }
}

export function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
      throw new CoordinatorError("non_canonical_number", 400);
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(",")}}`;
  }
  throw new CoordinatorError("invalid_json_value", 400);
}

function bytesToHex(bytes) {
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(value) {
  if (typeof value !== "string" || value.length % 2 !== 0 || !/^[a-f0-9]+$/i.test(value)) {
    throw new CoordinatorError("invalid_signature_encoding", 401);
  }
  const result = new Uint8Array(value.length / 2);
  for (let index = 0; index < result.length; index += 1) {
    result[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return result;
}

function base64ToBytes(value, field) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) {
    throw new CoordinatorError(`invalid_${field}`, 503);
  }
  try {
    const raw = atob(value);
    const bytes = Uint8Array.from(raw, (character) => character.charCodeAt(0));
    if (bytes.length === 0) throw new Error("empty");
    return bytes;
  } catch {
    throw new CoordinatorError(`invalid_${field}`, 503);
  }
}

function bytesToBase64Url(bytes) {
  let binary = "";
  for (const value of bytes) binary += String.fromCharCode(value);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

async function sha256Hex(value) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}

function requiredEnv(env) {
  for (const key of ["ADAE_COORDINATOR_CONSUMER_ID", "ADAE_COORDINATOR_KEY_ID", "ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64"]) {
    if (typeof env[key] !== "string" || !env[key].trim()) {
      throw new CoordinatorError("coordinator_signing_not_configured", 503);
    }
  }
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(env.ADAE_COORDINATOR_CONSUMER_ID)) {
    throw new CoordinatorError("coordinator_consumer_id_invalid", 503);
  }
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(env.ADAE_COORDINATOR_KEY_ID)) {
    throw new CoordinatorError("coordinator_key_id_invalid", 503);
  }
}

async function signJws(env, typ, payload) {
  requiredEnv(env);
  const pkcs8 = base64ToBytes(env.ADAE_COORDINATOR_SIGNING_KEY_PKCS8_B64, "signing_key");
  let privateKey;
  try {
    privateKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"],
    );
  } catch {
    throw new CoordinatorError("coordinator_signing_key_invalid", 503);
  }
  const protectedHeader = bytesToBase64Url(encoder.encode(canonicalize({
    alg: "EdDSA",
    kid: env.ADAE_COORDINATOR_KEY_ID,
    typ,
  })));
  const encodedPayload = bytesToBase64Url(encoder.encode(canonicalize(payload)));
  const signingInput = encoder.encode(`${protectedHeader}.${encodedPayload}`);
  const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privateKey, signingInput));
  return `${protectedHeader}.${encodedPayload}.${bytesToBase64Url(signature)}`;
}

async function signAck(env, tenantId, event) {
  const issuedAt = Math.floor(Date.now() / 1000);
  const payload = {
    profile: "adae-revocation-ack/1",
    tenant_id: tenantId,
    consumer_id: env.ADAE_COORDINATOR_CONSUMER_ID,
    event_digest: event.event_digest,
    consumer_epoch: event.epoch,
    issued_at: issuedAt,
    jti: crypto.randomUUID(),
  };
  return signJws(env, "adae-revocation-ack+jws", payload);
}

function validateTenantId(tenantId) {
  if (typeof tenantId !== "string" || tenantId.length < 1 || tenantId.length > 128 || tenantId.includes("/") || tenantId.includes("\\") || tenantId.includes("\0")) {
    throw new CoordinatorError("invalid_tenant_id", 400);
  }
}

function validateEvent(tenantId, event) {
  validateTenantId(tenantId);
  if (!event || typeof event !== "object" || Array.isArray(event)) {
    throw new CoordinatorError("invalid_revocation_event", 400);
  }
  const required = [
    "tenant_id", "epoch", "revoked_digest", "reason_code", "effective_at",
    "event_digest", "previous_epoch_digest", "signed_event", "created_at",
  ];
  if (Object.keys(event).sort().join("|") !== required.sort().join("|")) {
    throw new CoordinatorError("invalid_revocation_event_fields", 400);
  }
  if (event.tenant_id !== tenantId) throw new CoordinatorError("cross_tenant_event", 403);
  if (!Number.isSafeInteger(event.epoch) || event.epoch < 1) throw new CoordinatorError("invalid_revocation_epoch", 400);
  if (!HEX_256.test(event.revoked_digest) || !HEX_256.test(event.event_digest)) {
    throw new CoordinatorError("invalid_revocation_digest", 400);
  }
  if (event.previous_epoch_digest !== null && !HEX_256.test(event.previous_epoch_digest)) {
    throw new CoordinatorError("invalid_previous_epoch_digest", 400);
  }
  if (!REASON.test(event.reason_code)) throw new CoordinatorError("invalid_revocation_reason", 400);
  if (typeof event.signed_event !== "string" || event.signed_event.length < 16 || event.signed_event.length > 65536) {
    throw new CoordinatorError("invalid_signed_event", 400);
  }
  for (const field of ["effective_at", "created_at"]) {
    if (
      typeof event[field] !== "string"
      || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/.test(event[field])
      || !Number.isFinite(Date.parse(event[field]))
    ) {
      throw new CoordinatorError("invalid_" + field, 400);
    }
  }
}

function validateReplayClaim(tenantId, claim) {
  validateTenantId(tenantId);
  if (!claim || typeof claim !== "object" || Array.isArray(claim)) {
    throw new CoordinatorError("invalid_replay_claim", 400);
  }
  if (claim.tenant_id !== tenantId) throw new CoordinatorError("cross_tenant_replay_claim", 403);
  const required = [
    "tenant_id", "action_jti", "action_digest", "delegation_digest", "delegation_digests", "attempt_id",
    "principal_subject", "oauth_client_id", "executor_id", "retention_until",
  ];
  if (Object.keys(claim).sort().join("|") !== required.sort().join("|")) {
    throw new CoordinatorError("invalid_replay_claim_fields", 400);
  }
  if (
    !HEX_256.test(claim.action_jti || "")
    || !HEX_256.test(claim.action_digest || "")
    || !HEX_256.test(claim.delegation_digest || "")
  ) {
    throw new CoordinatorError("invalid_replay_identity", 400);
  }
  if (
    !Array.isArray(claim.delegation_digests)
    || claim.delegation_digests.length < 1
    || claim.delegation_digests.length > 64
    || claim.delegation_digests.some((item) => typeof item !== "string" || !HEX_256.test(item))
    || new Set(claim.delegation_digests).size !== claim.delegation_digests.length
    || claim.delegation_digests.at(-1) !== claim.delegation_digest
  ) {
    throw new CoordinatorError("invalid_delegation_chain", 400);
  }
  for (const field of ["attempt_id", "principal_subject", "oauth_client_id", "executor_id"]) {
    if (typeof claim[field] !== "string" || claim[field].length < 1 || claim[field].length > 512) {
      throw new CoordinatorError("invalid_replay_claim_identity", 400);
    }
  }
  if (!Number.isSafeInteger(claim.retention_until)) {
    throw new CoordinatorError("invalid_replay_retention", 400);
  }
  const now = Math.floor(Date.now() / 1000);
  if (claim.retention_until <= now || claim.retention_until > now + MAX_REPLAY_RETENTION_SECONDS) {
    throw new CoordinatorError("invalid_replay_retention", 400);
  }
}

export class TenantTrustCoordinator extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS tenant_state (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          tenant_id TEXT NOT NULL,
          current_epoch INTEGER NOT NULL,
          latest_event_digest TEXT
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS revocation_events (
          epoch INTEGER PRIMARY KEY,
          event_digest TEXT NOT NULL UNIQUE,
          previous_epoch_digest TEXT,
          revoked_digest TEXT NOT NULL,
          reason_code TEXT NOT NULL,
          effective_at TEXT NOT NULL,
          signed_event TEXT NOT NULL,
          payload_json TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS revoked_subjects (
          subject_digest TEXT PRIMARY KEY,
          latest_epoch INTEGER NOT NULL,
          effective_at TEXT NOT NULL,
          reason_code TEXT NOT NULL,
          event_digest TEXT NOT NULL
        )
      `);
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS replay_claims (
          action_jti TEXT PRIMARY KEY,
          action_digest TEXT NOT NULL,
          delegation_digest TEXT NOT NULL,
          delegation_digests_json TEXT NOT NULL,
          attempt_id TEXT NOT NULL UNIQUE,
          principal_subject TEXT NOT NULL,
          oauth_client_id TEXT NOT NULL,
          executor_id TEXT NOT NULL,
          claim_id TEXT NOT NULL UNIQUE,
          created_at INTEGER NOT NULL,
          retention_until INTEGER NOT NULL
        )
      `);
    });
  }

  _assertTenant(tenantId) {
    validateTenantId(tenantId);
    const row = this.ctx.storage.sql.exec(
      "SELECT tenant_id FROM tenant_state WHERE singleton = 1",
    ).toArray()[0];
    if (row && row.tenant_id !== tenantId) {
      throw new CoordinatorError("tenant_object_binding_mismatch", 403);
    }
    if (!row) {
      this.ctx.storage.sql.exec(
        "INSERT INTO tenant_state(singleton, tenant_id, current_epoch, latest_event_digest) VALUES (1, ?, 0, NULL)",
        tenantId,
      );
      return { tenant_id: tenantId, current_epoch: 0, latest_event_digest: null };
    }
    return row;
  }

  async applyRevocation(tenantId, event) {
    try {
      validateEvent(tenantId, event);
      const payloadJson = canonicalize(event);
      const outcome = this.ctx.storage.transactionSync(() => {
        this._assertTenant(tenantId);
        const current = this.ctx.storage.sql.exec(
          "SELECT current_epoch, latest_event_digest FROM tenant_state WHERE singleton = 1",
        ).one();
        if (event.epoch <= current.current_epoch) {
          const existing = this.ctx.storage.sql.exec(
            "SELECT event_digest, previous_epoch_digest, payload_json FROM revocation_events WHERE epoch = ?",
            event.epoch,
          ).toArray()[0];
          if (
            existing
            && existing.event_digest === event.event_digest
            && existing.previous_epoch_digest === event.previous_epoch_digest
            && existing.payload_json === payloadJson
          ) {
            return { applied_epoch: current.current_epoch, latest_event_digest: current.latest_event_digest, idempotent: true };
          }
          throw new CoordinatorError("revocation_epoch_conflict_or_fork", 409);
        }
        if (event.epoch !== current.current_epoch + 1) {
          throw new CoordinatorError("revocation_sequence_gap_or_rollback", 409);
        }
        if (event.previous_epoch_digest !== current.latest_event_digest) {
          throw new CoordinatorError("revocation_predecessor_chain_mismatch", 409);
        }
        this.ctx.storage.sql.exec(
          `INSERT INTO revocation_events(
             epoch, event_digest, previous_epoch_digest, revoked_digest,
             reason_code, effective_at, signed_event, payload_json
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          event.epoch,
          event.event_digest,
          event.previous_epoch_digest,
          event.revoked_digest,
          event.reason_code,
          event.effective_at,
          event.signed_event,
          payloadJson,
        );
        this.ctx.storage.sql.exec(
          `INSERT INTO revoked_subjects(subject_digest, latest_epoch, effective_at, reason_code, event_digest)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(subject_digest) DO UPDATE SET
             latest_epoch = excluded.latest_epoch,
             effective_at = CASE
               WHEN julianday(revoked_subjects.effective_at) <= julianday(excluded.effective_at)
               THEN revoked_subjects.effective_at
               ELSE excluded.effective_at
             END,
             reason_code = CASE
               WHEN julianday(revoked_subjects.effective_at) <= julianday(excluded.effective_at)
               THEN revoked_subjects.reason_code
               ELSE excluded.reason_code
             END,
             event_digest = excluded.event_digest`,
          event.revoked_digest,
          event.epoch,
          event.effective_at,
          event.reason_code,
          event.event_digest,
        );
        this.ctx.storage.sql.exec(
          "UPDATE tenant_state SET current_epoch = ?, latest_event_digest = ? WHERE singleton = 1",
          event.epoch,
          event.event_digest,
        );
        return { applied_epoch: event.epoch, latest_event_digest: event.event_digest, idempotent: false };
      });
      const signedAck = await signAck(this.env, tenantId, event);
      return { ...outcome, signed_ack: signedAck };
    } catch (error) {
      if (error instanceof CoordinatorError) {
        return { rejected: true, error_code: error.code, status: error.status };
      }
      throw error;
    }
  }

  currentEpoch(tenantId) {
    this._assertTenant(tenantId);
    const row = this.ctx.storage.sql.exec(
      "SELECT current_epoch FROM tenant_state WHERE singleton = 1",
    ).toArray()[0];
    return row?.current_epoch ?? 0;
  }

  isRevoked(tenantId, subjectDigest) {
    this._assertTenant(tenantId);
    if (!HEX_256.test(subjectDigest || "")) throw new CoordinatorError("invalid_subject_digest", 400);
    const row = this.ctx.storage.sql.exec(
      "SELECT latest_epoch, effective_at, event_digest FROM revoked_subjects WHERE subject_digest = ?",
      subjectDigest,
    ).toArray()[0];
    if (!row || Date.parse(row.effective_at) > Date.now()) return { revoked: false };
    return { revoked: true, epoch: row.latest_epoch, event_digest: row.event_digest };
  }

  async getStatus(tenantId) {
    this._assertTenant(tenantId);
    const row = this.ctx.storage.sql.exec(
      "SELECT current_epoch, latest_event_digest FROM tenant_state WHERE singleton = 1",
    ).toArray()[0];
    const issuedAt = Math.floor(Date.now() / 1000);
    const requestedTtl = Number(this.env.ADAE_COORDINATOR_STATUS_TTL_SECONDS ?? DEFAULT_STATUS_TTL_SECONDS);
    const ttl = Number.isInteger(requestedTtl) ? Math.max(1, Math.min(MAX_STATUS_TTL_SECONDS, requestedTtl)) : DEFAULT_STATUS_TTL_SECONDS;
    const payload = {
      profile: "adae-revocation-status/1",
      tenant_id: tenantId,
      consumer_id: this.env.ADAE_COORDINATOR_CONSUMER_ID,
      current_epoch: row?.current_epoch ?? 0,
      latest_event_digest: row?.latest_event_digest ?? null,
      chain_digest: row?.latest_event_digest ?? null,
      issued_at: issuedAt,
      expires_at: issuedAt + ttl,
      jti: crypto.randomUUID(),
    };
    return signJws(this.env, "adae-revocation-status+jws", payload);
  }

  async claimReplay(tenantId, claim) {
    try {
      validateReplayClaim(tenantId, claim);
      const proposedClaimId = crypto.randomUUID();
      const result = this.ctx.storage.transactionSync(() => {
        this._assertTenant(tenantId);
        const nowMs = Date.now();
        for (const delegationDigest of claim.delegation_digests) {
          const revoked = this.ctx.storage.sql.exec(
            "SELECT latest_epoch, effective_at, event_digest FROM revoked_subjects WHERE subject_digest = ?",
            delegationDigest,
          ).toArray()[0];
          if (revoked && Date.parse(revoked.effective_at) <= nowMs) {
            throw new CoordinatorError("delegation_chain_revoked", 409);
          }
        }
        const existing = this.ctx.storage.sql.exec(
          `SELECT action_digest, delegation_digest, delegation_digests_json, attempt_id,
                  principal_subject, oauth_client_id, executor_id, claim_id, retention_until
           FROM replay_claims WHERE action_jti = ?`,
          claim.action_jti,
        ).toArray()[0];
        if (existing) {
          if (
            existing.action_digest !== claim.action_digest
            || existing.delegation_digest !== claim.delegation_digest
            || existing.delegation_digests_json !== canonicalize(claim.delegation_digests)
            || existing.attempt_id !== claim.attempt_id
            || existing.principal_subject !== claim.principal_subject
            || existing.oauth_client_id !== claim.oauth_client_id
            || existing.executor_id !== claim.executor_id
          ) {
            throw new CoordinatorError("replay_claim_conflict", 409);
          }
          return { claim_id: existing.claim_id, retention_until: existing.retention_until, idempotent: true };
        }
        this.ctx.storage.sql.exec(
          `INSERT INTO replay_claims(
             action_jti, action_digest, delegation_digest, delegation_digests_json, attempt_id,
             principal_subject, oauth_client_id, executor_id, claim_id, created_at, retention_until
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          claim.action_jti,
          claim.action_digest,
          claim.delegation_digest,
          canonicalize(claim.delegation_digests),
          claim.attempt_id,
          claim.principal_subject,
          claim.oauth_client_id,
          claim.executor_id,
          proposedClaimId,
          Math.floor(Date.now() / 1000),
          claim.retention_until,
        );
        return { claim_id: proposedClaimId, retention_until: claim.retention_until, idempotent: false };
      });
      await this.ctx.storage.setAlarm(Date.now() + 60 * 60 * 1000);
      const issuedAt = Math.floor(Date.now() / 1000);
      const payload = {
        profile: "adae-replay-claim/1",
        tenant_id: tenantId,
        action_jti: claim.action_jti,
        action_digest: claim.action_digest,
        delegation_digest: claim.delegation_digest,
        delegation_digests: claim.delegation_digests,
        attempt_id: claim.attempt_id,
        principal_subject: claim.principal_subject,
        oauth_client_id: claim.oauth_client_id,
        executor_id: claim.executor_id,
        claim_id: result.claim_id,
        issued_at: issuedAt,
        expires_at: issuedAt + DEFAULT_STATUS_TTL_SECONDS,
        retention_until: result.retention_until,
        jti: crypto.randomUUID(),
      };
      const signedClaim = await signJws(this.env, "adae-replay-claim+jws", payload);
      return { ...result, signed_claim: signedClaim };
    } catch (error) {
      if (error instanceof CoordinatorError) {
        return { rejected: true, error_code: error.code, status: error.status };
      }
      throw error;
    }
  }

  alarm() {
    const now = Math.floor(Date.now() / 1000);
    this.ctx.storage.sql.exec(
      "DELETE FROM replay_claims WHERE retention_until < ?",
      now,
    );
    const row = this.ctx.storage.sql.exec(
      "SELECT min(retention_until) AS next_expiry FROM replay_claims",
    ).toArray()[0];
    if (row?.next_expiry !== null && row?.next_expiry !== undefined) {
      return this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, row.next_expiry * 1000 + 1000));
    }
    return this.ctx.storage.deleteAlarm();
  }
}

async function verifyServiceRequest(request, env, pathname, bodyText) {
  const secret = env.ADAE_COORDINATOR_HMAC_KEY_B64;
  if (typeof secret !== "string" || !secret) return false;
  const timestamp = request.headers.get("x-adae-request-timestamp");
  const signature = request.headers.get("x-adae-request-signature");
  if (!timestamp || !/^\d{10}$/.test(timestamp) || !signature || !/^[a-f0-9]{64}$/.test(signature)) return false;
  const seconds = Number(timestamp);
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - seconds) > MAX_CLOCK_SKEW_SECONDS) return false;
  let key;
  try {
    const hmacBytes = base64ToBytes(secret, "hmac_key");
    if (hmacBytes.byteLength !== 32) return false;
    key = await crypto.subtle.importKey(
      "raw",
      hmacBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    const bodyDigest = await sha256Hex(bodyText);
    const message = `${timestamp}\n${request.method}\n${pathname}\n${bodyDigest}`;
    return await crypto.subtle.verify(
      "HMAC",
      key,
      hexToBytes(signature),
      encoder.encode(message),
    );
  } catch {
    return false;
  }
}

async function readBodyBounded(request, maximumBytes) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maximumBytes) {
        await reader.cancel();
        throw new CoordinatorError("request_too_large", 413);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const joined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    joined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(joined);
  } catch {
    throw new CoordinatorError("invalid_request_encoding", 400);
  }
}

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "pragma": "no-cache",
    },
  });
}

export async function handleRequest(request, env) {
  const url = new URL(request.url);
  if (url.pathname === "/health/live" && request.method === "GET") {
    return new Response("ok", { headers: { "cache-control": "no-store" } });
  }
  const match = url.pathname.match(/^\/internal\/v1\/tenants\/([^/]+)\/(revocations|status|replay-claims)$/);
  if (!match) return jsonResponse(404, { error: "not_found" });
  let tenantId;
  try {
    tenantId = decodeURIComponent(match[1]);
  } catch {
    return jsonResponse(400, { error: "invalid_tenant_id" });
  }
  const operation = match[2];
  const expectedMethod = operation === "status" ? "GET" : "POST";
  if (request.method !== expectedMethod) return jsonResponse(405, { error: "method_not_allowed" });

  let bodyText = "";
  if (expectedMethod === "POST") {
    const contentType = request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase();
    if (contentType !== "application/json") return jsonResponse(415, { error: "application_json_required" });
    const declaredLengthHeader = request.headers.get("content-length");
    if (declaredLengthHeader !== null) {
      if (!/^\d+$/.test(declaredLengthHeader)) return jsonResponse(400, { error: "invalid_content_length" });
      if (Number(declaredLengthHeader) > MAX_BODY_BYTES) return jsonResponse(413, { error: "request_too_large" });
    }
    try {
      bodyText = await readBodyBounded(request, MAX_BODY_BYTES);
    } catch (error) {
      if (error instanceof CoordinatorError) return jsonResponse(error.status, { error: error.code });
      return jsonResponse(400, { error: "invalid_request_body" });
    }
  }
  if (!(await verifyServiceRequest(request, env, url.pathname, bodyText))) {
    return jsonResponse(401, { error: "service_authentication_failed" });
  }

  try {
    const stubId = env.TENANT_TRUST.idFromName(tenantId);
    const stub = env.TENANT_TRUST.get(stubId);
    if (operation === "status") {
      const statusJws = await stub.getStatus(tenantId);
      return jsonResponse(200, { signed_status: statusJws });
    }
    let payload;
    try {
      payload = JSON.parse(bodyText);
    } catch {
      throw new CoordinatorError("invalid_json_body", 400);
    }
    if (operation === "revocations") {
      const result = await stub.applyRevocation(tenantId, payload);
      if (result?.rejected) return jsonResponse(result.status, { error: result.error_code });
      return jsonResponse(200, result);
    }
    const result = await stub.claimReplay(tenantId, payload);
    if (result?.rejected) return jsonResponse(result.status, { error: result.error_code });
    return jsonResponse(200, result);
  } catch (error) {
    if (error instanceof CoordinatorError) return jsonResponse(error.status, { error: error.code });
    return jsonResponse(503, { error: "coordinator_unavailable" });
  }
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
