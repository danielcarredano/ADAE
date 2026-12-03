"""Real-PostgreSQL fixtures for the hardened request path.

Builds tenants, active trust anchors, signed delegation chains, revocation
consumers (with signed acknowledgements) and verification records against the
Supabase-layout database created by ``conftest.py``.
"""
from __future__ import annotations

import base64
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.revocation_delivery import create_revocation_ack_jws
from ada_ledger.trust import jwk_thumbprint


def public_jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


class KeySigner:
    algorithm = "EdDSA"

    def __init__(self, kid: str, private: Ed25519PrivateKey | None = None) -> None:
        self.private = private or Ed25519PrivateKey.generate()
        self.kid = self.key_id = kid

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature
        try:
            self.private.public_key().verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def public_jwk(self) -> dict[str, str]:
        return public_jwk(self.private, self.kid)


def new_tenant(dsn: str) -> str:
    user_id, tenant_id = uuid.uuid4(), uuid.uuid4()
    with psycopg.connect(dsn) as conn:
        conn.execute(
            "INSERT INTO auth.users(id,aud,role,email,encrypted_password,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) "
            "VALUES(%s,'authenticated','authenticated',%s,'','{}'::jsonb,'{}'::jsonb,now(),now())",
            (user_id, f"{user_id}@example.invalid"),
        )
        conn.execute("INSERT INTO public.ada_tenants(id,display_name,created_by) VALUES(%s,%s,%s)",
                     (tenant_id, f"test-{tenant_id}", user_id))
    return str(tenant_id)


def add_trust_anchor(dsn: str, tenant_id: str, *, key_type: str, subject: str, jwk: dict[str, str],
                     alg: bool = False) -> None:
    stored = dict(jwk, alg="EdDSA") if alg else dict(jwk)
    with psycopg.connect(dsn) as conn:
        conn.execute(
            """INSERT INTO public.ada_trust_anchors(tenant_id,key_id,key_type,subject,public_jwk,
                   valid_from,status,jwk_thumbprint,proof_verified_at,activated_at)
               VALUES(%s,%s,%s,%s,%s::jsonb,now()-interval '1 minute','active',%s,now(),now())""",
            (tenant_id, jwk["kid"], key_type, subject, psycopg.types.json.Jsonb(stored), jwk_thumbprint(jwk)),
        )


def add_principal_policy(dsn: str, tenant_id: str, principal: str, *, authorities: list[str],
                         capabilities: list[str], organization_id: str) -> None:
    with psycopg.connect(dsn) as conn:
        conn.execute(
            """INSERT INTO public.ada_principal_policies(tenant_id,principal_id,authority_subjects,
                   approver_subjects,capability_ceiling,organization_id)
               VALUES(%s,%s,%s::jsonb,'[]'::jsonb,%s::jsonb,%s)""",
            (tenant_id, principal, psycopg.types.json.Jsonb(authorities),
             psycopg.types.json.Jsonb(capabilities), organization_id),
        )


def build_chain(*, principals=("org:acme", "agent:a", "agent:b", "agent:c"), actions=("payment:create",),
                resources=("account:123",), audience=("payments-api",), ceilings=((10, 1000), (8, 800), (5, 500)),
                currency="USD", lifetime=timedelta(hours=1), now: datetime | None = None,
                root_signer: KeySigner | None = None, overrides: dict[int, dict[str, Any]] | None = None):
    """Return (chain, signers) where signers[i] signs hop i and signers[-1] is the terminal delegatee key."""
    now = now or datetime.now(UTC)
    hops = len(principals) - 1
    signers = [root_signer or KeySigner("root-key")] + [KeySigner(f"{principals[i + 1]}-key") for i in range(hops)]
    chain: list[dict[str, Any]] = []
    for hop in range(hops):
        calls, spend = ceilings[min(hop, len(ceilings) - 1)]
        payload = {
            "version": "adae-delegation/1", "id": f"node-{hop}-{uuid.uuid4().hex[:8]}", "root_id": "root-1",
            "parent_digest": delegation_digest(chain[-1]) if chain else None, "hop": hop,
            "issuer": principals[hop], "issuer_key_id": signers[hop].kid, "delegatee": principals[hop + 1],
            "audience": list(audience), "actions": list(actions), "resources": list(resources),
            "not_before": int((now - timedelta(minutes=5)).timestamp()),
            "expires_at": int((now + lifetime - timedelta(minutes=hop)).timestamp()),
            "max_hops": 4 - hop if hop < 4 else 0, "max_calls": calls, "max_spend_minor": spend,
            "currency": currency, "delegatee_signing_key": signers[hop + 1].public_jwk(),
        }
        payload.update((overrides or {}).get(hop, {}))
        chain.append(sign_delegation(payload, signers[hop].private))
    return chain, signers


def verification_record(tenant_id: str, consumer_id: str, *, label: str = "") -> dict[str, Any]:
    result_json = {"profile": "adae-test/1", "tenant_id": tenant_id, "label": label or uuid.uuid4().hex}
    return {
        "bundle_digest": sha256_json({"bundle": result_json}),
        "profile_version": "adae-test/1",
        "trust_policy_version": "test-policy/1",
        "result_digest": sha256_json(result_json),
        "result_json": result_json,
        "spiffe_identity": {
            "spiffe_id": consumer_id,
            "svid_expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp()),
            "svid_audience": ["adae-mcp-executor"],
        },
    }


async def register_consumer(ledger, tenant_id: str, consumer_id: str) -> KeySigner:
    signer = KeySigner(f"{consumer_id}#ack")
    await ledger.register_revocation_consumer(
        tenant_id=tenant_id, consumer_id=consumer_id, display_name="test consumer",
        key_id=signer.kid, public_jwk=dict(signer.public_jwk(), alg="EdDSA"),
    )
    return signer


async def ack_all(ledger, tenant_id: str, consumer_id: str, signer: KeySigner) -> None:
    while True:
        claims = await ledger.claim_revocation_deliveries(
            tenant_id=tenant_id, consumer_id=consumer_id, worker_id="test-worker", batch_size=50,
        )
        if not claims:
            return
        for claim in claims:
            ack = create_revocation_ack_jws(
                signer=signer, key_id=signer.kid, tenant_id=tenant_id, consumer_id=consumer_id,
                event_digest=claim.event.event_digest, consumer_epoch=claim.event.epoch,
            )
            await ledger.complete_revocation_delivery(
                claim=claim, ack_digest=sha256_json({"ack": ack}), signed_ack=ack,
            )


async def revoke(ledger, tenant_id: str, digest: str, *, reason: str = "security_test") -> int:
    epoch = await ledger.get_revocation_epoch(tenant_id=tenant_id)
    result = await ledger.append_revocation_event(
        tenant_id=tenant_id, expected_epoch=epoch.epoch, revoked_digest=digest, reason_code=reason,
        effective_at=datetime.now(UTC), event_digest=sha256_json({"revoke": digest, "nonce": uuid.uuid4().hex}),
        signed_event="test-signed-revocation-event-" + uuid.uuid4().hex,
    )
    return int(result["epoch"])


from ada_ledger.signing import LocalEd25519Signer

RECEIPT_SIGNER = LocalEd25519Signer("adae-test-receipt-key")
