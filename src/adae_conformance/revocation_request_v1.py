# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.revocation_authority import scope_chain_digest
from ada_ledger.revocation_subjects import key_subject_digest, principal_subject_digest

from .runner import Probe


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _public_jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": _b64url(public)}


class _Signer:
    def __init__(self, key: Ed25519PrivateKey, kid: str) -> None:
        self._key = key
        self.kid = kid

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)


def _signed_request(key: Ed25519PrivateKey, kid: str, payload: dict[str, Any]) -> str:
    header = {"alg": "EdDSA", "kid": kid, "typ": "adae-revocation-request+jws"}
    head = _b64url(canonicalize_json(header))
    body = _b64url(canonicalize_json(payload))
    signing_input = f"{head}.{body}".encode("ascii")
    return f"{head}.{body}.{_b64url(key.sign(signing_input))}"


def _fixture(now: datetime) -> dict[str, Any]:
    root = Ed25519PrivateKey.generate()
    a = Ed25519PrivateKey.generate()
    b = Ed25519PrivateKey.generate()
    c = Ed25519PrivateKey.generate()
    tenant = Ed25519PrivateKey.generate()
    rogue = Ed25519PrivateKey.generate()
    root_jwk = _public_jwk(root, "root-key")
    a_jwk = _public_jwk(a, "agent-a-key")
    b_jwk = _public_jwk(b, "agent-b-key")
    c_jwk = _public_jwk(c, "agent-c-key")
    signers = [root, a, b]
    issuers = ["org:acme", "agent:a", "agent:b"]
    delegatees = ["agent:a", "agent:b", "agent:c"]
    delegatee_keys = [a_jwk, b_jwk, c_jwk]
    chain: list[dict[str, Any]] = []
    parent_digest = None
    for hop in range(3):
        payload = {
            "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
            "parent_digest": parent_digest, "hop": hop, "issuer": issuers[hop],
            "issuer_key_id": ["root-key", "agent-a-key", "agent-b-key"][hop],
            "delegatee": delegatees[hop], "audience": ["payments-api"],
            "actions": ["payment:create", "payment:read"], "resources": ["account:123"],
            "not_before": int((now - timedelta(minutes=10)).timestamp()),
            "expires_at": int((now + timedelta(minutes=10)).timestamp()),
            "max_hops": 4 - hop, "max_calls": 10 - 2 * hop,
            "max_spend_minor": 1000 - 200 * hop, "currency": "USD",
            "delegatee_signing_key": delegatee_keys[hop],
        }
        envelope = sign_delegation(payload, signers[hop])
        chain.append(envelope)
        parent_digest = delegation_digest(envelope)
    return {
        "now": now, "chain": chain, "root": root, "root_jwk": root_jwk,
        "a": a, "b": b, "c": c, "tenant": tenant, "rogue": rogue,
        "tenant_jwk": _public_jwk(tenant, "tenant-admin-key"),
        "rogue_jwk": _public_jwk(rogue, "rogue-key"),
        "a_jwk": a_jwk, "b_jwk": b_jwk, "c_jwk": c_jwk,
    }


def _payload(
    *, now: datetime, authority: str, revoker: str, subject_type: str,
    subject_digest: str, chain: list[dict[str, Any]] | None, jti: Any = "request-12345678",
    effective_at: int | None = None, issued_at: int | None = None, expires_at: int | None = None,
    scope_digest: str | None = None, reason_code: str = "key_compromise",
) -> dict[str, Any]:
    issued = int(now.timestamp()) if issued_at is None else issued_at
    return {
        "profile": "adae-revocation-request/1", "tenant_id": "tenant-1", "jti": jti,
        "iss": revoker, "authority": authority, "subject_type": subject_type,
        "subject_digest": subject_digest, "reason_code": reason_code,
        "effective_at": int(now.timestamp()) if effective_at is None else effective_at,
        "scope_chain_digest": scope_digest if scope_digest is not None else (scope_chain_digest(chain) if chain else None),
        "iat": issued, "exp": issued + 300 if expires_at is None else expires_at,
    }


def build_revocation_request_probes() -> list[Probe]:
    """Build isolated signed tenant/delegation revocation-request probes."""
    now = datetime.now(UTC).replace(microsecond=0)
    manifest = json.loads(files("adae_conformance").joinpath("revocation_request_v1.json").read_text(encoding="utf-8"))
    probes: list[Probe] = []
    for spec in manifest["cases"]:
        f = _fixture(now)
        chain = f["chain"]
        scope_digest = scope_chain_digest(chain)
        child_digest = delegation_digest(chain[2])
        principal_c = principal_subject_digest("agent:c")
        key_c = key_subject_digest(f["c_jwk"])
        root_digest = delegation_digest(chain[0])
        principal_a = principal_subject_digest("agent:a")
        mutation = spec["mutation"]
        authority = "delegation"
        revoker = "agent:a"
        subject_type = "delegation"
        subject_digest = child_digest
        signer = _Signer(f["a"], "agent-a-key")
        context_chain: list[dict[str, Any]] = chain
        context_tenant = "tenant-1"
        context_scope_digest = scope_digest
        tenant_keys = {"tenant-admin-key": f["tenant_jwk"]}
        roots = {"root-key": f["root_jwk"]}
        jti: Any = "request-12345678"
        effective_at: int | None = None
        issued_at: int | None = None
        expires_at: int | None = None
        reason_code = "key_compromise"
        malformed = False

        if mutation == "tenant_valid":
            authority, revoker, subject_type, subject_digest = "tenant", "tenant:admin", "workload", "2" * 64
            signer = _Signer(f["tenant"], "tenant-admin-key")
            context_chain, context_scope_digest = [], None
        elif mutation == "tenant_issuer_mismatch":
            authority, revoker, subject_type, subject_digest = "tenant", "tenant:spoof", "workload", "2" * 64
            signer = _Signer(f["tenant"], "tenant-admin-key")
            context_chain, context_scope_digest = [], None
        elif mutation == "tenant_unregistered_key":
            authority, revoker, subject_type, subject_digest = "tenant", "tenant:rogue", "workload", "2" * 64
            signer = _Signer(f["rogue"], "rogue-key")
            context_chain, context_scope_digest = [], None
        elif mutation == "tenant_scope_digest":
            authority, revoker, subject_type, subject_digest = "tenant", "tenant:admin", "workload", "2" * 64
            signer = _Signer(f["tenant"], "tenant-admin-key")
            context_chain, context_scope_digest = [], "a" * 64
        elif mutation == "delegation_child":
            pass
        elif mutation == "delegation_descendant_principal":
            subject_type, subject_digest = "principal", principal_c
        elif mutation == "delegation_descendant_key":
            subject_type, subject_digest = "agent_key", key_c
        elif mutation == "delegation_ancestor":
            subject_type, subject_digest = "delegation", root_digest
        elif mutation == "delegation_self_principal":
            subject_type, subject_digest = "principal", principal_a
        elif mutation == "delegation_wrong_key":
            signer = _Signer(f["b"], "agent-b-key")
        elif mutation == "delegation_scope_mismatch":
            context_scope_digest = "a" * 64
        elif mutation == "cross_tenant":
            context_tenant = "tenant-other"
        elif mutation == "delegation_tenant_only_subject":
            subject_type, subject_digest = "workload", "3" * 64
        elif mutation == "expired_request":
            issued_at = int((now - timedelta(seconds=700)).timestamp())
            expires_at = int((now - timedelta(seconds=100)).timestamp())
        elif mutation == "future_effective":
            effective_at = int((now + timedelta(seconds=60)).timestamp())
        elif mutation == "invalid_subject_digest":
            subject_digest = "bad"
        elif mutation == "invalid_reason":
            reason_code = "Bad Reason"
        elif mutation == "empty_jti":
            jti = ""
        elif mutation == "oversized_jti":
            jti = "x" * 129
        elif mutation == "expiry_before_iat":
            expires_at = int(now.timestamp()) - 1
        elif mutation == "malformed_jws":
            malformed = True
        elif mutation == "tampered_chain":
            context_chain = [dict(item) for item in chain]
            context_chain[2] = {"payload": dict(chain[2]["payload"]), "signature": chain[2]["signature"]}
            context_chain[2]["payload"]["delegatee"] = "agent:attacker"
            context_scope_digest = scope_chain_digest(context_chain)
        else:
            raise ValueError(f"unknown revocation-request mutation: {mutation}")

        payload = _payload(
            now=now, authority=authority, revoker=revoker, subject_type=subject_type,
            subject_digest=subject_digest, chain=chain if authority == "delegation" else None,
            jti=jti, effective_at=effective_at, issued_at=issued_at, expires_at=expires_at,
            scope_digest=context_scope_digest, reason_code=reason_code,
        )
        if malformed:
            compact = "not-a-compact-jws"
        else:
            compact = _signed_request(signer._key, signer.kid, payload)
        values = {
            "compact_jws": compact, "tenant_id": context_tenant,
            "tenant_authority_keys": tenant_keys,
            "tenant_authority_subjects": {"tenant-admin-key": "tenant:admin"},
            "scope_chain": context_chain,
            "trusted_root_keys": roots, "now": now.isoformat(),
        }
        probes.append(Probe(
            case_id=spec["id"], title=spec["title"], category=spec["category"],
            severity=spec["severity"], expected=spec["expected_decision"],
            requirement=spec["requirement"],
            request={"protocol": manifest["protocol"], "case_id": spec["id"],
                     "operation": "verify_revocation_request", "input": values},
            suite_id=manifest["suite_id"],
        ))
    return probes
