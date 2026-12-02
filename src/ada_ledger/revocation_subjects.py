"""Typed revocation subjects shared by Python and PostgreSQL.

Every runtime revocation check derives the complete dependency set of a
request from verified material and compares it with the tenant's effective
revocations. The digests below are computed identically by the SQL helpers
``ada_principal_subject_digest_v1``, ``ada_key_subject_digest_v1`` and
``ada_chain_revocation_subjects_v1`` (migration 20261202000200); a test
cross-checks both implementations.

* ``delegation`` — the delegation digest, ``sha256(JCS(signed envelope))``.
* ``key`` — lowercase hex SHA-256 over the RFC 7638 JWK thumbprint input
  ``{"crv":…,"kty":…,"x":…}`` (the hex form of the RFC 7638 thumbprint).
* ``principal`` — ``sha256(JCS({"adae_subject":"principal/1","value":P}))``
  for issuers, delegatees, SPIFFE IDs of workloads and executors.

The three preimage formats are structurally distinct, so digests from
different subject kinds cannot collide.
"""
from __future__ import annotations

import base64
import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .canonical_json import canonicalize_json
from .delegation import delegation_digest
from .trust import jwk_thumbprint, trust_anchor_subject_digest

SUBJECT_DELEGATION = "delegation"
SUBJECT_KEY = "key"
SUBJECT_PRINCIPAL = "principal"

#: subject_type values accepted on signed revocation requests, mapped to the
#: digest space they live in.
SUBJECT_TYPES: Mapping[str, str] = {
    "delegation": SUBJECT_DELEGATION,
    "agent_key": SUBJECT_KEY,
    "issuer_key": SUBJECT_KEY,
    "executor_key": SUBJECT_KEY,
    "organization_key": SUBJECT_KEY,
    "workload_identity_issuer_key": SUBJECT_KEY,
    "trust_anchor_key": SUBJECT_KEY,
    "principal": SUBJECT_PRINCIPAL,
    "issuer": SUBJECT_PRINCIPAL,
    "workload": SUBJECT_PRINCIPAL,
    "executor": SUBJECT_PRINCIPAL,
}


@dataclass(frozen=True, slots=True)
class RevocationSubject:
    kind: str
    digest: str
    label: str
    hop: int | None = None


def principal_subject_digest(principal: str) -> str:
    if not isinstance(principal, str) or not principal:
        raise ValueError("principal must be a non-empty string")
    return hashlib.sha256(
        canonicalize_json({"adae_subject": "principal/1", "value": principal})
    ).hexdigest()


def key_subject_digest(public_jwk: Mapping[str, Any]) -> str:
    thumbprint = jwk_thumbprint(public_jwk)
    raw = base64.urlsafe_b64decode(thumbprint + "=" * (-len(thumbprint) % 4))
    return raw.hex()


def legacy_trust_anchor_subject(public_jwk: Mapping[str, Any]) -> str:
    """The ``sha256:`` form written to ada_revocations by trust-anchor revocation."""
    return trust_anchor_subject_digest(public_jwk)


def chain_revocation_subjects(chain: Sequence[Mapping[str, Any]]) -> tuple[RevocationSubject, ...]:
    """Every subject a (verified) delegation chain depends on, in hop order."""
    subjects: list[RevocationSubject] = []
    for hop, envelope in enumerate(chain):
        payload = envelope["payload"]
        subjects.append(RevocationSubject(SUBJECT_DELEGATION, delegation_digest(envelope), f"delegation:{payload['id']}", hop))
        subjects.append(RevocationSubject(SUBJECT_PRINCIPAL, principal_subject_digest(payload["issuer"]), f"issuer:{payload['issuer']}", hop))
        subjects.append(RevocationSubject(SUBJECT_PRINCIPAL, principal_subject_digest(payload["delegatee"]), f"delegatee:{payload['delegatee']}", hop))
        subjects.append(RevocationSubject(SUBJECT_KEY, key_subject_digest(payload["delegatee_signing_key"]), f"delegatee_key:{payload['delegatee_signing_key'].get('kid')}", hop))
    return tuple(subjects)


def subject_digest_for(subject_type: str, value: Any) -> str:
    """Digest for a revocation request target given its declared type."""
    kind = SUBJECT_TYPES.get(subject_type)
    if kind is None:
        raise ValueError("unsupported revocation subject_type")
    if kind == SUBJECT_PRINCIPAL:
        return principal_subject_digest(value)
    if kind == SUBJECT_KEY:
        return key_subject_digest(value)
    if isinstance(value, Mapping):
        return delegation_digest(value)
    if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        return value
    raise ValueError("delegation subject must be a signed envelope or its digest")


def unique_digests(subjects: Iterable[RevocationSubject | str]) -> list[str]:
    seen: list[str] = []
    for item in subjects:
        digest = item.digest if isinstance(item, RevocationSubject) else item
        if digest not in seen:
            seen.append(digest)
    return sorted(seen)


__all__ = [
    "SUBJECT_DELEGATION",
    "SUBJECT_KEY",
    "SUBJECT_PRINCIPAL",
    "SUBJECT_TYPES",
    "RevocationSubject",
    "chain_revocation_subjects",
    "key_subject_digest",
    "legacy_trust_anchor_subject",
    "principal_subject_digest",
    "subject_digest_for",
    "unique_digests",
]
