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
    "certificate": "certificate",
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


def certificate_subject_digest(x5t_s256: str) -> str:
    """Digest for an X.509 certificate identified by its RFC 8705 ``x5t#S256``."""
    if not isinstance(x5t_s256, str) or not x5t_s256:
        raise ValueError("certificate thumbprint is required")
    raw = base64.urlsafe_b64decode(x5t_s256 + "=" * (-len(x5t_s256) % 4))
    if len(raw) != 32:
        raise ValueError("x5t#S256 must be a base64url SHA-256 digest")
    return hashlib.sha256(b"adae-x5t#S256:" + raw).hexdigest()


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
    if kind == "certificate":
        return certificate_subject_digest(value)
    if isinstance(value, Mapping):
        return delegation_digest(value)
    if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        return value
    raise ValueError("delegation subject must be a signed envelope or its digest")


def cascade_for_chain(
    chain: Sequence[Mapping[str, Any]],
    extra_subjects: Iterable[RevocationSubject],
    revoked: Mapping[str, int],
    *,
    tenant_id: str,
    now_epoch: int,
) -> dict[str, tuple[Any, ...]]:
    """Evaluate revocation impact on each hop with ``compute_revocation_cascade``.

    ``revoked`` maps effective revoked subject digests to their effective time.
    Identity/key subjects are mapped to the delegation nodes that depend on
    them; ancestors cascade to descendants. Workload/executor subjects that
    are not part of the chain affect every node (the request cannot run).
    """
    from .revocation_graph import compute_revocation_cascade

    digests = [delegation_digest(item) for item in chain]
    parents = {digest: (digests[index - 1] if index else None) for index, digest in enumerate(digests)}
    dependency: dict[str, set[str]] = {}
    graph_subject_types: dict[str, str] = {}
    for subject in chain_revocation_subjects(chain):
        if subject.kind != SUBJECT_DELEGATION and subject.hop is not None:
            # A delegatee principal/key at hop h is relied on by hop h and below.
            dependency.setdefault(subject.digest, set()).add(digests[subject.hop])
            if subject.kind == SUBJECT_PRINCIPAL:
                graph_subject_types[subject.digest] = "passport"
            elif subject.kind == SUBJECT_KEY:
                graph_subject_types[subject.digest] = "agent_key"
    for subject in extra_subjects:
        if subject.digest.startswith("sha256:"):
            continue
        dependency.setdefault(subject.digest, set()).add(digests[0])
        if subject.kind == SUBJECT_PRINCIPAL:
            graph_subject_types[subject.digest] = "passport"
        elif subject.kind == SUBJECT_KEY:
            # Extra key dependencies are most commonly root/issuer trust keys;
            # the graph treats all key categories as dependency edges.
            graph_subject_types[subject.digest] = "trust_anchor_key"
        elif subject.kind == "certificate":
            graph_subject_types[subject.digest] = "executor_key"
        else:
            graph_subject_types.setdefault(subject.digest, "passport")
    events = []
    for index, (digest, effective) in enumerate(sorted(revoked.items())):
        raw = digest.removeprefix("sha256:")
        kind = "delegation" if raw in parents else graph_subject_types.get(raw, "agent_key")
        if raw not in parents and raw not in dependency:
            continue
        events.append({"jti": f"r{index}", "iss": "adae-ledger", "tenant_id": tenant_id, "subject_type": kind,
                       "subject_digest": raw, "reason_code": "revoked", "effective_at": effective})
    impacts = compute_revocation_cascade(parents, {k: v for k, v in dependency.items()}, events,
                                         tenant_id=tenant_id, now_epoch=now_epoch)
    return impacts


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
    "cascade_for_chain",
    "certificate_subject_digest",
    "chain_revocation_subjects",
    "key_subject_digest",
    "legacy_trust_anchor_subject",
    "principal_subject_digest",
    "subject_digest_for",
    "unique_digests",
]
