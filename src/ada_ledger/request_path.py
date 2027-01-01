"""The single hardened ADAE request path.

Every acceptance entry point (MCP ``authorize_action``, the RFC 9421 HTTP
bundle, and the low-level ``consume_*`` adapters) funnels into
:meth:`ada_ledger.postgres.PostgresLedger.accept_request`, which runs the steps
below in order and never trusts a caller-supplied digest, ceiling or
dependency list:

1. resolve tenant-scoped, active root-authority keys for the chain's root issuer;
2. verify every Ed25519 signature, parent binding and attenuation rule
   (:func:`ada_ledger.delegation.verify_delegation_chain`) at the request time;
3. derive the revocation dependency set (delegations, principals, keys, the
   root key, the consumer/executor workload and any bound transport identity);
4. call ``public.ada_accept_action_v4`` which, under the tenant revocation lock,
   recomputes the delegation digests from the signed bytes, enforces signed
   ceilings, expiry, the per-request revocation epoch and revocation of every
   subject, consumes the nonce and records the receipt binding.

This module holds the transport-independent pieces (verification and the
request data model). Database execution lives in ``postgres.py``.
"""
from __future__ import annotations

import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any, Protocol

from .canonical_json import canonicalize_json
from .delegation import DelegationChainError, delegation_digest, verify_delegation_chain
from .revocation_subjects import (
    SUBJECT_KEY,
    RevocationSubject,
    chain_revocation_subjects,
    key_subject_digest,
    legacy_trust_anchor_subject,
)

REQUEST_PROFILE = "adae-hardened-request/1"
MAX_CHAIN_LENGTH = 16
_REASON = re.compile(r"adae:([a-z_]{1,64})")


class RequestDenied(RuntimeError):
    """The hardened request path refused a request; ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str | None = None) -> None:
        super().__init__(detail or reason)
        self.reason = reason


def reason_from_database_error(exc: BaseException, default: str) -> str:
    """Extract the stable ``adae:<reason>`` code raised by the hardened SQL."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        match = _REASON.search(str(current))
        if match:
            return match.group(1)
        current = current.__cause__ or current.__context__
    return default


class RootKeyResolver(Protocol):
    async def resolve_delegation_root_keys(self, *, tenant_id: str, issuer: str) -> dict[str, dict[str, str]]: ...


@dataclass(frozen=True, slots=True)
class RevocationEpochClaim:
    """The revocation epoch a caller last observed, and when (Unix seconds)."""

    epoch: int
    observed_at: int

    def __post_init__(self) -> None:
        for name in ("epoch", "observed_at"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise RequestDenied("revocation_epoch_required", f"{name} must be a non-negative integer")

    def as_json(self) -> dict[str, int]:
        return {"epoch": self.epoch, "observed_at": self.observed_at}


@dataclass(frozen=True, slots=True)
class VerifiedDelegationChain:
    tenant_id: str
    envelopes: tuple[Mapping[str, Any], ...]
    canonical_envelopes: tuple[str, ...]
    digests: tuple[str, ...]
    delegation_ids: tuple[str, ...]
    root_issuer: str
    root_key: Mapping[str, str]
    terminal: Mapping[str, Any]
    not_before: int
    not_after: int
    subjects: tuple[RevocationSubject, ...]

    @property
    def terminal_digest(self) -> str:
        return self.digests[-1]

    def ledger_chain(self) -> list[dict[str, str]]:
        return [
            {"delegation_digest": digest, "envelope_canonical": canonical}
            for digest, canonical in zip(self.digests, self.canonical_envelopes, strict=True)
        ]

    def subject_digests(self) -> list[str]:
        return sorted({item.digest for item in self.subjects})


@dataclass(frozen=True, slots=True)
class AcceptanceRequest:
    """Everything the ledger needs to accept one verified action."""

    tenant_id: str
    consumer_id: str
    chain: VerifiedDelegationChain
    action: Mapping[str, Any]
    verification: Mapping[str, Any]
    nonce: str
    nonce_expires_at: datetime
    epoch_claim: RevocationEpochClaim | None
    extra_subjects: tuple[str, ...] = ()
    request_profile: str = REQUEST_PROFILE
    max_epoch_staleness_seconds: int = 5
    execute_within_seconds: int = 300
    attachments: Mapping[str, Any] = field(default_factory=dict)


def validate_amount(amount_minor: Any, currency: Any, terminal_currency: str) -> tuple[int, str]:
    if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) or not 0 <= amount_minor <= 10**24 - 1:
        raise RequestDenied("invalid_amount", "amount_minor must be a non-negative integer")
    if currency is not None and (not isinstance(currency, str) or not re.fullmatch(r"[A-Z]{3}", currency)):
        raise RequestDenied("invalid_currency")
    if currency is not None and currency != terminal_currency:
        raise RequestDenied("currency_mismatch")
    if amount_minor > 0 and currency is None:
        raise RequestDenied("currency_required")
    return amount_minor, currency or terminal_currency


COUNT_HOLDER_DENIED = "count_holder_not_established"
COUNT_HOLDER_OUT_OF_SCOPE = "root audience includes a service whose count this ledger does not hold"


def _audience_value(item: Any) -> bool:
    return isinstance(item, str) and bool(item) and item == item.strip() and not any(c in item for c in "\r\n")


def _is_audience_list(value: Any) -> bool:
    return isinstance(value, Collection) and not isinstance(value, (str, bytes, bytearray, Mapping))


def normalize_count_scope(count_scope: Collection[str] | None) -> frozenset[str] | None:
    """Validate a configured count scope. ``None`` means not configured.

    An empty scope is refused rather than read as "not configured", so a blank
    setting cannot silently fall back to the single-audience default.
    """
    if count_scope is None:
        return None
    if not _is_audience_list(count_scope):
        raise TypeError("count_scope must be a list or set of audience strings")
    items = tuple(count_scope)
    if not items or not all(_audience_value(item) for item in items):
        raise ValueError("count_scope must hold at least one non-empty audience string without surrounding space")
    return frozenset(items)


def normalize_tenant_count_scopes(
    tenant_count_scopes: Mapping[str, Collection[str]] | None,
) -> Mapping[str, frozenset[str]] | None:
    """Validate per-tenant count scopes for a ledger shared by several tenants.

    Each tenant id maps to the audience values whose counts that tenant alone
    holds. No audience value may appear under two tenants. Otherwise both
    tenants could accept the same root and each count it from zero.

    The result is a read-only copy. This check sees only the mapping it is
    given. Every ledger process on one database must use the same mapping.
    """
    if tenant_count_scopes is None:
        return None
    if not isinstance(tenant_count_scopes, Mapping):
        raise TypeError("tenant_count_scopes must map tenant ids to audience lists")
    if not tenant_count_scopes:
        raise ValueError("tenant_count_scopes must name at least one tenant")
    scopes: dict[str, frozenset[str]] = {}
    owner: dict[str, str] = {}
    for tenant_id, scope in tenant_count_scopes.items():
        if not isinstance(tenant_id, str):
            raise TypeError("tenant_count_scopes keys must be tenant id strings")
        if not _audience_value(tenant_id):
            raise ValueError("tenant_count_scopes keys must be non-empty tenant ids without surrounding space")
        if scope is None:
            raise TypeError(f"tenant {tenant_id!r} needs a list or set of audience strings")
        items = normalize_count_scope(scope)
        if items is None:  # pragma: no cover - normalize_count_scope returns None only for None
            raise TypeError(f"tenant {tenant_id!r} needs a list or set of audience strings")
        for audience in items:
            if audience in owner:
                raise ValueError(
                    f"audience {audience!r} is in the count scope of tenants {owner[audience]!r} "
                    f"and {tenant_id!r}; each audience must map to exactly one tenant"
                )
            owner[audience] = tenant_id
        scopes[tenant_id] = items
    return MappingProxyType(scopes)


def check_count_holder(root_audience: Any, count_scope: Collection[str] | None) -> None:
    """Deny unless this ledger is the single holder of the chain's counts.

    Every delegation on the chain is charged, the root included. Audiences only
    narrow, so the root audience lists every service that could accept any
    delegation on the chain. A counter held here is the whole total only when
    no other ledger can charge the same delegation.

    * With a configured ``count_scope``, the whole root audience must be inside
      it.
    * Without one, the root audience must name exactly one service. A root that
      names two or more services could be counted from zero at each of them,
      so it is denied until the operator declares that this ledger holds the
      count for all of them.

    This check cannot see other deployments. The operator must still map each
    audience value to exactly one ledger and one tenant.
    """
    if not _is_audience_list(root_audience):
        raise RequestDenied("invalid_delegation_chain", "root audience must be an array")
    items = tuple(root_audience)
    if not items or not all(isinstance(item, str) and item for item in items):
        raise RequestDenied("invalid_delegation_chain", "root audience must hold non-empty strings")
    audience = frozenset(items)
    scope = normalize_count_scope(count_scope)
    if scope is None:
        if len(audience) != 1:
            raise RequestDenied(
                COUNT_HOLDER_DENIED,
                "root audience names more than one service and no count scope is configured",
            )
        return
    if not audience <= scope:
        raise RequestDenied(
            COUNT_HOLDER_DENIED,
            COUNT_HOLDER_OUT_OF_SCOPE,
        )


async def verify_chain_for_request(
    resolver: RootKeyResolver,
    *,
    tenant_id: str,
    chain: Sequence[Mapping[str, Any]],
    action: str,
    resource: str,
    audience: str,
    now: datetime | None = None,
    count_scope: Collection[str] | None = None,
    check_count: bool = True,
) -> VerifiedDelegationChain:
    """Verify a signed chain against tenant root keys for one exact action.

    ``count_scope`` is the set of audience values whose call and spend counts
    this ledger alone holds. See ``check_count_holder``. A caller that runs
    revocation first may pass ``check_count=False`` and call
    ``check_count_holder`` itself afterwards.
    """
    if not isinstance(tenant_id, str) or not tenant_id:
        raise RequestDenied("tenant_required")
    if isinstance(chain, (str, bytes)) or not isinstance(chain, Sequence) or not 1 <= len(chain) <= MAX_CHAIN_LENGTH:
        raise RequestDenied("invalid_delegation_chain", "chain must be 1..16 signed envelopes")
    if any(not isinstance(item, Mapping) for item in chain):
        raise RequestDenied("invalid_delegation_chain", "every envelope must be an object")
    current = now or datetime.now(UTC)
    root_payload = chain[0].get("payload")
    if not isinstance(root_payload, Mapping) or not isinstance(root_payload.get("issuer"), str):
        raise RequestDenied("invalid_delegation_chain")
    root_issuer = root_payload["issuer"]
    try:
        root_keys = await resolver.resolve_delegation_root_keys(tenant_id=tenant_id, issuer=root_issuer)
    except (LookupError, ValueError) as exc:
        raise RequestDenied("root_authority_not_trusted") from exc
    except Exception as exc:  # LedgerRejected and friends: fail closed
        if type(exc).__name__ in {"LedgerRejected", "LedgerConflict"}:
            raise RequestDenied("root_authority_not_trusted") from exc
        raise
    try:
        ids = verify_delegation_chain(
            chain,
            trusted_root_keys=root_keys,
            expected_root_issuer=root_issuer,
            expected_audience=audience,
            required_action=action,
            required_resource=resource,
            now=current,
            max_chain_length=MAX_CHAIN_LENGTH,
        )
    except DelegationChainError as exc:
        raise RequestDenied("invalid_delegation_chain", str(exc)) from exc
    except ValueError as exc:
        raise RequestDenied("invalid_delegation_chain", str(exc)) from exc
    if check_count:
        check_count_holder(root_payload.get("audience"), count_scope)
    envelopes = tuple({"payload": dict(item["payload"]), "signature": item["signature"]} for item in chain)
    canonical = tuple(canonicalize_json(item).decode("utf-8") for item in envelopes)
    # Detach nested values from caller-owned containers before any later await.
    # Ownership, liability and the database must see the same signed snapshot.
    envelopes = tuple(json.loads(encoded) for encoded in canonical)
    digests = tuple(delegation_digest(item) for item in envelopes)
    root_key = root_keys[root_payload["issuer_key_id"]]
    subjects = chain_revocation_subjects(envelopes) + (
        RevocationSubject(SUBJECT_KEY, key_subject_digest(root_key), f"root_key:{root_key['kid']}", 0),
        RevocationSubject(SUBJECT_KEY, legacy_trust_anchor_subject(root_key), f"root_key_legacy:{root_key['kid']}", 0),
    )
    payloads = [item["payload"] for item in envelopes]
    return VerifiedDelegationChain(
        tenant_id=tenant_id,
        envelopes=envelopes,
        canonical_envelopes=canonical,
        digests=digests,
        delegation_ids=tuple(ids),
        root_issuer=root_issuer,
        root_key=dict(root_key),
        terminal=dict(payloads[-1]),
        not_before=max(int(p["not_before"]) for p in payloads),
        not_after=min(int(p["expires_at"]) for p in payloads),
        subjects=subjects,
    )


__all__ = [
    "COUNT_HOLDER_DENIED",
    "COUNT_HOLDER_OUT_OF_SCOPE",
    "REQUEST_PROFILE",
    "AcceptanceRequest",
    "RequestDenied",
    "RevocationEpochClaim",
    "RootKeyResolver",
    "VerifiedDelegationChain",
    "check_count_holder",
    "normalize_count_scope",
    "normalize_tenant_count_scopes",
    "reason_from_database_error",
    "validate_amount",
    "verify_chain_for_request",
]
