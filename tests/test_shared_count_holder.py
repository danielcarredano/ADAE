"""One total per delegation: a ledger counts a chain only when it alone holds the count.

Two ledgers that do not share a counter would each count the same delegation
from zero. A root whose audience names two services could then admit its
max_calls at each service. These tests pin the fail-closed rule in
``check_count_holder`` and its use on the hardened request path.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import pytest
from adae_testkit import KeySigner, build_chain

from ada_ledger.postgres import LedgerRejected, PostgresLedger
from ada_ledger.request_path import (
    COUNT_HOLDER_DENIED,
    RequestDenied,
    check_count_holder,
    normalize_count_scope,
    normalize_tenant_count_scopes,
    verify_chain_for_request,
)

TWO_SERVICES = ["payments-api", "ledger-api"]


class RootResolver:
    def __init__(self, jwk):
        self.jwk = jwk

    async def resolve_delegation_root_keys(self, *, tenant_id: str, issuer: str):
        return {self.jwk["kid"]: self.jwk}


def _two_service_chain(root: KeySigner, *, child_audience=("payments-api",)):
    """Root audience names two services; children carry ``child_audience``."""
    overrides = {0: {"audience": TWO_SERVICES}, 1: {"audience": list(child_audience)},
                 2: {"audience": list(child_audience)}}
    chain, _ = build_chain(root_signer=root, overrides=overrides)
    return chain


async def _verify(root: KeySigner, chain, count_scope=None, audience="payments-api"):
    return await verify_chain_for_request(
        RootResolver(root.public_jwk()),
        tenant_id="tenant-acme",
        chain=chain,
        action="payment:create",
        resource="account:123",
        audience=audience,
        now=datetime.now(UTC),
        count_scope=count_scope,
    )


# --- verify_chain_for_request -------------------------------------------------


@pytest.mark.asyncio
async def test_single_service_root_is_accepted_without_a_count_scope():
    root = KeySigner("root-key")
    chain, _ = build_chain(root_signer=root)
    verified = await _verify(root, chain)
    assert len(verified.digests) == len(chain)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("child_audience", "target"),
    [(("payments-api",), "payments-api"), (("ledger-api",), "ledger-api"), (tuple(TWO_SERVICES), "ledger-api")],
)
async def test_two_service_root_is_denied_without_a_count_scope(child_audience, target):
    # The root counter is charged on every call. Another ledger serving the
    # other service could charge the same root from zero.
    root = KeySigner("root-key")
    chain = _two_service_chain(root, child_audience=child_audience)
    with pytest.raises(RequestDenied) as exc:
        await _verify(root, chain, audience=target)
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
@pytest.mark.parametrize("target", TWO_SERVICES)
async def test_two_service_root_is_accepted_when_this_ledger_holds_both_counts(target):
    root = KeySigner("root-key")
    chain = _two_service_chain(root, child_audience=(target,))
    verified = await _verify(root, chain, count_scope=set(TWO_SERVICES), audience=target)
    assert verified.terminal["audience"] == [target]


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", [{"payments-api"}, {"ledger-api"}])
async def test_two_service_root_is_denied_when_the_scope_covers_only_one_service(scope):
    root = KeySigner("root-key")
    chain = _two_service_chain(root)
    with pytest.raises(RequestDenied) as exc:
        await _verify(root, chain, count_scope=scope)
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
async def test_single_service_root_outside_a_configured_scope_is_denied():
    root = KeySigner("root-key")
    chain, _ = build_chain(root_signer=root)
    with pytest.raises(RequestDenied) as exc:
        await _verify(root, chain, count_scope={"ledger-api"})
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
@pytest.mark.parametrize("scope", [None, {"ledger-api"}])
@pytest.mark.parametrize("break_chain", ["signature", "untrusted_root", "expired", "wrong_action"])
async def test_an_unverified_chain_fails_before_the_count_holder_check(scope, break_chain):
    # The count check runs only on a verified chain, so a forged, untrusted,
    # expired or out-of-scope chain cannot probe which audiences a ledger holds.
    root = KeySigner("root-key")
    chain = _two_service_chain(root)
    resolver_key = root
    action = "payment:create"
    now = datetime.now(UTC)
    if break_chain == "signature":
        chain[0] = {**chain[0], "signature": "A" * 86}
    elif break_chain == "untrusted_root":
        resolver_key = KeySigner("root-key")
    elif break_chain == "expired":
        now = now + timedelta(days=2)
    else:
        action = "payment:refund"
    with pytest.raises(RequestDenied) as exc:
        await verify_chain_for_request(
            RootResolver(resolver_key.public_jwk()), tenant_id="tenant-acme", chain=chain,
            action=action, resource="account:123", audience="payments-api", now=now, count_scope=scope,
        )
    assert exc.value.reason == "invalid_delegation_chain"


@pytest.mark.asyncio
async def test_check_count_false_skips_the_check_for_callers_that_run_it_later():
    root = KeySigner("root-key")
    chain = _two_service_chain(root)
    verified = await verify_chain_for_request(
        RootResolver(root.public_jwk()), tenant_id="tenant-acme", chain=chain, action="payment:create",
        resource="account:123", audience="payments-api", now=datetime.now(UTC), check_count=False,
    )
    assert verified.envelopes[0]["payload"]["audience"] == TWO_SERVICES


# --- check_count_holder and normalize_count_scope -----------------------------


def test_separate_single_service_roots_split_a_budget():
    # Children of one two-service root always share the root counter, so
    # narrowing children cannot split the count across two ledgers. Each
    # ledger needs its own single-service root.
    with pytest.raises(RequestDenied):
        check_count_holder(TWO_SERVICES, {"payments-api"})
    check_count_holder(["payments-api"], {"payments-api"})
    check_count_holder(["ledger-api"], {"ledger-api"})


def test_duplicate_entries_count_as_one_service():
    check_count_holder(["payments-api", "payments-api"], None)


@pytest.mark.parametrize("bad", ["payments-api", b"payments-api", bytearray(b"a"), {"payments-api": 1}, 5])
@pytest.mark.parametrize("scope", [None, {"payments-api"}])
def test_root_audience_must_be_an_array(bad, scope):
    with pytest.raises(RequestDenied) as exc:
        check_count_holder(bad, scope)
    assert exc.value.reason == "invalid_delegation_chain"


@pytest.mark.parametrize("bad", [[], [""], [123], [None], [{"a": 1}], [["payments-api"]]])
@pytest.mark.parametrize("scope", [None, {"payments-api"}])
def test_root_audience_must_hold_non_empty_strings(bad, scope):
    with pytest.raises(RequestDenied) as exc:
        check_count_holder(bad, scope)
    assert exc.value.reason == "invalid_delegation_chain"


@pytest.mark.parametrize("bad", ["payments-api", b"payments-api", bytearray(b"a"), {"payments-api": False}, 5])
def test_count_scope_must_be_a_list_or_set(bad):
    with pytest.raises(TypeError):
        normalize_count_scope(bad)


@pytest.mark.parametrize("bad", [[], set(), [""], [" "], ["payments-api "], ["a\nb"], [1], [None]])
def test_count_scope_must_hold_clean_audience_strings(bad):
    # An empty scope is refused so a blank setting cannot fall back to the
    # single-audience default.
    with pytest.raises(ValueError):
        normalize_count_scope(bad)


# --- PostgresLedger wiring ----------------------------------------------------


def _pool_factory(*args, **kwargs):
    return object()


class _PassedCountCheck(Exception):
    pass


def _ledger(root: KeySigner, *, count_scope=None, revoked=(), tenant_count_scopes=None):
    ledger = PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, count_scope=count_scope,
                            tenant_count_scopes=tenant_count_scopes)
    seen = {"revocation_checked": False}

    async def resolve_delegation_root_keys(*, tenant_id, issuer):
        return {root.kid: root.public_jwk()}

    async def get_effective_revoked_subjects(*, tenant_id, subject_digests):
        seen["revocation_checked"] = True
        return list(subject_digests[:1]) if revoked else []

    async def stop_before_database(*args, **kwargs):
        raise _PassedCountCheck

    ledger.resolve_delegation_root_keys = resolve_delegation_root_keys
    ledger.get_effective_revoked_subjects = get_effective_revoked_subjects
    ledger._verify_cross_org_responsibility = stop_before_database
    return ledger, seen


async def _accept(ledger, chain, audience="payments-api", tenant_id="tenant-acme"):
    return await ledger.accept_request(
        tenant_id=tenant_id, consumer_id="spiffe://acme/consumer", delegation_chain=chain,
        action={"action": "payment:create", "resource": "account:123", "audience": audience},
        verification={}, nonce="n-1", nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
        epoch_claim=None,
    )


@pytest.mark.asyncio
async def test_ledger_denies_a_two_service_root_before_any_database_write():
    root = KeySigner("root-key")
    ledger, seen = _ledger(root)
    with pytest.raises(RequestDenied) as exc:
        await _accept(ledger, _two_service_chain(root))
    assert exc.value.reason == COUNT_HOLDER_DENIED
    assert seen["revocation_checked"]


@pytest.mark.asyncio
@pytest.mark.parametrize("target", TWO_SERVICES)
async def test_ledger_with_both_services_in_scope_proceeds_to_acceptance(target):
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, count_scope=TWO_SERVICES)
    with pytest.raises(_PassedCountCheck):
        await _accept(ledger, _two_service_chain(root, child_audience=(target,)), audience=target)


@pytest.mark.asyncio
async def test_count_scope_uses_the_signed_snapshot_across_revocation_lookup():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root)
    chain = _two_service_chain(root)
    audience = list(TWO_SERVICES)
    chain[0]["payload"]["audience"] = audience

    async def lookup(**kwargs):
        audience.pop()
        return []

    ledger.get_effective_revoked_subjects = lookup
    with pytest.raises(RequestDenied) as exc:
        await _accept(ledger, chain)
    assert audience == ["payments-api"]
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
async def test_ledger_reports_revocation_before_the_count_scope():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, count_scope=["ledger-api"], revoked=True)
    with pytest.raises(LedgerRejected) as exc:
        await _accept(ledger, _two_service_chain(root))
    assert exc.value.reason == "revoked"


def test_ledger_count_scope_is_validated_and_read_only(caplog):
    with caplog.at_level(logging.WARNING, logger="ada_ledger.postgres"):
        unset = PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory)
    assert unset.count_scope is None
    assert "tenant_count_scopes are not configured" in caplog.text
    ledger = PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, count_scope=TWO_SERVICES)
    assert ledger.count_scope == frozenset(TWO_SERVICES)
    with pytest.raises(AttributeError):
        ledger.count_scope = None
    with pytest.raises(TypeError):
        PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, count_scope="payments-api")
    with pytest.raises(ValueError):
        PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, count_scope=[])


# --- per-tenant count scopes --------------------------------------------------


def test_tenant_count_scopes_must_not_share_an_audience():
    # Two tenants that both hold payments-api would each count the same root.
    with pytest.raises(ValueError, match="exactly one tenant"):
        normalize_tenant_count_scopes({"tenant-acme": ["payments-api"], "tenant-other": ["payments-api", "x-api"]})


@pytest.mark.parametrize(
    ("bad", "error"),
    [(["payments-api"], TypeError), ({}, ValueError), ({"": ["payments-api"]}, ValueError),
     ({" tenant": ["payments-api"]}, ValueError), ({"tenant\n": ["payments-api"]}, ValueError),
     ({1: ["payments-api"]}, TypeError), ({None: ["payments-api"]}, TypeError),
     ({"tenant-acme": "payments-api"}, TypeError), ({"tenant-acme": None}, TypeError),
     ({"tenant-acme": []}, ValueError), ({"tenant-acme": [""]}, ValueError),
     ({"tenant-acme": [" payments-api"]}, ValueError), ({"tenant-acme": [123]}, ValueError),
     ({"tenant-acme": [None]}, ValueError)],
)
def test_tenant_count_scopes_are_validated(bad, error):
    with pytest.raises(error):
        normalize_tenant_count_scopes(bad)


def test_ledger_takes_count_scope_or_tenant_count_scopes_not_both():
    with pytest.raises(ValueError, match="not both"):
        PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, count_scope=["payments-api"],
                       tenant_count_scopes={"tenant-acme": ["payments-api"]})


def test_ledger_tenant_count_scopes_are_read_only(caplog):
    with caplog.at_level(logging.WARNING, logger="ada_ledger.postgres"):
        ledger = PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory,
                                tenant_count_scopes={"tenant-acme": TWO_SERVICES})
    assert "are not configured" not in caplog.text
    assert ledger.tenant_count_scopes == {"tenant-acme": frozenset(TWO_SERVICES)}
    assert ledger.count_scope is None
    with pytest.raises(TypeError):
        ledger.tenant_count_scopes["tenant-other"] = frozenset({"x-api"})
    with pytest.raises(AttributeError):
        ledger.tenant_count_scopes = None


@pytest.mark.asyncio
async def test_tenant_holding_both_services_proceeds():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, tenant_count_scopes={"tenant-acme": TWO_SERVICES, "tenant-other": ["x-api"]})
    with pytest.raises(_PassedCountCheck):
        await _accept(ledger, _two_service_chain(root))


@pytest.mark.asyncio
async def test_a_second_tenant_cannot_count_a_root_another_tenant_holds():
    # Same database, same chain: only the tenant that holds the audience counts it.
    root = KeySigner("root-key")
    scopes = {"tenant-acme": ["payments-api"], "tenant-other": ["x-api"]}
    ledger, _ = _ledger(root, tenant_count_scopes=scopes)
    chain, _ = build_chain(root_signer=root)
    with pytest.raises(_PassedCountCheck):
        await _accept(ledger, chain, tenant_id="tenant-acme")
    with pytest.raises(RequestDenied) as exc:
        await _accept(ledger, chain, tenant_id="tenant-other")
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
async def test_an_unlisted_tenant_is_denied_even_for_a_single_service_root():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, tenant_count_scopes={"tenant-other": ["payments-api"]})
    chain, _ = build_chain(root_signer=root)
    with pytest.raises(RequestDenied) as exc:
        await _accept(ledger, chain, tenant_id="tenant-acme")
    assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
async def test_tenant_scope_covering_one_service_denies_a_two_service_root():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, tenant_count_scopes={"tenant-acme": ["payments-api"], "tenant-other": ["ledger-api"]})
    with pytest.raises(RequestDenied) as exc:
        await _accept(ledger, _two_service_chain(root))
    assert exc.value.reason == COUNT_HOLDER_DENIED


def test_tenant_count_scopes_none_means_not_configured():
    assert normalize_tenant_count_scopes(None) is None


def test_a_duplicate_audience_within_one_tenant_is_not_a_conflict():
    scopes = normalize_tenant_count_scopes({"tenant-acme": ["payments-api", "payments-api"]})
    assert scopes == {"tenant-acme": frozenset({"payments-api"})}


def test_overlap_error_names_both_tenants():
    with pytest.raises(ValueError) as exc:
        normalize_tenant_count_scopes({"t-1": ["a-api"], "t-2": ["b-api"], "t-3": ["c-api", "a-api"]})
    assert "'t-1'" in str(exc.value) and "'t-3'" in str(exc.value)


def test_later_changes_to_the_input_do_not_change_the_ledger():
    raw = {"tenant-acme": ["payments-api"]}
    ledger = PostgresLedger("postgresql://example.invalid/db", pool_factory=_pool_factory, tenant_count_scopes=raw)
    raw["tenant-other"] = ["payments-api"]
    raw["tenant-acme"].append("ledger-api")
    assert ledger.tenant_count_scopes == {"tenant-acme": frozenset({"payments-api"})}
    with pytest.raises(TypeError):
        normalize_tenant_count_scopes({"tenant-acme": ["payments-api"]})["tenant-acme"] = frozenset()


@pytest.mark.asyncio
async def test_each_tenant_counts_only_its_own_service_on_a_shared_two_service_root():
    # One root for both services: neither tenant holds the whole root audience.
    root = KeySigner("root-key")
    scopes = {"tenant-acme": ["payments-api"], "tenant-other": ["ledger-api"]}
    ledger, _ = _ledger(root, tenant_count_scopes=scopes)
    for tenant, service in (("tenant-acme", "payments-api"), ("tenant-other", "ledger-api")):
        with pytest.raises(RequestDenied) as exc:
            await _accept(ledger, _two_service_chain(root, child_audience=(service,)), audience=service,
                          tenant_id=tenant)
        assert exc.value.reason == COUNT_HOLDER_DENIED


@pytest.mark.asyncio
async def test_unlisted_tenant_and_out_of_scope_denials_read_the_same():
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, tenant_count_scopes={"tenant-other": ["ledger-api"], "tenant-acme": ["x-api"]})
    chain, _ = build_chain(root_signer=root)
    messages = []
    for tenant in ("tenant-unlisted", "tenant-acme"):
        with pytest.raises(RequestDenied) as exc:
            await _accept(ledger, chain, tenant_id=tenant)
        messages.append(str(exc.value))
    assert messages[0] == messages[1]


@pytest.mark.asyncio
@pytest.mark.parametrize("tenant", ["tenant-unlisted", "tenant-acme"])
async def test_tenant_scopes_report_revocation_before_the_count_scope(tenant):
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, revoked=True, tenant_count_scopes={"tenant-acme": ["x-api"]})
    with pytest.raises(LedgerRejected) as exc:
        await _accept(ledger, _two_service_chain(root), tenant_id=tenant)
    assert exc.value.reason == "revoked"


@pytest.mark.asyncio
@pytest.mark.parametrize("config", [{}, {"count_scope": ["payments-api"]}])
async def test_known_limit_shared_scope_does_not_keep_tenants_apart(config):
    # Documented limitation: count_scope (or no scope) applies to every tenant,
    # so two tenants on one ledger both pass the check for the same root.
    # Use tenant_count_scopes on a ledger shared by several tenants.
    root = KeySigner("root-key")
    ledger, _ = _ledger(root, **config)
    chain, _ = build_chain(root_signer=root)
    for tenant in ("tenant-acme", "tenant-other"):
        with pytest.raises(_PassedCountCheck):
            await _accept(ledger, chain, tenant_id=tenant)
