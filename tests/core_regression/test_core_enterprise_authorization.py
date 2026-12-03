from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.binding import create_delegatee_proof
from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.enterprise_authorization import PostgresMcpAuthorizationBackend
from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid
from ada_ledger.mcp_server import (
    McpActionRequest,
    McpPrincipal,
    McpRevocationRequest,
)
from ada_ledger.postgres import LedgerRejected
from ada_ledger.revocation_delivery import RevocationFreshnessStatus

TENANT = "00000000-0000-0000-0000-000000000123"
NOW = datetime.now(UTC)
EXECUTOR_ID = "spiffe://example.org/ns/prod/adae-executor"


def jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }


def make_chain(*, terminal_subject: str = "agent:c"):
    root_key, a_key, b_key, c_key = (Ed25519PrivateKey.generate() for _ in range(4))
    TERMINAL_KEYS["c-key"] = c_key
    root = sign_delegation(
        {
            "version": "adae-delegation/1",
            "id": "root-node",
            "root_id": "root-1",
            "parent_digest": None,
            "hop": 0,
            "issuer": "org:acme",
            "issuer_key_id": "root-key",
            "delegatee": "agent:a",
            "audience": ["payments-api"],
            "actions": ["payment:read", "payment:create"],
            "resources": ["account:123"],
            "not_before": int((NOW - timedelta(minutes=5)).timestamp()),
            "expires_at": int((NOW + timedelta(hours=1)).timestamp()),
            "max_hops": 4,
            "max_calls": 10,
            "max_spend_minor": 1000,
            "currency": "USD",
            "delegatee_signing_key": jwk(a_key, "a-key"),
        },
        root_key,
    )
    child = sign_delegation(
        {
            "version": "adae-delegation/1",
            "id": "child-node",
            "root_id": "root-1",
            "parent_digest": delegation_digest(root),
            "hop": 1,
            "issuer": "agent:a",
            "issuer_key_id": "a-key",
            "delegatee": "agent:b",
            "audience": ["payments-api"],
            "actions": ["payment:read"],
            "resources": ["account:123"],
            "not_before": int((NOW - timedelta(minutes=5)).timestamp()),
            "expires_at": int((NOW + timedelta(minutes=45)).timestamp()),
            "max_hops": 3,
            "max_calls": 8,
            "max_spend_minor": 800,
            "currency": "USD",
            "delegatee_signing_key": jwk(b_key, "b-key"),
        },
        a_key,
    )
    terminal = sign_delegation(
        {
            "version": "adae-delegation/1",
            "id": "terminal-node",
            "root_id": "root-1",
            "parent_digest": delegation_digest(child),
            "hop": 2,
            "issuer": "agent:b",
            "issuer_key_id": "b-key",
            "delegatee": terminal_subject,
            "audience": ["payments-api"],
            "actions": ["payment:read"],
            "resources": ["account:123"],
            "not_before": int((NOW - timedelta(minutes=5)).timestamp()),
            "expires_at": int((NOW + timedelta(minutes=30)).timestamp()),
            "max_hops": 2,
            "max_calls": 5,
            "max_spend_minor": 500,
            "currency": "USD",
            "delegatee_signing_key": jwk(c_key, "c-key"),
        },
        b_key,
    )
    return (root, child, terminal), jwk(root_key, "root-key")


TERMINAL_KEYS: dict[str, Ed25519PrivateKey] = {}


class _Signer:
    def __init__(self, kid, key):
        self.kid, self.key = kid, key

    def sign(self, message):
        return self.key.sign(message)


def proof_for(chain, *, action="payment:read", amount_minor=0, currency=None, tenant=TENANT, audience="adae-mcp",
              key=None, parameters=None, now=None):
    return create_delegatee_proof(
        signer=_Signer("c-key", key or TERMINAL_KEYS["c-key"]), audience=audience, tenant_id=tenant,
        action={"action": action, "resource": "account:123", "audience": "payments-api",
                "amount_minor": amount_minor, "currency": currency, "parameters": parameters or {}},
        chain_digests=[delegation_digest(item) for item in chain], now=now or NOW,
    )


def executor_svid(*, expires_at: datetime | None = None):
    return VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/adae-executor"),
        audience=("adae-mcp-executor",),
        expires_at=expires_at or (NOW + timedelta(hours=1)),
        key_id="executor-svid-key",
        algorithm="RS256",
        jwt_id="svid-123",
        claims={"sub": EXECUTOR_ID},
    )


class FakeLedger:
    def __init__(self, chain_root: dict, *, policy: dict | None = None):
        self.root = chain_root
        self.policy = policy or {
            "authority_subjects": ["org:acme"],
            "approver_subjects": [],
            "capability_ceiling": ["payment:read"],
            "organization_id": "acme-prod",
            "updated_at": NOW,
        }
        self.revoked: set[str] = set()
        self.current_epoch = 2
        self.ack_epoch = 2
        self.fresh = True
        self.integrity = True
        self.consume_error: Exception | None = None
        self.consume_calls: list[dict] = []
        self.consumer_keys = {"consumer-ack-key": {"kid": "consumer-ack-key"}}
        self.root_lookups: list[tuple[str, str]] = []
        self.policy_lookups: list[tuple[str, str]] = []
        self.revocation_lookups: list[tuple[str, list[str]]] = []

    async def get_principal_policy(self, *, tenant_id, principal_id):
        self.policy_lookups.append((tenant_id, principal_id))
        return self.policy

    async def resolve_delegation_root_keys(self, *, tenant_id, issuer):
        self.root_lookups.append((tenant_id, issuer))
        return {"root-key": self.root}

    async def get_active_revocation_consumer_keys(self, *, tenant_id, consumer_id):
        assert tenant_id == TENANT
        assert consumer_id == EXECUTOR_ID
        return self.consumer_keys

    async def get_revocation_freshness(self, *, tenant_id, consumer_id):
        return RevocationFreshnessStatus(
            tenant_id=tenant_id,
            consumer_id=consumer_id,
            current_epoch=self.current_epoch,
            acknowledged_epoch=self.ack_epoch,
            latest_event_digest="a" * 64 if self.current_epoch else None,
            checked_at=NOW,
            history_integrity_ok=self.integrity,
            pending_epoch=None if self.current_epoch == self.ack_epoch else self.ack_epoch + 1,
            last_ack_received_at=NOW if self.current_epoch else None,
        )

    async def require_revocation_freshness(self, *, tenant_id, consumer_id, max_cache_age_seconds=5):
        status = await self.get_revocation_freshness(tenant_id=tenant_id, consumer_id=consumer_id)
        status.assert_fresh(max_cache_age_seconds=max_cache_age_seconds, now=NOW)
        return status

    async def get_effective_revoked_subjects(self, *, tenant_id, subject_digests):
        self.revocation_lookups.append((tenant_id, list(subject_digests)))
        return self.revoked.intersection(subject_digests)

    async def consume_authorized_action(self, **kwargs):
        if self.consume_error:
            raise self.consume_error
        self.consume_calls.append(kwargs)
        action_record = dict(kwargs["action"])
        action_record["previous_action_digest"] = None
        return {
            "accepted_actions": 1,
            "nonce_consumed": True,
            "committed_at": NOW.isoformat(),
            "action_jti": action_record["jti"],
            "action_digest": sha256_json(action_record),
            "previous_action_digest": None,
        }


def make_backend(ledger: FakeLedger, *, policy_version="test-policy-v1"):
    return PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        policy_version=policy_version,
        clock=lambda: NOW,
    )


def action_request(chain, *, subject="agent:c", action="payment:read", amount_minor=0, currency=None,
                   epoch=2, observed_at=None, proof="auto"):
    return McpActionRequest(
        principal=McpPrincipal(
            tenant_id=TENANT,
            subject=subject,
            client_id="agent-runtime",
            scopes=frozenset({"adae:connect", "adae:authorize"}),
        ),
        action=action,
        resource="account:123",
        audience="payments-api",
        delegation_chain=chain,
        delegation_digest=sha256_json(list(chain)),
        request_id="request-123",
        amount_minor=amount_minor,
        currency=currency,
        revocation_epoch=epoch,
        revocation_epoch_observed_at=int(NOW.timestamp()) if observed_at is None else observed_at,
        delegatee_proof=(proof_for(chain, action=action, amount_minor=amount_minor, currency=currency)
                         if proof == "auto" else proof),
    )


@pytest.mark.asyncio
async def test_authorization_verifies_chain_policy_and_atomically_consumes_action():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = make_backend(ledger)
    request = action_request(chain, amount_minor=125, currency="USD")

    decision = await backend.authorize_action(request)

    assert decision.allowed is True
    assert decision.revocation_fresh is True
    assert decision.revocation_current_epoch == decision.revocation_acknowledged_epoch == 2
    assert decision.reason is None
    assert decision.action_jti
    assert len(decision.action_digest) == 64
    assert ledger.policy_lookups == [(TENANT, "agent:c")]
    assert ledger.root_lookups == [(TENANT, "org:acme")]
    assert len(ledger.consume_calls) == 1
    committed = ledger.consume_calls[0]
    assert committed["tenant_id"] == TENANT
    assert committed["consumer_id"] == EXECUTOR_ID
    assert committed["action"]["principal_subject"] == "agent:c"
    assert committed["action"]["amount_minor"] == 125
    assert committed["action"]["currency"] == "USD"
    # H2: the backend hands the ledger the signed envelopes, never digests or ceilings.
    assert committed["delegation_chain"] == list(chain)
    assert "delegations" not in committed and "revoked_digests" not in committed
    assert committed["epoch_claim"].epoch == 2
    assert committed["verification"]["spiffe_identity"]["spiffe_id"] == EXECUTOR_ID
    assert committed["verification"]["trust_policy_version"] == "test-policy-v1"
    assert committed["verification"]["result_digest"] == sha256_json(
        committed["verification"]["result_json"]
    )


@pytest.mark.asyncio
async def test_action_outside_principal_capability_ceiling_is_denied():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    request = action_request(chain, action="payment:create")

    decision = await make_backend(ledger).authorize_action(request)

    assert decision.allowed is False
    assert decision.reason == "action_outside_principal_capability_ceiling"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_root_issuer_must_be_in_tenant_principal_authority_policy():
    chain, root = make_chain()
    ledger = FakeLedger(root, policy={
        "authority_subjects": ["org:other"],
        "approver_subjects": [],
        "capability_ceiling": ["payment:read"],
        "organization_id": "acme-prod",
        "updated_at": NOW,
    })

    decision = await make_backend(ledger).authorize_action(action_request(chain))

    assert decision.allowed is False
    assert decision.reason == "root_authority_not_approved"
    assert ledger.consume_calls == []
    assert ledger.root_lookups == []


@pytest.mark.asyncio
async def test_authenticated_agent_must_be_terminal_delegatee():
    chain, root = make_chain()
    ledger = FakeLedger(root)

    decision = await make_backend(ledger).authorize_action(
        action_request(chain, subject="agent:someone-else")
    )

    assert decision.allowed is False
    assert decision.reason == "delegation_subject_does_not_match_authenticated_agent"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_any_revoked_ancestor_denies_the_whole_delegation_chain():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.revoked.add(delegation_digest(chain[0]))

    decision = await make_backend(ledger).authorize_action(action_request(chain))

    assert decision.allowed is False
    assert decision.reason == "delegation_revoked"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_stale_consumer_watermark_fails_closed():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.ack_epoch = 1

    decision = await make_backend(ledger).authorize_action(action_request(chain))

    assert decision.allowed is False
    assert decision.revocation_fresh is False
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_atomic_database_revocation_race_is_denied():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.consume_error = LedgerRejected("one or more delegation nodes are revoked")

    decision = await make_backend(ledger).authorize_action(action_request(chain))

    assert decision.allowed is False
    assert decision.reason == "revocation_or_atomic_ledger_rejection"
    assert ledger.consume_calls == []

    ledger.consume_error = LedgerRejected("gap", reason="revocation_epoch_gap")
    decision = await make_backend(ledger).authorize_action(action_request(chain))
    assert decision.reason == "revocation_epoch_gap"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_spend_currency_must_match_signed_chain_currency():
    chain, root = make_chain()
    ledger = FakeLedger(root)

    decision = await make_backend(ledger).authorize_action(
        action_request(chain, amount_minor=1, currency="EUR")
    )

    assert decision.allowed is False
    assert decision.reason == "action_currency_exceeds_delegation"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_revocation_check_returns_clear_for_fresh_unrevoked_chain():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    request = McpRevocationRequest(
        principal=McpPrincipal(TENANT, "agent:c", "agent-runtime", frozenset({"adae:connect", "adae:revocation:read"})),
        delegation_chain=chain,
        delegation_digest=sha256_json(list(chain)),
        request_id="revocation-request-1",
    )

    status = await make_backend(ledger).check_revocation(request)

    assert status.state == "clear"
    assert status.fresh is True
    assert status.current_epoch == 2
    status.validate(request)


@pytest.mark.asyncio
async def test_revocation_check_returns_revoked_for_revoked_ancestor():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.revoked.add(delegation_digest(chain[1]))
    request = McpRevocationRequest(
        principal=McpPrincipal(TENANT, "agent:c", "agent-runtime", frozenset({"adae:connect", "adae:revocation:read"})),
        delegation_chain=chain,
        delegation_digest=sha256_json(list(chain)),
        request_id="revocation-request-2",
    )

    status = await make_backend(ledger).check_revocation(request)

    assert status.state == "revoked"
    assert status.fresh is True
    status.validate(request)


@pytest.mark.asyncio
async def test_revocation_check_returns_unknown_when_consumer_state_is_stale():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.ack_epoch = 0
    request = McpRevocationRequest(
        principal=McpPrincipal(TENANT, "agent:c", "agent-runtime", frozenset({"adae:connect", "adae:revocation:read"})),
        delegation_chain=chain,
        delegation_digest=sha256_json(list(chain)),
        request_id="revocation-request-3",
    )

    status = await make_backend(ledger).check_revocation(request)

    assert status.state == "unknown"
    assert status.fresh is False
    status.validate(request)


def test_backend_rejects_non_verified_or_wrong_audience_executor_identity():
    _chain, root = make_chain()
    ledger = FakeLedger(root)
    wrong = VerifiedSpiffeJwtSvid(
        spiffe_id=SpiffeId("example.org", "/ns/prod/adae-executor"),
        audience=("another-service",),
        expires_at=NOW + timedelta(hours=1),
        key_id="executor-svid-key",
        algorithm="RS256",
        jwt_id="svid-123",
        claims={},
    )
    with pytest.raises(ValueError, match="exactly the configured"):
        PostgresMcpAuthorizationBackend(
            ledger=ledger,
            executor_svid=wrong,
            executor_svid_audience="adae-mcp-executor",
            clock=lambda: NOW,
        )


def test_backend_fails_closed_for_expired_executor_identity():
    _chain, root = make_chain()
    ledger = FakeLedger(root)
    with pytest.raises(ValueError, match="unexpired"):
        PostgresMcpAuthorizationBackend(
            ledger=ledger,
            executor_svid=executor_svid(expires_at=NOW - timedelta(seconds=1)),
            executor_svid_audience="adae-mcp-executor",
            clock=lambda: NOW,
        )


@pytest.mark.asyncio
async def test_backend_refreshes_verified_executor_svid_for_every_authorization_and_revocation_check():
    chain, root = make_chain()
    ledger = FakeLedger(root)

    class RotatingProvider:
        def __init__(self):
            self.calls = 0

        async def get_verified_svid(self):
            self.calls += 1
            return VerifiedSpiffeJwtSvid(
                spiffe_id=SpiffeId("example.org", "/ns/prod/adae-executor"),
                audience=("adae-mcp-executor",),
                expires_at=NOW + timedelta(minutes=5),
                key_id="executor-svid-key",
                algorithm="RS256",
                jwt_id=f"rotated-{self.calls}",
                claims={"sub": EXECUTOR_ID},
            )

    provider = RotatingProvider()
    backend = PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        executor_svid_provider=provider,
        clock=lambda: NOW,
    )
    allowed = await backend.authorize_action(action_request(chain))
    status = await backend.check_revocation(
        McpRevocationRequest(
            principal=McpPrincipal(
                TENANT, "agent:c", "agent-runtime",
                frozenset({"adae:connect", "adae:revocation:read"}),
            ),
            delegation_chain=chain,
            delegation_digest=sha256_json(list(chain)),
            request_id="revocation-rotating-svid",
        )
    )

    assert allowed.allowed is True
    assert status.state == "clear"
    assert provider.calls == 2
    assert backend.executor_svid.jwt_id == "rotated-2"


@pytest.mark.asyncio
async def test_missing_revocation_epoch_claim_is_denied_with_current_epoch():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    request = action_request(chain)
    request = McpActionRequest(**{**{f: getattr(request, f) for f in request.__slots__},
                                  "revocation_epoch": None})

    decision = await make_backend(ledger).authorize_action(request)

    assert decision.allowed is False
    assert decision.reason == "revocation_epoch_required"
    assert decision.revocation_current_epoch == 2
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_revoked_intermediate_principal_or_key_denies_the_chain():
    from ada_ledger.revocation_subjects import (
        key_subject_digest,
        principal_subject_digest,
    )

    chain, root = make_chain()
    for subject in (principal_subject_digest("agent:b"), key_subject_digest(chain[1]["payload"]["delegatee_signing_key"]),
                    principal_subject_digest(EXECUTOR_ID)):
        ledger = FakeLedger(root)
        ledger.revoked.add(subject)
        decision = await make_backend(ledger).authorize_action(action_request(chain))
        assert decision.allowed is False
        assert decision.reason == "delegation_revoked"
        assert ledger.consume_calls == []



@pytest.mark.asyncio
async def test_bearer_token_without_delegatee_proof_of_possession_is_denied():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    decision = await make_backend(ledger).authorize_action(action_request(chain, proof=None))
    assert decision.allowed is False and decision.reason == "delegatee_proof_required"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_forged_replayed_or_mismatched_delegatee_proofs_are_denied():
    chain, root = make_chain()
    cases = {
        "attacker_key": proof_for(chain, key=Ed25519PrivateKey.generate()),
        "other_action": proof_for(chain, action="payment:create"),
        "other_amount": proof_for(chain, amount_minor=99, currency="USD"),
        "other_tenant": proof_for(chain, tenant="00000000-0000-0000-0000-000000000999"),
        "other_audience": proof_for(chain, audience="another-gateway"),
        "expired": proof_for(chain, now=NOW - timedelta(minutes=5)),
        "garbage": "not.a.jws",
    }
    for name, proof in cases.items():
        ledger = FakeLedger(root)
        decision = await make_backend(ledger).authorize_action(action_request(chain, proof=proof))
        assert decision.allowed is False, name
        assert decision.reason == "delegatee_proof_invalid", name
        assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_proof_jti_becomes_the_one_time_ledger_nonce():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    request = action_request(chain)
    await make_backend(ledger).authorize_action(request)
    import json as _json

    from ada_ledger.binding import _unb64url

    jti = _json.loads(_unb64url(request.delegatee_proof.split(".")[1]))["jti"]
    assert ledger.consume_calls[0]["nonce"] == "pop:" + jti
    assert ledger.consume_calls[0]["verification"]["request_binding"]["pop_method"] == "delegatee-jws"


@pytest.mark.asyncio
async def test_replayed_proof_is_a_denial_decision_not_an_exception():
    from ada_ledger.postgres import ReplayDetected

    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.consume_error = ReplayDetected("nonce or action receipt was already consumed")
    decision = await make_backend(ledger).authorize_action(action_request(chain))
    assert decision.allowed is False and decision.reason == "replay_detected"
