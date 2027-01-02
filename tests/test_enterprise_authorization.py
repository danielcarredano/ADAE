from __future__ import annotations

import base64
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.argument_constraints import (
    argument_constraints_digest,
    sign_argument_constraints,
)
from ada_ledger.binding import (
    VerifiedCrossLayerBinding,
    VerifiedTransportIdentityBinding,
    create_delegatee_proof,
)
from ada_ledger.canonical_json import canonicalize_json, parse_json_strict, sha256_json
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.enterprise_authorization import PostgresMcpAuthorizationBackend
from ada_ledger.interop import SpiffeId, VerifiedSpiffeJwtSvid
from ada_ledger.mcp_server import (
    McpActionRequest,
    McpPrincipal,
    McpRevocationRequest,
)
from ada_ledger.postgres import LedgerRejected, ReplayDetected
from ada_ledger.request_path import (
    COUNT_HOLDER_DENIED,
    RequestDenied,
    RevocationEpochClaim,
)
from ada_ledger.revocation_delivery import RevocationFreshnessStatus
from ada_ledger.signing import LocalEd25519Signer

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


_DELEGATEE_SIGNERS: dict[str, LocalEd25519Signer] = {}
_DELEGATION_PRIVATE_KEYS: dict[str, Ed25519PrivateKey] = {}


def make_chain(*, terminal_subject: str = "agent:c"):
    root_key, a_key, b_key, c_key = (Ed25519PrivateKey.generate() for _ in range(4))
    _DELEGATEE_SIGNERS["c-key"] = LocalEd25519Signer("c-key", private_key=c_key)
    _DELEGATION_PRIVATE_KEYS.clear()
    _DELEGATION_PRIVATE_KEYS.update({"root-key": root_key, "a-key": a_key, "b-key": b_key, "c-key": c_key})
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
        self.used_nonces: set[str] = set()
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

    async def get_effective_revoked_digests(self, *, tenant_id, delegation_digests):
        self.revocation_lookups.append((tenant_id, list(delegation_digests)))
        return self.revoked.intersection(delegation_digests)

    async def get_effective_revoked_subjects(self, *, tenant_id, subject_digests):
        self.revocation_lookups.append((tenant_id, list(subject_digests)))
        return self.revoked.intersection(subject_digests)

    async def get_revocation_epoch(self, *, tenant_id):
        assert tenant_id == TENANT
        return RevocationEpochClaim(epoch=self.current_epoch, observed_at=int(NOW.timestamp()))

    async def consume_authorized_action(self, **kwargs):
        if self.consume_error:
            raise self.consume_error
        if kwargs["nonce"] in self.used_nonces:
            raise ReplayDetected("nonce or proof jti already consumed")
        self.used_nonces.add(kwargs["nonce"])
        self.consume_calls.append(kwargs)
        action_record = dict(kwargs["action"])
        action_record.setdefault("jti", "test-action-jti")
        action_record["previous_action_digest"] = None
        return {
            "accepted_actions": 1,
            "nonce_consumed": True,
            "committed_at": NOW.isoformat(),
            "action_jti": action_record["jti"],
            "action_digest": sha256_json(action_record),
            "previous_action_digest": None,
        }


def make_backend(ledger: FakeLedger, *, policy_version="test-policy-v1", require_argument_constraints=False):
    return PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        policy_version=policy_version,
        clock=lambda: NOW,
        require_argument_constraints=require_argument_constraints,
    )


def make_argument_constraints(chain, tools_by_hop):
    envelopes = []
    for hop, (delegation, tools) in enumerate(zip(chain, tools_by_hop, strict=True)):
        payload = delegation["payload"]
        sidecar = {
            "version": "adae-argument-constraints/1",
            "delegation_id": payload["id"],
            "delegation_digest": delegation_digest(delegation),
            "parent_digest": argument_constraints_digest(envelopes[-1]) if envelopes else None,
            "hop": hop,
            "issuer": payload["issuer"],
            "issuer_key_id": payload["issuer_key_id"],
            "tools": tools,
        }
        envelopes.append(sign_argument_constraints(sidecar, _DELEGATION_PRIVATE_KEYS[payload["issuer_key_id"]]))
    return tuple(envelopes)


def action_request(chain, *, subject="agent:c", action="payment:read", amount_minor=0, currency=None,
                   proof_override=None, epoch=2, observed_at=None, cnf=None, parameters=None,
                   argument_constraints_chain=None):
    effective_currency = currency
    safe_parameters = dict(parameters or {})
    action_claim = {
        "action": action,
        "resource": "account:123",
        "audience": "payments-api",
        "amount_minor": amount_minor,
        "currency": effective_currency,
        "parameters": safe_parameters,
    }
    digests = [delegation_digest(envelope) for envelope in chain]
    proof = proof_override if proof_override is not None else create_delegatee_proof(
        signer=_DELEGATEE_SIGNERS[chain[-1]["payload"]["delegatee_signing_key"]["kid"]],
        audience="adae-mcp",
        tenant_id=TENANT,
        action=action_claim,
        chain_digests=digests,
        cnf_x5t_s256=cnf,
        now=NOW,
    )
    return McpActionRequest(
        principal=McpPrincipal(
            tenant_id=TENANT,
            subject=subject,
            client_id="agent-runtime",
            scopes=frozenset({"adae:connect", "adae:authorize"}),
            cnf_x5t_s256=cnf,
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
        revocation_epoch_observed_at=int((observed_at or NOW).timestamp()) if observed_at is not None or epoch is not None else None,
        delegatee_proof=proof,
        parameters=safe_parameters,
        argument_constraints_chain=argument_constraints_chain,
    )


@pytest.mark.asyncio
async def test_signed_argument_constraints_are_enforced_and_recorded_in_action_evidence():
    chain, root = make_chain()
    sidecars = make_argument_constraints(
        chain,
        [
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 0, "max": 200},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 5, "max": 190},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 10, "max": 180},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
        ],
    )
    ledger = FakeLedger(root)
    request = action_request(
        chain,
        amount_minor=125,
        currency="USD",
        parameters={"amount": 125, "currency": "USD"},
        argument_constraints_chain=sidecars,
    )

    decision = await make_backend(ledger, require_argument_constraints=True).authorize_action(request)

    assert decision.allowed is True
    assert len(ledger.consume_calls) == 1
    verification = ledger.consume_calls[0]["verification"]
    result_json = verification["result_json"]
    assert result_json["argument_constraints_profile"] == "adae-argument-constraints/1"
    assert result_json["argument_constraints_chain_jcs"] == canonicalize_json(list(sidecars)).decode("utf-8")
    assert parse_json_strict(result_json["argument_constraints_chain_jcs"].encode("utf-8")) == list(sidecars)
    assert result_json["argument_constraints_digests"] == [
        argument_constraints_digest(item) for item in sidecars
    ]
    aggregate = sha256_json(list(sidecars))
    assert result_json["argument_constraints_digest"] == aggregate
    assert verification["bundle_digest"] == sha256_json({
        "request_id": request.request_id,
        "principal_subject": request.principal.subject,
        "delegation_digest": request.delegation_digest,
        "action": request.action,
        "resource": request.resource,
        "audience": request.audience,
        "argument_constraints_digest": aggregate,
    })


@pytest.mark.asyncio
async def test_signed_argument_constraints_deny_out_of_profile_parameters_before_ledger_commit():
    chain, root = make_chain()
    sidecars = make_argument_constraints(
        chain,
        [
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 0, "max": 200},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 5, "max": 190},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
            {"payment:read": {
                "amount": {"constraint_type": "range", "min": 10, "max": 180},
                "currency": {"constraint_type": "exact", "value": "USD"},
            }},
        ],
    )
    ledger = FakeLedger(root)
    request = action_request(
        chain,
        amount_minor=125,
        currency="USD",
        parameters={"amount": 181, "currency": "USD"},
        argument_constraints_chain=sidecars,
    )

    decision = await make_backend(ledger).authorize_action(request)

    assert decision.allowed is False
    assert decision.reason == "argument_constraints_invalid_or_denied"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_required_argument_constraints_profile_fails_closed_when_sidecar_is_missing():
    chain, root = make_chain()
    ledger = FakeLedger(root)

    decision = await make_backend(ledger, require_argument_constraints=True).authorize_action(
        action_request(chain)
    )

    assert decision.allowed is False
    assert decision.reason == "argument_constraints_profile_required"
    assert ledger.consume_calls == []


def test_backend_rejects_non_boolean_argument_constraint_requirement():
    _chain, root = make_chain()
    with pytest.raises(TypeError, match="require_argument_constraints must be boolean"):
        PostgresMcpAuthorizationBackend(
            ledger=FakeLedger(root),
            executor_svid=executor_svid(),
            executor_svid_audience="adae-mcp-executor",
            clock=lambda: NOW,
            require_argument_constraints=1,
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
    assert committed["delegation_chain"] == list(chain)
    assert committed["epoch_claim"].epoch == 2
    assert committed["epoch_claim"].observed_at == int(NOW.timestamp())
    assert "delegations" not in committed and "revoked_digests" not in committed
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
async def test_count_scope_denial_is_a_policy_decision_after_a_fresh_check():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.consume_error = RequestDenied(COUNT_HOLDER_DENIED, "private scope configuration")

    decision = await make_backend(ledger).authorize_action(action_request(chain))

    assert decision.allowed is False
    assert decision.reason == COUNT_HOLDER_DENIED
    assert decision.revocation_fresh is True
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
async def test_production_authorization_backend_requires_cross_layer_binding_even_when_called_directly():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        clock=lambda: NOW,
        require_cross_layer_binding=True,
    )
    decision = await backend.authorize_action(action_request(chain))
    assert decision.allowed is False
    assert decision.reason == "cross_layer_identity_required"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_production_revocation_backend_requires_cross_layer_binding_even_when_called_directly():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        clock=lambda: NOW,
        require_cross_layer_binding=True,
    )
    request = McpRevocationRequest(
        principal=McpPrincipal(
            tenant_id=TENANT, subject="agent:c", client_id="agent-runtime",
            scopes=frozenset({"adae:connect", "adae:revocation:read"}),
        ),
        delegation_chain=chain,
        delegation_digest=sha256_json(list(chain)),
        request_id="request-revocation",
    )
    status = await backend.check_revocation(request)
    assert status.state == "unknown"
    assert status.fresh is False
    assert status.reason == "delegation_or_policy_verification_failed"
    assert ledger.revocation_lookups == []


@pytest.mark.asyncio
async def test_cross_layer_binding_is_persisted_in_the_authorization_receipt():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        clock=lambda: NOW,
        require_cross_layer_binding=True,
    )
    request = action_request(chain)
    peer = "spiffe://example.org/ns/prod/gateway"
    connection_id = "live-tls-connection-1"
    identity_binding = VerifiedTransportIdentityBinding(
        transport_peer_spiffe_id=peer,
        application_principal=request.principal.subject,
        jwt_id="svid-jti-1",
        svid_audience=("adae-gateway",),
        svid_expires_at=NOW + timedelta(minutes=5),
        transport_connection_id=connection_id,
        relay_policy_id="relay-prod",
        relay_policy_version="v3",
        binding_digest="c" * 64,
    )
    delegation_binding = VerifiedCrossLayerBinding(
        profile="adae-cross-layer-binding/1",
        transport_peer_spiffe_id=peer,
        application_principal=request.principal.subject,
        root_principal="org:acme",
        delegation_ids=("root-node", "child-node", "terminal-node"),
        delegation_chain_digest=request.delegation_digest,
        svid_jti="svid-jti-1",
        svid_audience=("adae-gateway",),
        transport_connection_id=connection_id,
        relay_policy_id="relay-prod",
        relay_policy_version="v3",
        audience=request.audience,
        action=request.action,
        resource=request.resource,
        verified_at=int(NOW.timestamp()),
        binding_digest="d" * 64,
    )
    request = replace(
        request,
        cross_layer_identity=identity_binding,
        cross_layer_binding=delegation_binding,
    )
    decision = await backend.authorize_action(request)
    assert decision.allowed is True
    assert len(ledger.consume_calls) == 1
    verification = ledger.consume_calls[0]["verification"]
    stored = verification["result_json"]
    assert stored["cross_layer_identity"]["transport_peer_spiffe_id"] == peer
    assert stored["cross_layer_identity"]["binding_digest"] == "c" * 64
    assert stored["cross_layer_binding"]["delegation_chain_digest"] == request.delegation_digest
    assert stored["cross_layer_binding"]["binding_digest"] == "d" * 64


@pytest.mark.asyncio
async def test_authorization_backend_rejects_cross_layer_binding_for_a_different_chain():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = PostgresMcpAuthorizationBackend(
        ledger=ledger,
        executor_svid=executor_svid(),
        executor_svid_audience="adae-mcp-executor",
        clock=lambda: NOW,
        require_cross_layer_binding=True,
    )
    request = action_request(chain)
    identity_binding = VerifiedTransportIdentityBinding(
        transport_peer_spiffe_id="spiffe://example.org/ns/prod/gateway",
        application_principal=request.principal.subject,
        jwt_id="svid-jti-2", svid_audience=("adae-gateway",),
        svid_expires_at=NOW + timedelta(minutes=5),
        transport_connection_id="connection-2", relay_policy_id="relay-prod",
        relay_policy_version="v3", binding_digest="e" * 64,
    )
    delegation_binding = VerifiedCrossLayerBinding(
        profile="adae-cross-layer-binding/1",
        transport_peer_spiffe_id=identity_binding.transport_peer_spiffe_id,
        application_principal=request.principal.subject,
        root_principal="org:acme", delegation_ids=("root-node", "child-node", "terminal-node"),
        delegation_chain_digest="f" * 64, svid_jti="svid-jti-2",
        svid_audience=("adae-gateway",), transport_connection_id="connection-2",
        relay_policy_id="relay-prod", relay_policy_version="v3", audience=request.audience,
        action=request.action, resource=request.resource, verified_at=int(NOW.timestamp()),
        binding_digest="a" * 64,
    )
    decision = await backend.authorize_action(replace(
        request, cross_layer_identity=identity_binding, cross_layer_binding=delegation_binding
    ))
    assert decision.allowed is False
    assert decision.reason == "cross_layer_identity_binding_mismatch"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_reused_delegatee_proof_jti_returns_stable_replay_denial():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = make_backend(ledger)
    request = action_request(chain)

    first = await backend.authorize_action(request)
    second = await backend.authorize_action(request)

    assert first.allowed is True
    assert second.allowed is False
    assert second.reason == "replay_detected"
    assert len(ledger.consume_calls) == 1
    assert ledger.consume_calls[0]["nonce"].startswith("pop:")


@pytest.mark.asyncio
async def test_missing_delegatee_proof_is_denied_before_ledger_acceptance():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = make_backend(ledger)

    decision = await backend.authorize_action(action_request(chain, proof_override=""))

    assert decision.allowed is False
    assert decision.reason == "delegatee_proof_required"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_missing_client_revocation_epoch_is_denied_before_ledger_acceptance():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = make_backend(ledger)

    decision = await backend.authorize_action(action_request(chain, epoch=None))

    assert decision.allowed is False
    assert decision.reason == "revocation_epoch_required"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_delegatee_proof_is_bound_to_oauth_certificate_confirmation():
    chain, root = make_chain()
    ledger = FakeLedger(root)
    backend = make_backend(ledger)
    request = action_request(chain, cnf="A" * 43)
    request = replace(request, principal=replace(request.principal, cnf_x5t_s256="B" * 43))

    decision = await backend.authorize_action(request)

    assert decision.allowed is False
    assert decision.reason == "delegatee_proof_invalid"
    assert ledger.consume_calls == []


@pytest.mark.asyncio
async def test_revoked_intermediate_key_denies_descendant_without_revoking_envelope():
    from ada_ledger.trust import trust_anchor_subject_digest
    chain, root = make_chain()
    ledger = FakeLedger(root)
    ledger.revoked.add(trust_anchor_subject_digest(chain[1]["payload"]["delegatee_signing_key"])[7:])
    decision = await make_backend(ledger).authorize_action(action_request(chain))
    assert not decision.allowed
    assert not ledger.consume_calls



@pytest.mark.asyncio
async def test_signed_constraint_evidence_preserves_nul_inside_jcs_text_for_jsonb():
    chain, root = make_chain()
    sidecars = make_argument_constraints(
        chain,
        [
            {"payment:read": {"memo": {"constraint_type": "not_one_of", "excluded": ["\x00"], "optional": True}}},
            {"payment:read": {"memo": {"constraint_type": "not_one_of", "excluded": ["\x00"], "optional": True}}},
            {"payment:read": {"memo": {"constraint_type": "not_one_of", "excluded": ["\x00"], "optional": True}}},
        ],
    )
    ledger = FakeLedger(root)
    request = action_request(chain, argument_constraints_chain=sidecars)

    decision = await make_backend(ledger).authorize_action(request)

    assert decision.allowed is True
    stored = ledger.consume_calls[0]["verification"]["result_json"]["argument_constraints_chain_jcs"]
    assert r"\u0000" in stored
    assert parse_json_strict(stored.encode("utf-8")) == list(sidecars)


@pytest.mark.asyncio
async def test_noncanonical_companion_input_returns_denial_without_hashing_it_again():
    chain, root = make_chain()
    invalid_chain = [
        {"payload": {"non_finite": float("nan")}, "signature": "invalid"}
        for _ in chain
    ]
    ledger = FakeLedger(root)
    request = action_request(chain, argument_constraints_chain=invalid_chain)

    decision = await make_backend(ledger).authorize_action(request)

    assert decision.allowed is False
    assert decision.reason == "argument_constraints_invalid_or_denied"
    assert decision.evidence_digest
    assert ledger.consume_calls == []
