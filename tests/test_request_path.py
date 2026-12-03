from __future__ import annotations

from datetime import UTC, datetime

import pytest
from adae_testkit import KeySigner, build_chain

from ada_ledger.request_path import (
    RequestDenied,
    RevocationEpochClaim,
    validate_amount,
    verify_chain_for_request,
)


class RootResolver:
    def __init__(self, jwk):
        self.jwk = jwk
        self.calls = []

    async def resolve_delegation_root_keys(self, *, tenant_id: str, issuer: str):
        self.calls.append((tenant_id, issuer))
        return {self.jwk["kid"]: self.jwk}


def test_revocation_epoch_claim_rejects_boolean_and_negative_values():
    with pytest.raises(RequestDenied, match="epoch must be a non-negative integer"):
        RevocationEpochClaim(epoch=True, observed_at=100)
    with pytest.raises(RequestDenied, match="observed_at must be a non-negative integer"):
        RevocationEpochClaim(epoch=2, observed_at=-1)


def test_validate_amount_uses_terminal_currency_when_no_currency_is_supplied():
    assert validate_amount(0, None, "USD") == (0, "USD")
    assert validate_amount(1250, "USD", "USD") == (1250, "USD")


@pytest.mark.parametrize("amount", [True, False, 1.5, "10", -1, 10**24])
def test_validate_amount_rejects_non_integer_boolean_negative_and_overflow(amount):
    with pytest.raises(RequestDenied) as exc:
        validate_amount(amount, "USD", "USD")
    assert exc.value.reason == "invalid_amount"


def test_validate_amount_rejects_currency_that_differs_from_terminal_delegation():
    with pytest.raises(RequestDenied) as exc:
        validate_amount(100, "EUR", "USD")
    assert exc.value.reason == "currency_mismatch"


@pytest.mark.asyncio
async def test_request_verification_derives_chain_digests_and_revocation_subjects():
    root = KeySigner("root-key")
    chain, _ = build_chain(root_signer=root)
    resolver = RootResolver(root.public_jwk())

    verified = await verify_chain_for_request(
        resolver,
        tenant_id="tenant-acme",
        chain=chain,
        action="payment:create",
        resource="account:123",
        audience="payments-api",
        now=datetime.now(UTC),
    )

    assert resolver.calls == [("tenant-acme", "org:acme")]
    assert verified.tenant_id == "tenant-acme"
    assert len(verified.digests) == len(chain)
    assert verified.terminal["delegatee"] == "agent:c"
    assert len(verified.subject_digests()) >= len(chain)


@pytest.mark.asyncio
async def test_request_verification_fails_closed_on_tampered_signature():
    root = KeySigner("root-key")
    chain, _ = build_chain(root_signer=root)
    chain[-1] = {**chain[-1], "signature": "A" * 86}

    with pytest.raises(RequestDenied) as exc:
        await verify_chain_for_request(
            RootResolver(root.public_jwk()),
            tenant_id="tenant-acme",
            chain=chain,
            action="payment:create",
            resource="account:123",
            audience="payments-api",
            now=datetime.now(UTC),
        )
    assert exc.value.reason == "invalid_delegation_chain"


@pytest.mark.asyncio
async def test_request_verification_rejects_empty_and_oversized_chains_before_root_lookup():
    root = KeySigner("root-key")
    resolver = RootResolver(root.public_jwk())
    for chain in ([], [{}] * 17):
        with pytest.raises(RequestDenied) as exc:
            await verify_chain_for_request(
                resolver,
                tenant_id="tenant-acme",
                chain=chain,
                action="payment:create",
                resource="account:123",
                audience="payments-api",
            )
        assert exc.value.reason == "invalid_delegation_chain"
    assert resolver.calls == []
