from __future__ import annotations

import asyncio
import base64
import os
from datetime import UTC, datetime, timedelta

import pytest

try:
    import psycopg
except ImportError:  # pragma: no cover - optional outside the database test extra
    psycopg = None

DSN = os.getenv("ADA_TEST_DATABASE_URL")
BASE_DSN = os.getenv("ADA_TEST_BASE_DATABASE_URL")
if not DSN:
    pytest.skip("set ADA_TEST_DATABASE_URL to run crypto-policy persistence tests", allow_module_level=True)
if psycopg is None:
    raise pytest.UsageError("ADA_TEST_DATABASE_URL is set, but psycopg is unavailable; install the PostgreSQL test dependencies")
if not BASE_DSN:
    raise pytest.UsageError("ADA_TEST_DATABASE_URL is set, but ADA_TEST_BASE_DATABASE_URL is missing; provide a disposable PostgreSQL server DSN for fresh-layout setup")

from adae_testkit import new_tenant
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.crypto_policy import (
    JWS_TYPE,
    CryptoPolicySignatureError,
    CryptoPolicyValidationError,
    TrustedCryptoPolicyKey,
)
from ada_ledger.postgres import PostgresLedger

TARGET = "spiffe://example.org/ns/prod/sa/payment-agent"
ISSUER = "urn:adae:crypto-policy-authority:postgres-tests"


def _b64u(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class PolicySigner:
    def __init__(self, kid: str):
        self.kid = kid
        self.private_key = MLDSA65PrivateKey.generate()
        self.trusted_key = TrustedCryptoPolicyKey(
            kid=kid,
            algorithm="ML-DSA-65",
            issuer=ISSUER,
            public_key_bytes=self.private_key.public_key().public_bytes_raw(),
        )

    def sign_policy(
        self,
        *,
        tenant_id: str,
        epoch: int,
        parent_digest: str | None,
        policy_id: str,
        now: datetime,
    ) -> str:
        issued_at = (now - timedelta(seconds=2)).replace(microsecond=0)
        expires_at = (now + timedelta(days=2)).replace(microsecond=0)

        def stamp(value: datetime) -> str:
            return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")

        signature_purpose = {
            "required_algorithms": ["ML-DSA-65"],
            "allowed_algorithms": ["ML-DSA-65"],
            "legacy_allowed_until": None,
        }
        payload = {
            "schema_version": "adae-crypto-policy/1",
            "policy_id": policy_id,
            "issuer": ISSUER,
            "tenant_id": tenant_id,
            "target_spiffe_id": TARGET,
            "epoch": epoch,
            "issued_at": stamp(issued_at),
            "not_before": stamp(issued_at),
            "expires_at": stamp(expires_at),
            "parent_policy_digest": parent_digest,
            "purposes": {
                "tls_key_establishment": {
                    "allowed_groups": ["X25519MLKEM768"],
                    "allow_classical_fallback": False,
                },
                "delegation_signature": signature_purpose,
                "revocation_signature": signature_purpose,
                "evidence_signature": signature_purpose,
            },
        }
        header = {
            "alg": "ML-DSA-65",
            "kid": self.kid,
            "typ": JWS_TYPE,
        }
        protected = _b64u(canonicalize_json(header))
        body = _b64u(canonicalize_json(payload))
        signing_input = f"{protected}.{body}".encode("ascii")
        signature = self.private_key.sign(signing_input, context=b"")
        return f"{protected}.{body}.{_b64u(signature)}"


def _run(coro):
    return asyncio.run(coro)


def test_postgres_crypto_policy_history_key_lifecycle_and_anti_rollback():
    tenant = new_tenant(DSN)
    signer1 = PolicySigner("policy-key-1")
    signer2 = PolicySigner("policy-key-2")
    now = datetime.now(UTC).replace(microsecond=0)

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=4)
        await ledger.open()
        try:
            assert await ledger.register_crypto_policy_trust_key(
                tenant_id=tenant, trusted_key=signer1.trusted_key
            ) is True
            assert await ledger.register_crypto_policy_trust_key(
                tenant_id=tenant, trusted_key=signer1.trusted_key
            ) is False

            first_jws = signer1.sign_policy(
                tenant_id=tenant,
                epoch=1,
                parent_digest=None,
                policy_id="payment-agent-policy-v1",
                now=now,
            )
            first = await ledger.publish_crypto_policy(
                tenant_id=tenant,
                target_spiffe_id=TARGET,
                compact_jws=first_jws,
                now=now,
            )
            assert first.epoch == 1
            loaded_first = await ledger.load_crypto_policy_for_execution(
                tenant_id=tenant, target_spiffe_id=TARGET, now=now
            )
            assert loaded_first.policy_digest == first.policy_digest

            expired_jws = signer1.sign_policy(
                tenant_id=tenant,
                epoch=2,
                parent_digest=first.policy_digest,
                policy_id="expired-at-database-append",
                now=now - timedelta(days=3),
            )
            with pytest.raises(psycopg.Error, match="must be currently valid"):
                await ledger.publish_crypto_policy(
                    tenant_id=tenant,
                    target_spiffe_id=TARGET,
                    compact_jws=expired_jws,
                    now=now - timedelta(days=3),
                )

            # Rotate to a new public key without rewriting or deleting the
            # previous key or signed policy history.
            assert await ledger.register_crypto_policy_trust_key(
                tenant_id=tenant, trusted_key=signer2.trusted_key
            ) is True
            second_jws = signer2.sign_policy(
                tenant_id=tenant,
                epoch=2,
                parent_digest=first.policy_digest,
                policy_id="payment-agent-policy-v2",
                now=now,
            )
            second = await ledger.publish_crypto_policy(
                tenant_id=tenant,
                target_spiffe_id=TARGET,
                compact_jws=second_jws,
                now=now,
            )
            assert second.epoch == 2
            loaded_second = await ledger.load_crypto_policy_for_execution(
                tenant_id=tenant, target_spiffe_id=TARGET, now=now
            )
            assert loaded_second.policy_id == "payment-agent-policy-v2"
            assert loaded_second.signing_kid == signer2.kid

            # The old public key is terminally revoked, but the current policy
            # remains verifiable because it was signed by the rotated key.
            revoked_at = await ledger.revoke_crypto_policy_trust_key(
                tenant_id=tenant, key_id=signer1.kid
            )
            assert revoked_at is not None
            assert await ledger.revoke_crypto_policy_trust_key(
                tenant_id=tenant, key_id=signer1.kid
            ) == revoked_at
            assert (
                await ledger.load_crypto_policy_for_execution(
                    tenant_id=tenant, target_spiffe_id=TARGET, now=now
                )
            ).policy_digest == second.policy_digest

            # A policy signed by the revoked key is rejected even if its
            # content presents the next epoch and correct parent digest.
            revoked_key_jws = signer1.sign_policy(
                tenant_id=tenant,
                epoch=3,
                parent_digest=second.policy_digest,
                policy_id="signed-by-revoked-key",
                now=now,
            )
            with pytest.raises(CryptoPolicySignatureError, match="revoked"):
                await ledger.publish_crypto_policy(
                    tenant_id=tenant,
                    target_spiffe_id=TARGET,
                    compact_jws=revoked_key_jws,
                    now=now,
                )

            wrong_parent = signer2.sign_policy(
                tenant_id=tenant,
                epoch=3,
                parent_digest="sha256:" + "f" * 64,
                policy_id="forked-policy",
                now=now,
            )
            with pytest.raises(CryptoPolicyValidationError, match="parent digest"):
                await ledger.publish_crypto_policy(
                    tenant_id=tenant,
                    target_spiffe_id=TARGET,
                    compact_jws=wrong_parent,
                    now=now,
                )

            old_replay = signer2.sign_policy(
                tenant_id=tenant,
                epoch=1,
                parent_digest=None,
                policy_id="old-replayed-policy",
                now=now,
            )
            with pytest.raises(CryptoPolicyValidationError, match="high-water mark"):
                await ledger.publish_crypto_policy(
                    tenant_id=tenant,
                    target_spiffe_id=TARGET,
                    compact_jws=old_replay,
                    now=now,
                )

            with pytest.raises(CryptoPolicyValidationError, match="different immutable key material"):
                replacement = PolicySigner(signer2.kid)
                await ledger.register_crypto_policy_trust_key(
                    tenant_id=tenant, trusted_key=replacement.trusted_key
                )

            # Revoking the currently active signer fails closed on the next
            # execution-time policy load without altering append-only history.
            await ledger.revoke_crypto_policy_trust_key(tenant_id=tenant, key_id=signer2.kid)
            with pytest.raises(CryptoPolicySignatureError, match="revoked"):
                await ledger.load_crypto_policy_for_execution(
                    tenant_id=tenant, target_spiffe_id=TARGET, now=now
                )
        finally:
            await ledger.close()

    _run(run())

    with psycopg.connect(DSN) as conn:
        history = conn.execute(
            """SELECT epoch,policy_id,signing_key_id
                 FROM public.ada_crypto_policy_versions
                WHERE tenant_id=%s::uuid AND target_spiffe_id=%s
                ORDER BY epoch""",
            (tenant, TARGET),
        ).fetchall()
        assert history == [
            (1, "payment-agent-policy-v1", "policy-key-1"),
            (2, "payment-agent-policy-v2", "policy-key-2"),
        ]
        # History is append-only even when using the elevated test DB role.
        with pytest.raises(psycopg.Error), conn.transaction():
            conn.execute(
                """UPDATE public.ada_crypto_policy_versions
                          SET policy_id='rewritten'
                        WHERE tenant_id=%s::uuid AND target_spiffe_id=%s AND epoch=2""",
                (tenant, TARGET),
            )
        with pytest.raises(psycopg.Error), conn.transaction():
            conn.execute(
                """DELETE FROM public.ada_crypto_policy_versions
                        WHERE tenant_id=%s::uuid AND target_spiffe_id=%s AND epoch=2""",
                (tenant, TARGET),
            )


def test_postgres_crypto_policy_concurrent_epoch_publish_serializes_without_fork():
    tenant = new_tenant(DSN)
    signer = PolicySigner("concurrent-policy-key")
    now = datetime.now(UTC).replace(microsecond=0)
    genesis_jws = signer.sign_policy(
        tenant_id=tenant, epoch=1, parent_digest=None, policy_id="concurrent-genesis", now=now
    )

    async def run():
        ledger = PostgresLedger(DSN, min_size=1, max_size=6)
        await ledger.open()
        try:
            await ledger.register_crypto_policy_trust_key(tenant_id=tenant, trusted_key=signer.trusted_key)
            genesis = await ledger.publish_crypto_policy(
                tenant_id=tenant, target_spiffe_id=TARGET, compact_jws=genesis_jws, now=now
            )
            candidates = [
                signer.sign_policy(
                    tenant_id=tenant,
                    epoch=2,
                    parent_digest=genesis.policy_digest,
                    policy_id=f"concurrent-candidate-{index}",
                    now=now,
                )
                for index in range(2)
            ]

            start_barrier = asyncio.Barrier(2)

            async def publish(token):
                await start_barrier.wait()
                try:
                    return await ledger.publish_crypto_policy(
                        tenant_id=tenant, target_spiffe_id=TARGET, compact_jws=token, now=now
                    )
                except CryptoPolicyValidationError as exc:
                    return exc

            results = await asyncio.gather(*(publish(token) for token in candidates))
            assert sum(not isinstance(result, Exception) for result in results) == 1
            assert sum(isinstance(result, CryptoPolicyValidationError) for result in results) == 1
            latest = await ledger.load_crypto_policy_for_execution(
                tenant_id=tenant, target_spiffe_id=TARGET, now=now
            )
            assert latest.epoch == 2
        finally:
            await ledger.close()

    _run(run())


def test_postgres_crypto_policy_trust_key_rpc_rejects_noncanonical_key_ids():
    tenant = new_tenant(DSN)
    public_key = MLDSA65PrivateKey.generate().public_key().public_bytes_raw()
    with psycopg.connect(DSN) as conn, pytest.raises(psycopg.Error):
        conn.execute(
            """SELECT public.ada_crypto_policy_register_trust_key_v1(
                       %s::uuid,%s,%s,%s,%s,%s,%s
                   )""",
            (tenant, "old key", ISSUER, "ML-DSA-65", public_key, None, None),
        )


def test_postgres_crypto_policy_tables_are_rpc_only_for_service_role():
    with psycopg.connect(DSN) as conn:
        rows = conn.execute(
            """SELECT
                 has_table_privilege('anon','public.ada_crypto_policy_trust_keys','SELECT'),
                 has_table_privilege('authenticated','public.ada_crypto_policy_trust_keys','SELECT'),
                 has_table_privilege('service_role','public.ada_crypto_policy_trust_keys','SELECT,INSERT,UPDATE,DELETE'),
                 has_table_privilege('anon','public.ada_crypto_policy_versions','SELECT'),
                 has_table_privilege('authenticated','public.ada_crypto_policy_versions','SELECT'),
                 has_table_privilege('service_role','public.ada_crypto_policy_versions','SELECT,INSERT,UPDATE,DELETE'),
                 has_function_privilege('anon','public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)','EXECUTE'),
                 has_function_privilege('authenticated','public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)','EXECUTE'),
                 has_function_privilege('anon','public.ada_crypto_policy_revoke_trust_key_v1(uuid,text)','EXECUTE'),
                 has_function_privilege('authenticated','public.ada_crypto_policy_revoke_trust_key_v1(uuid,text)','EXECUTE'),
                 has_function_privilege('anon','public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamp with time zone,timestamp with time zone,timestamp with time zone)','EXECUTE'),
                 has_function_privilege('authenticated','public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamp with time zone,timestamp with time zone,timestamp with time zone)','EXECUTE'),
                 has_function_privilege('service_role','public.ada_crypto_policy_register_trust_key_v1(uuid,text,text,text,bytea,timestamp with time zone,timestamp with time zone)','EXECUTE'),
                 has_function_privilege('service_role','public.ada_crypto_policy_revoke_trust_key_v1(uuid,text)','EXECUTE'),
                 has_function_privilege('service_role','public.ada_crypto_policy_append_v1(uuid,text,bigint,text,text,text,text,text,text,text,timestamp with time zone,timestamp with time zone,timestamp with time zone)','EXECUTE')"""
        ).fetchone()
        assert rows == (False,) * 12 + (True,) * 3
