"""Environment for red-team attacks: a fresh Supabase-layout database and actors."""
from __future__ import annotations

import base64
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.revocation_delivery import create_revocation_ack_jws
from ada_ledger.signing import LocalEd25519Signer
from ada_ledger.trust import jwk_thumbprint

STUB = Path(__file__).with_name("supabase_platform_stub.sql")


def locate_sql_root() -> Path:
    """Directory that contains ``migrations/`` and ``database/baselines/``."""
    candidates = [Path(os.environ["ADAE_SQL_ROOT"])] if os.getenv("ADAE_SQL_ROOT") else []
    candidates += [Path(__file__).resolve().parents[2]]
    try:
        import ada_ledger

        candidates.append(Path(ada_ledger.__file__).resolve().parent / "sql")
    except ImportError:  # pragma: no cover
        pass
    for root in candidates:
        if (root / "migrations").is_dir() and (root / "database" / "baselines").is_dir():
            return root
    raise FileNotFoundError("cannot find ADAE migrations; set ADAE_SQL_ROOT")


def bootstrap_database(base_dsn: str) -> str:
    """Create a fresh database with the production layout and every migration."""
    import psycopg

    root = locate_sql_root()
    name = f"adae_redteam_{uuid.uuid4().hex[:10]}"
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'CREATE DATABASE "{name}"')
        admin.execute(f'ALTER DATABASE "{name}" SET search_path TO "$user", public, extensions')
    parts = urlsplit(base_dsn)
    dsn = urlunsplit((parts.scheme, parts.netloc, "/" + name, parts.query, parts.fragment))
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute(STUB.read_text())
        conn.execute((root / "database" / "baselines" / "adae_public_schema_snapshot.sql").read_text())
        for path in sorted((root / "migrations").glob("*.sql")):
            conn.execute(path.read_text())
    return dsn


def drop_database(base_dsn: str, dsn: str) -> None:
    import psycopg

    name = urlsplit(dsn).path.lstrip("/")
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')


class Env:
    """One tenant with a root authority, a consumer and helpers."""

    CONSUMER: str

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        # Each harness run owns a distinct trust domain so repeated runs against
        # one migrated database cannot inherit another tenant's global mapping.
        self.trust_domain = f"rt-{uuid.uuid4().hex}.example.org"
        self.CONSUMER = f"spiffe://{self.trust_domain}/ns/prod/adae-executor"
        self.receipt_signer = LocalEd25519Signer("redteam-receipt-key")
        self.root = LocalEd25519Signer("root-key")

    def sql(self, statement: str, params: tuple = ()) -> Any:
        import psycopg

        with psycopg.connect(self.dsn) as conn:
            cursor = conn.execute(statement, params)
            return cursor.fetchall() if cursor.description else None

    def new_tenant(self) -> str:
        user, tenant = uuid.uuid4(), uuid.uuid4()
        self.sql("INSERT INTO auth.users(id,aud,role,email,encrypted_password,raw_app_meta_data,raw_user_meta_data,created_at,updated_at) "
                 "VALUES(%s,'authenticated','authenticated',%s,'','{}','{}',now(),now())", (user, f"{user}@redteam.invalid"))
        self.sql("INSERT INTO public.ada_tenants(id,display_name,created_by) VALUES(%s,%s,%s)", (tenant, "redteam", user))
        return str(tenant)

    def anchor(self, tenant: str, key_type: str, subject: str, jwk: dict[str, str]) -> None:
        import psycopg

        self.sql("""INSERT INTO public.ada_trust_anchors(tenant_id,key_id,key_type,subject,public_jwk,valid_from,status,
                    jwk_thumbprint,proof_verified_at,activated_at)
                    VALUES(%s,%s,%s,%s,%s,now()-interval '1 minute','active',%s,now(),now())""",
                 (tenant, jwk["kid"], key_type, subject, psycopg.types.json.Jsonb(jwk), jwk_thumbprint(jwk)))

    async def open(self):
        from ada_ledger.postgres import PostgresLedger

        self.ledger = PostgresLedger(self.dsn, receipt_signer=self.receipt_signer, min_size=1, max_size=12)
        await self.ledger.open()
        self.tenant = self.new_tenant()
        self.anchor(self.tenant, "root_authority", "org:acme", self.root.public_jwk())
        self.ack = LocalEd25519Signer(self.CONSUMER + "#ack")
        await self.ledger.register_revocation_consumer(
            tenant_id=self.tenant, consumer_id=self.CONSUMER, display_name="redteam",
            key_id=self.ack.kid, public_jwk=dict(self.ack.public_jwk(), alg="EdDSA"))
        return self

    async def close(self):
        await self.ledger.close()

    async def ack_all(self, tenant: str | None = None):
        tenant = tenant or self.tenant
        while claims := await self.ledger.claim_revocation_deliveries(tenant_id=tenant, consumer_id=self.CONSUMER, worker_id="rt"):
            for claim in claims:
                ack = create_revocation_ack_jws(signer=self.ack, key_id=self.ack.kid, tenant_id=tenant,
                                                consumer_id=self.CONSUMER, event_digest=claim.event.event_digest,
                                                consumer_epoch=claim.event.epoch)
                await self.ledger.complete_revocation_delivery(claim=claim, ack_digest=sha256_json({"a": ack}), signed_ack=ack)

    def chain(self, *, principals=("org:acme", "agent:a", "agent:b", "agent:c"), overrides=None, ceilings=(10, 8, 5),
              root=None):
        now = datetime.now(UTC)
        signers = [root or self.root] + [LocalEd25519Signer(f"{p}-key") for p in principals[1:]]
        chain: list[dict] = []
        for hop in range(len(principals) - 1):
            payload = {
                "version": "adae-delegation/1", "id": f"rt-{hop}-{uuid.uuid4().hex[:6]}", "root_id": "root-1",
                "parent_digest": delegation_digest(chain[-1]) if chain else None, "hop": hop,
                "issuer": principals[hop], "issuer_key_id": signers[hop].kid, "delegatee": principals[hop + 1],
                "audience": ["payments-api"], "actions": ["payment:create"], "resources": ["account:123"],
                "not_before": int((now - timedelta(minutes=5)).timestamp()),
                "expires_at": int((now + timedelta(hours=1)).timestamp()) - hop * 60, "max_hops": 4 - hop,
                "max_calls": ceilings[min(hop, len(ceilings) - 1)], "max_spend_minor": 1000 - hop * 100,
                "currency": "USD", "delegatee_signing_key": signers[hop + 1].public_jwk(),
            }
            payload.update((overrides or {}).get(hop, {}))
            chain.append(sign_delegation(payload, signers[hop]._private))
        return chain, signers

    def verification(self, tenant: str | None = None) -> dict[str, Any]:
        result = {"profile": "adae-redteam/1", "n": uuid.uuid4().hex}
        return {"bundle_digest": sha256_json({"b": result}), "profile_version": "adae-redteam/1",
                "trust_policy_version": "redteam/1", "result_digest": sha256_json(result), "result_json": result,
                "spiffe_identity": {"spiffe_id": self.CONSUMER, "svid_audience": ["adae-mcp-executor"],
                                    "svid_expires_at": int((datetime.now(UTC) + timedelta(hours=1)).timestamp())}}

    async def accept(self, chain, *, tenant=None, nonce=None, epoch=None, statements=()):
        tenant = tenant or self.tenant
        await self.ack_all(tenant)
        return await self.ledger.accept_request(
            tenant_id=tenant, consumer_id=self.CONSUMER, delegation_chain=chain,
            action={"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                    "principal_subject": chain[-1]["payload"]["delegatee"], "oauth_client_id": "redteam-client"},
            verification=self.verification(tenant), nonce=nonce or uuid.uuid4().hex,
            nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
            epoch_claim=epoch or await self.ledger.get_revocation_epoch(tenant_id=tenant),
            liability_statements=statements)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
