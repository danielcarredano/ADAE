# ADAE shared X.509 CRL anti-rollback state

**Status:** implemented; locally verified against a disposable PostgreSQL 17 database  
**Scope:** shared CRL-number high-water state for multiple ADAE processes and hosts  
**Migration:** 20261203011500_adae_x509_crl_shared_state_v1.sql

## Why this exists

The local ADAE_SPIFFE_X509_CRL_STATE_FILE backend uses POSIX flock and atomic file replacement. It is suitable for a single host (and multiple processes sharing one supported local filesystem), but it does not coordinate independent hosts.

The PostgreSQL backend coordinates separate application instances through one transactional database. Each verifier submits a stable issuer-identity digest, accepted CRL number and CRL-content SHA-256 fingerprint. The issuer digest is SHA-256 over a domain separator, the DER-encoded issuer distinguished name and the issuer Subject Key Identifier; it remains stable across reissued or cross-signed CA certificates that retain the same subject and signing key. PostgreSQL serializes each issuer row with SELECT FOR UPDATE; lower numbers and same-number/different-content updates are rejected in the database transaction. Issuers in a batch are processed in sorted fingerprint order to reduce deadlock risk. A failed batch rolls back all its changes.

## Storage and authorization boundary

The migration creates adae_private.x509_crl_high_water, outside the PostgREST-exposed public schema. Runtime roles do not receive direct table or private-schema access. They call two SECURITY DEFINER functions with pinned search paths:

- public.adae_x509_crl_state_load_v1()
- public.adae_x509_crl_state_update_v1(jsonb)

The update function independently validates the JSON record shape, SHA-256 encodings, integer CRL-number range, duplicate issuer entries and maximum batch size (128). It enforces monotonicity while holding database row locks. PUBLIC execution is revoked. The migration grants function execution to service_role only when that role exists; other runtime roles require an explicit database-administrator grant.

For a dedicated RDS/runtime role, grant only the function boundary:

    GRANT EXECUTE ON FUNCTION public.adae_x509_crl_state_load_v1() TO adae_runtime;
    GRANT EXECUTE ON FUNCTION public.adae_x509_crl_state_update_v1(jsonb) TO adae_runtime;

Do not grant that role access to adae_private or the underlying table. Confirm function ownership and grants in the target database after applying the migration.

## Configuration

Use one persistent backend. X509CrlVerifier.from_environment() rejects simultaneous file and database settings.

For a shared multi-host database, inject the database URL from a secret manager or workload credential provider:

    ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL='postgresql://adae_runtime@db.example.net:5432/adae?sslmode=verify-full&sslrootcert=/etc/ssl/certs/customer-db-ca.pem'

The PostgreSQL backend requires sslmode=verify-full, which verifies both the CA chain and database hostname. The runtime also refuses to read or update state if the active connection does not report TLS in use. Never put the URL, password or IAM token in source control or logs.

The migration is a reviewed schema change. It is not automatically applied by the Python runtime. Apply it through the deployment's normal migration process before enabling the database setting. The migration is mirrored under supabase/migrations/ and checked byte-for-byte by tests/test_supabase_migration_mirror.py.

For a single host, the existing file backend remains supported:

    install -d -m 0700 -o adae -g adae /var/lib/adae/crl
    ADAE_SPIFFE_X509_CRL_STATE_FILE=/var/lib/adae/crl/high-water.json

When neither backend is configured, CRL-number state remains process-local and is lost on process restart.

## Failure behavior

Database connection failures, missing migrations, insufficient function grants, malformed returned state, and TLS failures raise X509CrlValidationError. The verifier does not fall back to process-local or file state after a configured PostgreSQL backend fails. This preserves fail-closed behavior instead of silently accepting stale state.

All hosts that enforce the same issuing CA must use the same authoritative writable PostgreSQL cluster and the same CRL state schema. Do not point some hosts at a lagging read replica or an independent database. A multi-region deployment must account for replication durability and failover RPO: asynchronous replication can lose acknowledged transactions during failover.

## Threat-model boundary

This is multi-host application-writer coordination, not an externally anchored monotonic counter. It protects against concurrent application instances, process restarts and stale application caches as long as the database preserves committed transactions and the guarded functions/table remain trusted.

It does not protect against a privileged database administrator altering the functions/table, restoring an older database snapshot, or promoting a replica that has lost acknowledged writes. Those threats require a separately administered monotonic authority or a restore/failover design with a zero-loss commit guarantee and independent audit. The local file backend likewise does not protect against privileged filesystem snapshot rollback.

## Verification

The new integration suite is tests/test_x509_crl_postgres.py. It covers:

- sslmode=verify-full configuration and active TLS enforcement, plus strict database-row decoding;
- monotonic increase, exact duplicate idempotence, rollback and same-number equivocation;
- verifier state surviving construction of another verifier instance;
- all-or-nothing multi-issuer updates on conflict;
- twelve simultaneous independent database clients racing to publish CRL numbers;
- denial of direct private-table access and function execution to anon.

Run it against a disposable database after applying the migration:

    ADAE_CRL_TEST_DATABASE_URL='postgresql://.../adae_test' python -m pytest -q tests/test_x509_crl_postgres.py

The full migration chain, including this migration, was applied to a fresh Supabase-layout PostgreSQL 17 database. The PostgreSQL backend suite passed 11 tests, including 12 simultaneous database clients, service_role function-only use, restart persistence, rollback/equivocation, and atomic batch rejection. The CRL verifier tests also prove that a reissued CA certificate with the same subject and key cannot reset CRLNumber state, and that legacy certificate-fingerprint state is carried forward. The broader CRL/X.509/SPIRE/TLS/host/migration regression count is recorded in the machine-readable evidence. The migration was not applied to hosted Supabase or any customer database.
