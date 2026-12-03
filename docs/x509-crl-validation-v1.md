# ADAE X.509 CRL validation and anti-rollback

**Status:** implemented and locally verified with signed test CRLs  
**Scope:** SPIFFE X.509 Workload API, inbound mTLS, outbound mTLS  
**Live SPIRE CRL status:** the disposable SPIRE 1.16.0 Workload API run on 2026-12-02 published zero CRLs. This work therefore proves ADAE's CRL handling and TLS enforcement with generated, issuer-signed CRLs; it does not claim that the SPIRE deployment used in that lab publishes CRLs.

## Validation contract

For a CRL to be accepted, ADAE requires:

- Its issuer name and AuthorityKeyIdentifier key identifier to match the selected CA certificate.
- The issuer to be a CA and its key usage to permit cRLSign.
- A valid signature under that issuer public key (RSA PKCS#1 v1.5, RSA-PSS, ECDSA, DSA, Ed25519, or Ed448).
- A mandatory CRLNumber in the supported 20-octet range.
- thisUpdate and nextUpdate to form a valid, current interval. The default clock skew allowance for a future thisUpdate is 30 seconds.
- No unsupported critical extension, delta CRL, indirect CRL, scoped/partitioned CRL, or indirect entry.

ADAE selects the highest-numbered valid full CRL for an issuer. Different content using the same number is treated as equivocation. A lower CRL number is a rollback and fails closed.

The current implementation deliberately rejects delta, indirect, and scoped CRLs rather than partially interpreting them. It also rejects removeFromCRL entries because unrevocation/delta semantics are not implemented. It does not support CRL distribution-point partitioning or delta-base composition.

## SPIFFE Workload API snapshots

FetchX509SVID and FetchX509Bundles each carry a complete global CRL snapshot. Their RPC streams can be delivered at different times, so ADAE does not union them or infer ordering from local receive timestamps. The latest complete snapshots must agree on the CRL set. If they differ, the client reports an inconsistent snapshot and fails closed until the streams converge.

CRLs from a Workload API snapshot are validated before they are used for application-level revocation checks. The same verified CRL set is passed to the TLS contexts.

## TLS enforcement

When CRLs are present, the standalone SVID server-context utility, the inbound listener router context, its SNI-selected generation contexts, and the outbound client context load the combined CA/CRL PEM file through OpenSSL's cafile interface and enable VERIFY_CRL_CHECK_CHAIN. This is intentional: in the tested Python/OpenSSL runtime, load_verify_locations(cadata=...) loaded the CA certificates but did not load the CRLs. The protected short-lived PEM file is removed after OpenSSL loads the store.

With ADAE_REQUIRE_SPIFFE_X509_CRL=true, ADAE requires a current CRL for the relevant chain and refuses to publish a TLS context when the CRL is missing, the Workload API snapshots disagree, or the platform lacks chain-wide CRL verification support. The OpenSSL handshake performs transport-level chain revocation checking; the separate ADAE X.509 verifier also checks the certificate chain before admitting the peer to the application.

The SNI listener maintains an append-only CRL trust store across rotations. Newly received CRLs are added, subject to a 128-CRL listener limit; roots are subject to the existing 64-root limit. A controlled listener restart is required after either cap is reached. The append-only listener store avoids erasing a previously observed revocation during a rotation. New TLS generation contexts use the current complete CRL snapshot.

## Trusted PEM CRL distribution fallback

Some SPIRE Workload API deployments may not populate CRLs in either complete response stream. In SPIRE-managed host mode, configure an independently trusted PEM CRL bundle as an additive source:

    ADAE_SPIFFE_X509_CRL_FILE=/var/lib/adae/crl/issuer-crls.pem
    ADAE_REQUIRE_SPIFFE_X509_CRL=true

The PEM file must contain only X.509 CRL PEM blocks. It is read through the bounded, non-symlink file provider; the provider rejects non-regular files and group/world-writable files, and accepts at most 4 MiB and 128 CRLs by default. The CRLs are still independently validated for issuer, AuthorityKeyIdentifier, signature, validity interval, scope and CRL number before use. The file source does not override or hide inconsistent Workload API snapshots: if the SVID and bundle streams disagree, the snapshot still fails closed.

This setting is accepted only with SPIRE-managed X.509 TLS rotation. Static file-based mTLS mode rejects the CRL-file setting because it does not currently have a configured rotation/distribution lifecycle for that source. For outbound mTLS, a deployment can supply the same PemFileX509CrlProvider through the outbound client additional_crl_provider callback.

## Persistent CRL-number high-water marks

Without persistent state, the verifier protects against CRL number rollback for the lifetime of its process. To preserve the high-water marks across process restarts, configure:

    ADAE_SPIFFE_X509_CRL_STATE_FILE=/var/lib/adae/crl/high-water.json

The file and sibling .lock file are created automatically. The parent directory must already exist, be owned by the ADAE runtime UID, and not be group/world writable. The state and lock files are owner-only (mode 0600). Use a dedicated directory owned by the service account, for example:

    install -d -m 0700 -o adae -g adae /var/lib/adae/crl
    export ADAE_SPIFFE_X509_CRL_STATE_FILE=/var/lib/adae/crl/high-water.json

The state store uses a process-shared POSIX file lock, strict schema and duplicate-key checks, a temporary file, fsync, atomic rename, and directory fsync. All ADAE SPIFFE CRL verifier instances in that process use the same environment-configured store.

This protects against ordinary process restarts and unprivileged state-file tampering on the same host. It is **not** proof against a privileged operator who can restore an older filesystem snapshot, and it does not coordinate independent hosts. Use the PostgreSQL backend below for shared multi-host application-writer coordination. The file store assumes local POSIX filesystem semantics; do not assume flock behaves safely on arbitrary network filesystems.

If neither the file nor PostgreSQL state variable is configured, CRL high-water marks are process-local and are reset when that process restarts.

## Shared PostgreSQL state across hosts

The protected local file store does not coordinate independent hosts. For a shared database-backed CRL-number high-water authority, configure:

    ADAE_SPIFFE_X509_CRL_STATE_DATABASE_URL='postgresql://adae_runtime@db.example.net:5432/adae?sslmode=verify-full&sslrootcert=/etc/ssl/certs/customer-db-ca.pem'

The database backend requires sslmode=verify-full (CA-chain and hostname verification) and an active TLS connection, and uses the guarded PostgreSQL functions from migration 20261203011500_adae_x509_crl_shared_state_v1.sql. Its issuer key is a domain-separated SHA-256 digest of the issuer subject DER plus Subject Key Identifier, so CA certificate reissuance with the same subject/key does not reset CRL history. It also dual-writes the older certificate-fingerprint alias to preserve state from earlier draft builds. The private table is not directly accessible to application roles; PostgreSQL serializes per-issuer updates and rejects rollback/equivocation inside the transaction. A configured database backend fails closed on connection, migration, grant or TLS errors and never falls back to process-local state.

Configure exactly one persistent backend: the file and database environment variables cannot be set together. Apply the migration through the normal reviewed migration process before setting the database URL. Supabase service_role receives only the two function EXECUTE grants; dedicated RDS roles need the explicit grants and must not receive table or private-schema access. Use sslmode=verify-full with a trusted database CA file.

This provides shared application-writer monotonicity while committed database transactions are preserved. It is not protection against a privileged database administrator restoring an older snapshot or altering the guarded functions/table. Asynchronous failover can also lose acknowledged transactions; multi-region deployments need an independent monotonic authority or a zero-loss durability design. See x509-crl-shared-state-v1.md for the storage boundary and runbook.

## Reproduction and evidence

Run the focused tests from the repository root using the project's test dependencies:

    python -m pytest -q \
      tests/test_x509_crl.py \
      tests/test_spiffe_x509_workload_api.py \
      tests/test_x509_tls_rotation.py \
      tests/test_spiffe_x509_outbound.py

The machine-readable local verification summary is docs/benchmark-evidence/2026-12-02/x509-crl-validation-v1.json.

The tests cover signer/key binding, mandatory CRL metadata, cRLSign, signatures, time bounds, unsupported scope/delta forms, rollback and equivocation (including after constructing a new verifier from the persistent state file), symlink/tamper protections, Workload API snapshot disagreement, and actual inbound/outbound TLS rejection before protected HTTP handling.
