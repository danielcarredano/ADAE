# Live SPIRE durable certificate-revocation verification

**Date:** 2026-12-02  
**SPIRE:** 1.16.0  
**Environment:** disposable local SPIRE server/agent and disposable PostgreSQL 17  
**Status:** passed for ADAE durable certificate-fingerprint revocation; native SPIRE CRL publication remains unverified.

## What was exercised

The lab attested independent server and client workload identities (adae-inbound-server and adae-outbound-client) using distinct Unix UIDs. It performed a real SPIRE upstream-CA rollover, revoked the old upstream authority, pruned the old trust root, re-attested the agent, and obtained fresh workload SVIDs.

Using those freshly issued SVIDs, the follow-on harness established real mutual TLS and sent two authenticated requests over the same HTTP/1.1 keep-alive socket. It then:

1. Derived the RFC 8705 certificate thumbprint from the actual client SVID leaf.
2. Committed an ADAE durable revocation event for that certificate subject in the disposable PostgreSQL ledger.
3. Pushed the committed subject digest into the live connection registry and observed the existing mTLS socket close.
4. Established a new TLS session using the same still-valid SVID, then verified that ADAE returned 403 connection_revoked before protected application code ran.

The protected application handler was called exactly twice, for the two pre-revocation requests. The third request was rejected by the guard. The complete machine-readable evidence is in docs/benchmark-evidence/2026-12-02/live-spire-durable-certificate-revocation-v1.json.

## Defect found and fixed

The live test exposed an ordering bug in RevocationConnectionGuard: for a newly arriving connection whose certificate was already revoked, the guard invoked the socket closer before sending the denial. That could discard the intended 403 response. The guard now marks the connection dead first, sends the fail-closed denial, and invokes the registered closer in a finally block. The regression test test_new_revoked_connection_receives_denial_before_transport_close asserts the ordering; the live socket test verifies the actual 403 and connection closure.

## Important limitation: native CRL path

The SPIRE 1.16.0 Workload API responses in this lab contained **zero CRLs** for both server and client workloads. This test therefore does **not** claim that SPIRE published a CRL, that an X.509 leaf was rejected during the TLS handshake because of a CRL, or that native CRL distribution is interoperable. A fresh TLS handshake after ADAE revocation succeeds at the TLS layer; ADAE then rejects the authenticated request using its durable certificate-fingerprint revocation state.

Native CRL publication and TLS-layer CRL rejection remain a separate interoperability gate. Do not enable a deployment's ADAE_REQUIRE_SPIFFE_X509_CRL setting unless its Workload API actually supplies current, trusted CRLs and the deployment's full chain behavior has been validated.

## Reproduction

From the repository root, with the disposable PostgreSQL test schema already initialized:

    ADA_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/adae_test       bash scripts/run_live_spire_independent_workloads.sh       build/verification/live-spire-independent-workloads-go-cross-layer.json

The live workflow stages only the required source/test helpers into its temporary SPIRE lab directory. It verifies the pinned SPIRE release archive checksum and removes the temporary lab after the run unless ADAE_KEEP_LIVE_SPIRE_LAB=1 is set for debugging. It does not contact hosted Supabase, a customer SPIRE deployment, or a production cloud service.
