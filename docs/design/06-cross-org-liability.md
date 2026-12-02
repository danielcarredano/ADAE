# Item 6 — cross-organization liability binding

Status: implemented in 0.18.0 (`liability.py`, migration `20261202000600`, v4
RPC, `accept_request(liability_statements=…)`, MCP `liability_statements`,
optional `liability_statements` in the signed HTTP body).

> **Code is not a legal instrument.** The statement proves, non-repudiably,
> that two organizations' keys agreed to a specific terms *digest* for a
> specific delegation hop. Whether that creates enforceable liability depends
> entirely on the referenced agreement. **Have counsel in each jurisdiction
> review the template agreement before relying on it.**

## When a statement is required

A hop is cross-organization when its issuer and delegatee are both registered
principals (`ada_principal_policies.organization_id`) of different
organizations. Such a hop must carry exactly one valid statement; both Python
(`_verify_cross_org_liability`) and SQL (`ada_accept_action_v4`) enforce it,
so a caller bypassing the Python path is still refused
(`liability_statement_required` / `liability_statement_invalid`).

Principals without an organization registration are treated as same-org; the
registry is admin-managed (no `service_role` DML on its source tables beyond the
existing policy workflow). Deployments that need strict behaviour must register
every principal's organization.

## Statement format (SCITT-aligned)

* **COSE_Sign** (RFC 9052, CBOR tag 98), deterministic CBOR (RFC 8949 §4.2).
* Body protected header: `{3: "application/vnd.adae.liability-statement+json",
  15: {1: <delegator organization>, 2: <hop digest>}}` — content type plus CWT
  claims `iss`/`sub`, as used by IETF SCITT signed statements.
* Payload: RFC 8785 JCS JSON:

```json
{
  "profile": "adae-liability-statement/1",
  "tenant_id": "…", "hop_index": 1, "hop_digest": "<sha256 of the signed delegation envelope>",
  "delegator": {"principal": "agent:a", "organization_id": "acme",   "key_thumbprint": "<RFC 7638>"},
  "delegatee": {"principal": "agent:b", "organization_id": "globex", "key_thumbprint": "<RFC 7638>"},
  "terms": {"id": "adae-interorg", "version": "1.0", "digest": "<sha256 of the agreement text>"},
  "liability_cap_minor": 100000, "currency": "USD", "jurisdiction": "US-DE",
  "effective_at": 1764600000, "expires_at": 1767200000
}
```

* Exactly two `COSE_Signature`s, each EdDSA (alg −8) with a `kid`, signed over
  the standard `Sig_structure` — first the delegator organization key, then the
  delegatee organization key. Keys are active `organization` trust anchors of
  the respective organizations; the thumbprints in the payload must match; the
  two organizations and keys must differ.
* JWS mapping (for stacks without COSE): the same JCS payload in a JWS General
  JSON Serialization with two signatures (`alg: EdDSA`, `kid`) is equivalent;
  ADAE 0.18.0 accepts only the COSE form.

## Enforcement and records

* Terms must be registered and active in `ada_liability_terms` with the same
  digest (versioned; retiring a version blocks new hops under it).
* Validity window, currency (= hop currency), hop index/digest, parties and
  organizations are re-checked in SQL from the payload, and the payload bytes
  must occur inside the COSE bytes whose SHA-256 is the statement digest.
* The first acceptance stores the statement (append-only
  `ada_liability_statements`) and appends a `adae-liability-statement` leaf to
  the tenant transparency log in the same transaction; later requests reuse it.

## Template agreement outline (for counsel; not legal advice)

1. Parties and organization keys (thumbprints) — key rotation and revocation
   procedure, and that ADAE revocation events are notice.
2. Scope: the delegation hop(s) identified by digest; actions/resources/
   audiences/ceilings are those in the signed delegation.
3. Allocation of responsibility for actions executed under the hop; liability
   cap (`liability_cap_minor`, `currency`); exclusions.
4. Evidence: ADAE receipts, witness-cosigned checkpoints and these statements as
   agreed evidence; retention periods.
5. Governing law (`jurisdiction`), dispute resolution, term (`effective_at` /
   `expires_at`) and termination.
6. Versioning: each change produces a new `terms.version` and digest.

## Tests

`tests/test_liability.py`: deterministic CBOR (indefinite length, unsorted
keys, non-minimal ints, trailing bytes); valid statement; missing second
signature; same-org key twice; wrong hop; unregistered terms digest; expired;
wrong party; tampered payload; foreign key with a known kid; currency mismatch;
swapped signature order; PostgreSQL: required, invalid (one organization only),
accepted and logged once, and the RPC refuses a cross-org chain without a
statement even when Python is bypassed.
