"""Deterministic ADAE conformance vectors.

Every vector is a self-contained JSON object::

    {"id": "...", "suite": "...", "description": "...", "now": 1800000000,
     "input": {...}, "expect": {"valid": true|false, "reason_class": "..."}}

Keys are derived from fixed seeds and Ed25519 signatures are deterministic, so
``adae-conformance generate`` reproduces byte-identical files. ``reason_class``
is informative; conformance is judged on ``valid``.
"""
from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ada_ledger.binding import create_delegatee_proof
from ada_ledger.canonical_json import canonicalize_json
from ada_ledger.cross_org_responsibility import (
    _b64,
    _unb64,
    cbor_decode,
    cbor_encode,
    sign_responsibility_statement,
    statement_payload,
)
from ada_ledger.delegation import delegation_digest, sign_delegation
from ada_ledger.receipts import RECEIPT_TYP, sign_jws
from ada_ledger.revocation_authority import create_revocation_request
from ada_ledger.revocation_subjects import key_subject_digest, principal_subject_digest
from ada_ledger.tlog import (
    add_signature_lines,
    checkpoint_body,
    consistency_proof,
    cosignature_line,
    inclusion_proof,
    root_from_leaf_hashes,
    sign_checkpoint,
    verifier_for,
)
from ada_ledger.transparency import leaf_hash
from ada_ledger.trust import jwk_thumbprint

from .keys import FIXED_NOW, b64u, fixed_signer

TENANT = "00000000-0000-4000-8000-00000000c0f0"
PRINCIPALS = ("org:acme", "agent:a", "agent:b", "agent:c", "agent:d")
SIGNERS = {name: fixed_signer(name, f"{name}-key") for name in PRINCIPALS}
ROOT_KEY_ID = "org:acme-key"


def _payload(hop: int, parent: dict | None, overrides: dict[str, Any]) -> dict[str, Any]:
    payload = {
        "version": "adae-delegation/1", "id": f"node-{hop}", "root_id": "root-1",
        "parent_digest": delegation_digest(parent) if parent else None, "hop": hop,
        "issuer": PRINCIPALS[hop], "issuer_key_id": SIGNERS[PRINCIPALS[hop]].kid, "delegatee": PRINCIPALS[hop + 1],
        "audience": ["payments-api"], "actions": ["payment:create", "payment:read"], "resources": ["account:123"],
        "not_before": FIXED_NOW - 3600, "expires_at": FIXED_NOW + 3600 - hop * 60, "max_hops": 4 - hop,
        "max_calls": 10 - hop * 2, "max_spend_minor": 1000 - hop * 200, "currency": "USD",
        "delegatee_signing_key": SIGNERS[PRINCIPALS[hop + 1]].public_jwk(),
    }
    payload.update(overrides)
    return payload


def chain(overrides: dict[int, dict[str, Any]] | None = None, signer_for: dict[int, Any] | None = None,
          hops: int = 3) -> list[dict]:
    result: list[dict] = []
    for hop in range(hops):
        # max_hops is the highest hop index allowed. A four-hop chain needs room for hop 3.
        base = {"max_hops": 6 - hop} if hops > 3 else {}
        payload = _payload(hop, result[-1] if result else None, {**base, **(overrides or {}).get(hop, {})})
        signer = (signer_for or {}).get(hop, SIGNERS[PRINCIPALS[hop]])
        result.append(sign_delegation(payload, signer._private))
    return result


def _delegation_input(c: list[dict], **extra) -> dict[str, Any]:
    data = {"chain": c, "trusted_root_keys": {ROOT_KEY_ID: SIGNERS["org:acme"].public_jwk()},
            "expected_root_issuer": "org:acme", "audience": "payments-api", "action": "payment:create",
            "resource": "account:123"}
    data.update(extra)
    return data


def _vector(vid: str, suite: str, description: str, data: dict, valid: bool, reason: str = "") -> dict[str, Any]:
    return {"id": vid, "suite": suite, "description": description, "now": FIXED_NOW, "input": data,
            "expect": {"valid": valid, **({"reason_class": reason} if reason else {})}}


def delegation_vectors() -> list[dict]:
    v = [_vector("delegation/valid/three-hop", "delegation", "valid three-hop attenuated chain", _delegation_input(chain()), True)]
    bad_sig = copy.deepcopy(chain())
    bad_sig[1]["signature"] = b64u(b"\x00" * 64)
    v.append(_vector("delegation/invalid/bad-signature", "delegation", "hop 1 signature replaced", _delegation_input(bad_sig), False, "signature"))
    tampered = copy.deepcopy(chain())
    tampered[2]["payload"]["max_calls"] = 1  # even a narrowing edit invalidates the signature
    v.append(_vector("delegation/invalid/payload-tamper", "delegation", "terminal payload edited after signing",
                     _delegation_input(tampered), False, "signature"))
    v.append(_vector("delegation/invalid/expired-hop", "delegation", "hop 2 expired before now",
                     _delegation_input(chain({2: {"expires_at": FIXED_NOW - 1}})), False, "validity"))
    v.append(_vector("delegation/invalid/not-yet-valid", "delegation", "hop 1 not_before in the future",
                     _delegation_input(chain({1: {"not_before": FIXED_NOW + 10}})), False, "validity"))
    v.append(_vector("delegation/invalid/kid-confusion", "delegation", "child names a different issuer_key_id than its parent delegated",
                     _delegation_input(chain({1: {"issuer_key_id": "org:acme-key"}})), False, "signer"))
    v.append(_vector("delegation/invalid/wrong-signer", "delegation", "hop 2 signed by agent:a instead of agent:b",
                     _delegation_input(chain(signer_for={2: SIGNERS["agent:a"]})), False, "signer"))
    rsa_like = dict(SIGNERS["agent:b"].public_jwk(), kty="RSA")
    v.append(_vector("delegation/invalid/alg-confusion-key-type", "delegation", "delegated key is not Ed25519 OKP",
                     _delegation_input(chain({1: {"delegatee_signing_key": rsa_like}})), False, "key"))
    v.append(_vector("delegation/invalid/jwk-extra-members", "delegation", "delegated key carries alg/d members",
                     _delegation_input(chain({1: {"delegatee_signing_key": dict(SIGNERS["agent:b"].public_jwk(), alg="none")}})), False, "key"))
    spliced = chain()
    other = chain({0: {"root_id": "root-2"}})
    v.append(_vector("delegation/invalid/splice", "delegation", "hop 2 from a different chain",
                     _delegation_input([spliced[0], spliced[1], other[2]]), False, "linkage"))
    v.append(_vector("delegation/invalid/hop-gap", "delegation", "hop index skipped",
                     _delegation_input(chain({2: {"hop": 3}})), False, "linkage"))
    v.append(_vector("delegation/invalid/self-delegation", "delegation", "delegatee equals issuer",
                     _delegation_input(chain({2: {"delegatee": "agent:b"}})), False, "principal"))
    v.append(_vector("delegation/invalid/unknown-field", "delegation", "payload has an extra member",
                     _delegation_input(chain({2: {"extra": True}})), False, "schema"))
    huge = copy.deepcopy(chain())
    huge[2]["payload"]["max_spend_minor"] = 2**60
    v.append(_vector("delegation/invalid/huge-integer", "delegation", "ceiling above 2^53 (not I-JSON safe)",
                     _delegation_input(huge), False, "canonicalization"))
    v.append(_vector("delegation/invalid/untrusted-root", "delegation", "root key not trusted for the tenant",
                     _delegation_input(chain(), trusted_root_keys={ROOT_KEY_ID: SIGNERS["agent:a"].public_jwk() | {"kid": ROOT_KEY_ID}}),
                     False, "trust"))
    v.append(_vector("delegation/invalid/audience-not-delegated", "delegation", "request audience outside the chain",
                     _delegation_input(chain(), audience="ledger-api"), False, "scope"))
    return v


def attenuation_vectors() -> list[dict]:
    v = []
    for hop, field, value, name in (
        (1, "actions", ["payment:create", "payment:read", "payment:refund"], "action-widening-hop-1"),
        (2, "resources", ["account:123", "account:*"], "resource-widening-hop-2"),
        (2, "audience", ["payments-api", "ledger-api"], "audience-widening-hop-2"),
        (2, "max_calls", 50, "call-ceiling-inflation-hop-2"),
        (1, "max_spend_minor", 5000, "spend-ceiling-inflation-hop-1"),
        (2, "max_hops", 9, "hop-ceiling-inflation-hop-2"),
        (2, "expires_at", FIXED_NOW + 7200, "validity-extension-hop-2"),
        (2, "currency", "EUR", "currency-change-hop-2"),
    ):
        v.append(_vector(f"attenuation/invalid/{name}", "attenuation", f"hop {hop} widens {field}",
                         _delegation_input(chain({hop: {field: value}})), False, "attenuation"))
    v.append(_vector("attenuation/valid/narrowing", "attenuation", "every hop narrows scope and ceilings",
                     _delegation_input(chain({2: {"actions": ["payment:create"], "max_calls": 1}})), True))
    v.append(_vector("attenuation/valid/four-hop-narrowing", "attenuation", "a four-hop chain where every hop narrows or keeps its parent's limits",
                     _delegation_input(chain(hops=4)), True))
    # Re-acquisition: hop 1 gives up authority and hop 2 takes it back while
    # staying within the root. A verifier that compares each hop only with the
    # root accepts these chains. Comparing each hop with its parent rejects them.
    two_accounts = ["account:123", "account:456"]
    two_services = ["payments-api", "ledger-api"]
    # Every hop still authorizes the request, so only the parent comparison fails.
    for field, overrides, name, extra in (
        ("actions", {1: {"actions": ["payment:read"]}}, "action-reacquisition-hop-2", {"action": "payment:read"}),
        ("resources", {0: {"resources": two_accounts}, 1: {"resources": ["account:123"]},
                       2: {"resources": two_accounts}}, "resource-reacquisition-hop-2", {}),
        ("audience", {0: {"audience": two_services}, 1: {"audience": ["payments-api"]},
                      2: {"audience": two_services}}, "audience-reacquisition-hop-2", {}),
        ("max_calls", {1: {"max_calls": 3}}, "call-ceiling-reacquisition-hop-2", {}),
        ("max_spend_minor", {1: {"max_spend_minor": 300}}, "spend-ceiling-reacquisition-hop-2", {}),
        ("max_hops", {1: {"max_hops": 2}, 2: {"max_hops": 3}}, "hop-ceiling-reacquisition-hop-2", {}),
        ("expires_at", {1: {"expires_at": FIXED_NOW + 1800}}, "validity-reacquisition-hop-2", {}),
        ("not_before", {1: {"not_before": FIXED_NOW - 1800}}, "validity-start-reacquisition-hop-2", {}),
    ):
        v.append(_vector(f"attenuation/invalid/{name}", "attenuation",
                         f"hop 1 narrows {field} and hop 2 takes it back within the root",
                         _delegation_input(chain(overrides), **extra), False, "attenuation"))
        # The same widening on an interior hop. A valid hop 3 follows it, so a
        # verifier that compares only the last hop with its parent accepts it.
        v.append(_vector(f"attenuation/invalid/{name}-interior", "attenuation",
                         f"hop 1 narrows {field} and hop 2 takes it back within the root before a valid hop 3",
                         _delegation_input(chain(overrides, hops=4), **extra), False, "attenuation"))
    # Re-acquisition on the last hop of a four-hop chain. With the interior
    # cases this catches a verifier that skips the parent comparison at any one hop.
    v.append(_vector("attenuation/invalid/action-reacquisition-hop-3", "attenuation",
                     "hop 2 narrows actions and hop 3 takes them back within the root",
                     _delegation_input(chain({2: {"actions": ["payment:read"]}}, hops=4), action="payment:read"),
                     False, "attenuation"))
    return v


def revocation_vectors() -> list[dict]:
    c = chain()
    roots = {ROOT_KEY_ID: SIGNERS["org:acme"].public_jwk()}
    admin = fixed_signer("tenant-revocation-authority")
    now = __import__("datetime").datetime.fromtimestamp(FIXED_NOW, __import__("datetime").UTC)

    def req(signer, revoker, stype, subject, authority="delegation", scope=c):
        return create_revocation_request(signer=signer, tenant_id=TENANT, revoker=revoker, authority=authority,
                                         subject_type=stype, subject_digest=subject, reason_code="key_compromise",
                                         scope_chain=scope if authority == "delegation" else None, now=now,
                                         jti=f"conformance-{stype}-{revoker}-{subject[:12]}-{signer.kid}")

    base = {
        "tenant_id": TENANT,
        "trusted_root_keys": roots,
        "tenant_authority_keys": {admin.kid: admin.public_jwk()},
        "tenant_authority_subjects": {admin.kid: "tenant:admin"},
    }
    v = [
        _vector("revocation/valid/subtree-delegation", "revocation", "agent:a revokes hop 2",
                {**base, "request": req(SIGNERS["agent:a"], "agent:a", "delegation", delegation_digest(c[2])), "scope_chain": c}, True),
        _vector("revocation/valid/subtree-key", "revocation", "agent:a revokes agent:c's delegated key",
                {**base, "request": req(SIGNERS["agent:a"], "agent:a", "agent_key", key_subject_digest(SIGNERS["agent:c"].public_jwk())), "scope_chain": c}, True),
        _vector("revocation/valid/tenant-workload", "revocation", "tenant authority revokes a workload",
                {**base, "request": req(admin, "tenant:admin", "workload", principal_subject_digest("spiffe://td/x"), "tenant"), "scope_chain": None}, True),
        _vector("revocation/invalid/ancestor", "revocation", "agent:b revokes its ancestor hop 0",
                {**base, "request": req(SIGNERS["agent:b"], "agent:b", "delegation", delegation_digest(c[0])), "scope_chain": c}, False, "scope"),
        _vector("revocation/invalid/workload-by-delegate", "revocation", "a delegate revokes a workload",
                {**base, "request": req(SIGNERS["agent:a"], "agent:a", "workload", principal_subject_digest("spiffe://td/x")), "scope_chain": c}, False, "scope"),
        _vector("revocation/invalid/impersonated-revoker", "revocation", "agent:b's key signs as agent:a",
                {**base, "request": req(SIGNERS["agent:b"], "agent:a", "delegation", delegation_digest(c[2])), "scope_chain": c}, False, "signer"),
        _vector("revocation/invalid/cross-tenant", "revocation", "request for another tenant",
                {**base, "tenant_id": "00000000-0000-4000-8000-0000000000ff",
                 "request": req(admin, "tenant:admin", "workload", "1" * 64, "tenant"), "scope_chain": None}, False, "tenant"),
    ]
    none_header = b64u(canonicalize_json({"alg": "none", "kid": admin.kid, "typ": "adae-revocation-request+jws"}))
    good = req(admin, "tenant:admin", "workload", "2" * 64, "tenant")
    v.append(_vector("revocation/invalid/alg-none", "revocation", "alg none with an empty signature",
                     {**base, "request": f"{none_header}.{good.split('.')[1]}.", "scope_chain": None}, False, "alg"))
    return v


def binding_vectors() -> list[dict]:
    c = chain()
    digests = [delegation_digest(e) for e in c]
    action = {"action": "payment:create", "resource": "account:123", "audience": "payments-api", "amount_minor": 0,
              "currency": None, "parameters": {}}
    now = __import__("datetime").datetime.fromtimestamp(FIXED_NOW, __import__("datetime").UTC)
    cnf = b64u(b"\x07" * 32)

    def proof(signer=SIGNERS["agent:c"], **kw):
        args = {"signer": signer, "audience": "adae-mcp", "tenant_id": TENANT, "action": action, "chain_digests": digests,
                "cnf_x5t_s256": cnf, "now": now, "nonce": "conformance-nonce-000000000001"}
        args.update(kw)
        return create_delegatee_proof(**args)

    base = {"tenant_id": TENANT, "audience": "adae-mcp", "action": action, "chain_digests": digests,
            "delegatee_key": SIGNERS["agent:c"].public_jwk(), "cnf_x5t_s256": cnf}
    return [
        _vector("binding/valid/delegatee-pop", "binding", "proof by the terminal delegatee key", {**base, "proof": proof()}, True),
        _vector("binding/invalid/intermediate-key", "binding", "proof signed by agent:b (kid swapped)",
                {**base, "proof": proof(signer=fixed_signer("agent:b", "agent:c-key"))}, False, "pop"),
        _vector("binding/invalid/other-action", "binding", "proof for a different action",
                {**base, "proof": proof(action={**action, "action": "payment:read"})}, False, "pop"),
        _vector("binding/invalid/expired", "binding", "proof older than 60 s",
                {**base, "proof": proof(now=now.replace(year=2026))}, False, "freshness"),
        _vector("binding/invalid/certificate-mismatch", "binding", "proof bound to another certificate",
                {**base, "proof": proof(cnf_x5t_s256=b64u(b"\x08" * 32))}, False, "cnf"),
        _vector("binding/invalid/cross-tenant", "binding", "proof for another tenant",
                {**base, "proof": proof(tenant_id="00000000-0000-4000-8000-0000000000ff")}, False, "tenant"),
    ]


def receipt_vectors() -> list[dict]:
    signer = fixed_signer("receipt", "receipt-key")
    payload = {"profile": "adae-action-receipt/1", "tenant_id": TENANT, "action_jti": "jti-1", "action_digest": "a" * 64}
    good = sign_jws(payload, signer, RECEIPT_TYP)
    h, p, s = good.split(".")
    key = signer.public_jwk()
    tampered = b64u(canonicalize_json({**payload, "action_digest": "b" * 64}))
    return [
        _vector("receipts/valid/signed", "receipts", "EdDSA receipt", {"receipt": good, "key": key}, True),
        _vector("receipts/invalid/unsigned", "receipts", "signature stripped", {"receipt": f"{h}.{p}.", "key": key}, False, "signature"),
        _vector("receipts/invalid/alg-none", "receipts", "alg none header",
                {"receipt": f"{b64u(canonicalize_json({'alg': 'none', 'kid': 'receipt-key', 'typ': RECEIPT_TYP}))}.{p}.", "key": key}, False, "alg"),
        _vector("receipts/invalid/kid-confusion", "receipts", "kid names another key",
                {"receipt": f"{b64u(canonicalize_json({'alg': 'EdDSA', 'kid': 'other', 'typ': RECEIPT_TYP}))}.{p}.{s}", "key": key}, False, "kid"),
        _vector("receipts/invalid/payload-tamper", "receipts", "payload swapped", {"receipt": f"{h}.{tampered}.{s}", "key": key}, False, "signature"),
    ]


def checkpoint_vectors() -> list[dict]:
    log, w1, w2, w3 = (fixed_signer(n) for n in ("log", "witness-1", "witness-2", "witness-3"))
    origin = "conformance.adae/log"
    leaves = [leaf_hash({"i": i}) for i in range(7)]
    body = checkpoint_body(origin, 7, root_from_leaf_hashes(leaves))
    note = sign_checkpoint(body, log, "log")
    cos = [cosignature_line(body, s, n, timestamp=FIXED_NOW - 10) for s, n in ((w1, "witness-1"), (w2, "witness-2"))]
    witnesses = [verifier_for(s, n, cosignature=True).vkey() for s, n in ((w1, "witness-1"), (w2, "witness-2"), (w3, "witness-3"))]
    base = {"log_key": verifier_for(log, "log").vkey(), "witness_keys": witnesses, "quorum": 2, "origin": origin}
    fork = leaves[:3] + [leaf_hash({"evil": 1})] + leaves[4:]
    old = sign_checkpoint(checkpoint_body(origin, 4, root_from_leaf_hashes(leaves[:4])), log, "log")
    return [
        _vector("checkpoints/valid/quorum", "checkpoints", "log signature + 2 of 3 witnesses",
                {**base, "checkpoint": add_signature_lines(note, cos)}, True),
        _vector("checkpoints/invalid/below-quorum", "checkpoints", "one witness only (collusion below quorum)",
                {**base, "checkpoint": add_signature_lines(note, cos[:1])}, False, "quorum"),
        _vector("checkpoints/invalid/operator-only", "checkpoints", "operator cosigns its own checkpoint",
                {**base, "checkpoint": add_signature_lines(note, [cosignature_line(body, log, "witness-1", timestamp=FIXED_NOW)])}, False, "quorum"),
        _vector("checkpoints/invalid/tampered-size", "checkpoints", "tree size edited",
                {**base, "checkpoint": add_signature_lines(note, cos).replace("\n7\n", "\n8\n", 1)}, False, "signature"),
        _vector("checkpoints/invalid/wrong-origin", "checkpoints", "checkpoint for another log",
                {**base, "origin": "other.adae/log", "checkpoint": add_signature_lines(note, cos)}, False, "origin"),
        _vector("checkpoints/valid/inclusion", "checkpoints", "RFC 6962 inclusion proof",
                {"inclusion": {"leaf_hash": leaves[5], "index": 5, "tree_size": 7, "proof": inclusion_proof(leaves, 5),
                               "root_hash": root_from_leaf_hashes(leaves)}}, True),
        _vector("checkpoints/invalid/inclusion-wrong-index", "checkpoints", "proof replayed at another index",
                {"inclusion": {"leaf_hash": leaves[5], "index": 4, "tree_size": 7, "proof": inclusion_proof(leaves, 5),
                               "root_hash": root_from_leaf_hashes(leaves)}}, False, "inclusion"),
        _vector("checkpoints/valid/consistency", "checkpoints", "append-only growth 4 -> 7",
                {"consistency": {"old": old, "old_size": 4, "new_size": 7, "old_root": root_from_leaf_hashes(leaves[:4]),
                                 "new_root": root_from_leaf_hashes(leaves), "proof": consistency_proof(leaves, 4)}}, True),
        _vector("checkpoints/invalid/split-view", "checkpoints", "fork presented as an extension (log fork)",
                {"consistency": {"old": old, "old_size": 4, "new_size": 7, "old_root": root_from_leaf_hashes(leaves[:4]),
                                 "new_root": root_from_leaf_hashes(fork), "proof": consistency_proof(fork, 4)}}, False, "consistency"),
    ]


def liability_vectors() -> list[dict]:
    c = chain()
    acme, globex = fixed_signer("org-acme", "acme-org-key"), fixed_signer("org-globex", "globex-org-key")
    terms = "5" * 64

    def payload(**kw):
        p = statement_payload(
            tenant_id=TENANT, hop_index=1, hop_digest=delegation_digest(c[1]),
            delegator={"principal": "agent:a", "organization_id": "acme", "key_thumbprint": jwk_thumbprint(acme.public_jwk())},
            delegatee={"principal": "agent:b", "organization_id": "globex", "key_thumbprint": jwk_thumbprint(globex.public_jwk())},
            terms_id="adae-interorg", terms_version="1.0", terms_digest_hex=terms, liability_cap_minor=100000,
            currency="USD", jurisdiction="US-DE", effective_at=FIXED_NOW - 60, expires_at=FIXED_NOW + 3600)
        p.update(kw)
        return p

    good = sign_responsibility_statement(payload(), delegator_signer=acme, delegatee_signer=globex)
    single = cbor_decode(_unb64(good))
    single.value[3] = single.value[3][:1]
    base = {"tenant_id": TENANT, "hop_index": 1, "hop_digest": delegation_digest(c[1]), "delegator_principal": "agent:a",
            "delegatee_principal": "agent:b", "delegator_org": "acme", "delegatee_org": "globex",
            "delegator_org_keys": {acme.kid: acme.public_jwk()}, "delegatee_org_keys": {globex.kid: globex.public_jwk()},
            "registered_terms": [["adae-interorg", "1.0", terms]], "currency": "USD"}
    return [
        _vector("liability/valid/dual-signed", "liability", "both organizations sign the hop statement", {**base, "statement": good}, True),
        _vector("liability/invalid/missing-one-signature", "liability", "only the delegator signed",
                {**base, "statement": _b64(cbor_encode(single))}, False, "signatures"),
        _vector("liability/invalid/same-organization-twice", "liability", "delegator key used for both signatures",
                {**base, "statement": sign_responsibility_statement(payload(), delegator_signer=acme, delegatee_signer=acme)}, False, "signatures"),
        _vector("liability/invalid/other-hop", "liability", "statement for hop 2 presented for hop 1",
                {**base, "statement": sign_responsibility_statement(payload(hop_index=2, hop_digest=delegation_digest(c[2])),
                                                               delegator_signer=acme, delegatee_signer=globex)}, False, "binding"),
        _vector("liability/invalid/unregistered-terms", "liability", "terms digest not registered",
                {**base, "statement": sign_responsibility_statement(payload(terms={"id": "adae-interorg", "version": "1.0", "digest": "6" * 64}),
                                                               delegator_signer=acme, delegatee_signer=globex)}, False, "terms"),
    ]


SUITES: dict[str, Callable[[], list[dict]]] = {
    "delegation": delegation_vectors, "attenuation": attenuation_vectors, "revocation": revocation_vectors,
    "binding": binding_vectors, "receipts": receipt_vectors, "checkpoints": checkpoint_vectors,
    "liability": liability_vectors,
}


def all_vectors() -> list[dict]:
    return [vector for build in SUITES.values() for vector in build()]


def write_vectors(directory: Path) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for suite, build in SUITES.items():
        path = directory / f"{suite}.json"
        path.write_text(json.dumps(build(), indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        paths.append(path)
    return paths


def load_vectors(directory: Path) -> list[dict]:
    return [vector for path in sorted(directory.glob("*.json")) for vector in json.loads(path.read_text())]
