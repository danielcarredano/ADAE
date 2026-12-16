"""Property-level adapter for Tenuo's AAT JWS vectors and ADAE delegation v1.

This intentionally creates equivalent ADAE envelopes for a curated set of
AAT vector properties. It does not parse AAT JWS tokens as ADAE tokens.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import platform
import re
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from ada_ledger.argument_constraints import (
    ARGUMENT_CONSTRAINTS_PROFILE,
    ArgumentConstraintError,
    argument_constraints_digest,
    sign_argument_constraints,
    verify_argument_constraints_chain,
)
from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import (
    DelegationChainError,
    delegation_digest,
    sign_delegation,
    verify_delegation_chain,
)

ADAE_BASE_REVISION = "55ab0254814939a57966aab7566a859345de94b56be3c1a2b7e75623d569ff3b"
AAT_REPOSITORY_REVISION = "c15cf5f1d4bc2a3f149e2052c4401efa58d5bfac"
ADAE_PROFILE = "adae-delegation/1"
ADAE_DISTRIBUTION = "agent-delegation-attestation-ledger"
AAT_SPEC = "draft-niyikiza-oauth-attenuating-agent-tokens-02"
EXPECTED_AAT_SUITE_SHA256 = "b7a42e9dfdce7fbc1f623670bf060f90e6d6b25f64384cbab1bd79363e82209b"
TARGET_AUDIENCE = "https://tools.example.com"
TARGET_ACTION = "tool:read_file"
TARGET_RESOURCE = "resource:report"
ROOT_ISSUER = "https://auth.example.com"
SECOND_ISSUER = "https://auth.example.org"

# Each entry maps one AAT vector ID to one explicitly described ADAE property.
# No unlisted vector is inferred to be equivalent.
CASE_MAP: dict[str, dict[str, str]] = {
    "J.1": {"scenario": "valid_root", "property": "valid root delegation", "translation": "AAT root holder authorization is represented by one trusted ADAE root envelope."},
    "J.2": {"scenario": "duplicate_id", "property": "per-chain token identifier uniqueness", "translation": "AAT duplicate jti is mapped to ADAE duplicate delegation id; failure ordering is not compared."},
    "J.4": {"scenario": "forged_child_signer", "property": "parent-authorized child signing key", "translation": "Child signature is made by a key other than the key named by its parent."},
    "J.4.b": {"scenario": "forged_child_signer", "property": "parent-authorized child signing key", "translation": "Child retains the parent-authorized issuer/key id but its signature is made by an attacker key; failure ordering is not compared."},
    "J.4.c": {"scenario": "child_issuer_mismatch", "property": "child issuer equals parent delegatee", "translation": "Child is signed by the parent key but names a different issuer principal."},
    "J.6.8": {"scenario": "valid_root", "property": "audience includes enforcement point", "translation": "The expected audience is a member of the root audience set."},
    "J.6.9": {"scenario": "root_audience_other", "property": "root audience mismatch", "translation": "The required audience is absent from the root audience set."},
    "J.6.10": {"scenario": "empty_audience", "property": "audience required", "translation": "An empty audience set is invalid in ADAE v1."},
    "J.6.11": {"scenario": "mixed_audience", "property": "audience member type validation", "translation": "A non-string audience member is rejected by ADAE's string-set validator."},
    "J.9.3": {"scenario": "child_action_missing", "property": "leaf action remains within every ancestor scope", "translation": "The leaf omits the requested action, so the request is not authorized."},
    "J.10": {"scenario": "depth_skip", "property": "contiguous delegation depth", "translation": "A child hop index skips the immediately preceding depth."},
    "J.10.b": {"scenario": "child_hops_raised", "property": "maximum delegation depth cannot increase", "translation": "Child raises max_hops above the parent's ceiling."},
    "J.10.c": {"scenario": "terminal_parent", "property": "terminal delegation cannot be extended", "translation": "The root ceiling is max_hops 2, but the intermediate envelope narrows its ceiling to max_hops 1 and cannot authorize hop 2."},
    "J.10.d": {"scenario": "child_hops_below_current", "property": "delegation ceiling cannot be below current hop", "translation": "The child is at hop 1 but sets max_hops to 0."},
    "J.10.f": {"scenario": "max_depth_boundary", "property": "maximum supported delegation depth boundary", "translation": "A root plus eight derivations is checked against ADAE's 16-envelope configured bound and hop ceiling 8."},
    "J.11.b": {"scenario": "child_action_widen", "property": "action scope cannot widen", "translation": "The child adds an action absent from its parent while retaining the requested action."},
    "J.12": {"scenario": "parent_digest_mismatch", "property": "child binds exact complete signed parent", "translation": "Child parent_digest is replaced with a digest for another parent."},
    "J.12.b": {"scenario": "payload_only_parent_digest", "property": "child binds exact complete signed parent envelope", "translation": "Child parent_digest is set to the canonical digest of the parent payload only, then the child is correctly re-signed."},
    "J.13": {"scenario": "child_expiry_widen", "property": "child expiry cannot exceed parent expiry", "translation": "Child expires later than its parent."},
    "J.13.b": {"scenario": "child_nbf_widen", "property": "child validity cannot begin before parent validity", "translation": "Child not_before is earlier than parent not_before."},
    "J.13.c": {"scenario": "child_expired", "property": "expired child delegation is rejected", "translation": "Child expires at now while the parent remains valid."},
    "J.13.e": {"scenario": "child_empty_window", "property": "delegation validity window must be non-empty", "translation": "Child not_before equals expires_at."},
    "J.14": {"scenario": "invalid_root_signature", "property": "root signature integrity", "translation": "One bit of the root Ed25519 signature is flipped."},
    "J.21.1": {"scenario": "root_has_parent_digest", "property": "root has no parent", "translation": "A root envelope with a non-null parent_digest is rejected."},
    "J.21.2": {"scenario": "root_hop_nonzero", "property": "root depth is zero", "translation": "Root hop is changed from zero to one."},
    "J.21.9": {"scenario": "root_hop_boolean", "property": "hop must be an integer, not a boolean", "translation": "AAT false del_depth is mapped to a boolean ADAE root hop and rejected as non-integer."},
    "J.21.3": {"scenario": "root_private_delegatee_key", "property": "delegated key is public-only", "translation": "Private key material is injected into the delegated public JWK."},
    "J.21.6": {"scenario": "root_issuer_mismatch", "property": "root issuer matches out-of-band trust configuration", "translation": "Root issuer differs from ADAE's configured expected_root_issuer."},
    "J.21.19": {"scenario": "max_depth_boundary", "property": "maximum delegation depth boundary is inclusive", "translation": "ADAE accepts a root whose max_hops is exactly 8."},
    "J.21.20": {"scenario": "empty_root_id", "property": "delegation identifier must be non-empty", "translation": "Empty AAT jti is mapped to an empty ADAE delegation id."},
    "J.21.21": {"scenario": "root_wrong_key_type", "property": "delegated public key type is validated", "translation": "The delegated JWK declares RSA while carrying Ed25519 material."},
    "J.21.22": {"scenario": "issuer_bound_trust_anchors", "property": "a root issuer and signing key must belong to the same trust anchor", "translation": "A root naming the primary issuer is signed by the secondary key. Verify once per original issuer/key pair and permit only if at least one call accepts."},
    "J.21.23": {"scenario": "second_root_anchor", "property": "alternate trusted root key", "translation": "A root signed by the second configured key is tested with its matching expected issuer."},
    "J.23.1": {"scenario": "empty_chain", "property": "empty delegation chain rejected", "translation": "The empty AAT chain is mapped to an empty ADAE envelope sequence."},
    "J.24.1": {"scenario": "nonstring_root_id", "property": "delegation identifier type validation", "translation": "A non-string AAT jti is mapped to a non-string ADAE id."},
    "J.24.2": {"scenario": "empty_child_id", "property": "delegation identifier must be non-empty", "translation": "The intermediate AAT jti is mapped to an empty ADAE child id."},
    "J.24.3": {"scenario": "child_private_delegatee_key", "property": "delegated key is public-only", "translation": "Private key material is injected into the child's delegated public JWK."},
    "J.24.4": {"scenario": "fractional_child_hop", "property": "hop is an integer", "translation": "Fractional AAT del_depth is mapped to a floating-point ADAE hop."},
    "J.24.6": {"scenario": "fractional_child_nbf", "property": "time bounds are integers", "translation": "Fractional AAT iat is mapped to a floating-point ADAE not_before."},
    "J.24.7": {"scenario": "missing_child_issuer", "property": "child issuer field required", "translation": "The derived token's missing iss is mapped to a missing ADAE issuer field."},
    "J.24.8": {"scenario": "missing_child_parent_digest", "property": "parent link field required", "translation": "The derived token's missing par_hash is mapped to a missing ADAE parent_digest field."},
    "J.24.9": {"scenario": "duplicate_child_actions", "property": "action scope is a duplicate-free set", "translation": "Repeated AAT tool identifiers are mapped to duplicate ADAE action identifiers."},
    "J.24.10": {"scenario": "child_wrong_curve", "property": "delegated key curve is validated", "translation": "The child delegated JWK uses an unsupported curve."},
    "J.24.11": {"scenario": "child_short_key", "property": "delegated public key length is validated", "translation": "The child delegated JWK has a truncated public-key value."},
    "J.27.1": {"scenario": "unknown_claim", "property": "unknown extension claim handling", "translation": "AAT permits unknown claims; ADAE's v1 closed payload field set rejects an unknown member."},
    "J.27.3": {"scenario": "same_holder_key", "property": "derivation with the same holder key", "translation": "Child is issued by the parent-authorized principal and delegates the same holder public key onward to a different principal; ADAE does not require a fresh key for each hop."},
    "J.27.4": {"scenario": "multi_audience_root", "property": "audience is a set", "translation": "A root audience array containing the enforcement point maps to an ADAE audience set."},
    "J.27.5": {"scenario": "child_audience_other", "property": "audience restrictions apply at every hop", "translation": "Child narrows an allowed root audience to a different audience, excluding the requested endpoint."},
    "J.27.6": {"scenario": "optional_jwk_member", "property": "JWK extension member handling", "translation": "AAT accepts optional JWK members; ADAE v1 requires exactly kty, crv, kid, and x."},
}

# These pinned AAT -02 vectors exercise only authorization_details.tools
# argument predicates, nested operators, malformed maps, or child attenuation.
# Each is evaluated via freshly signed ADAE companion envelopes. AAT compact
# JWS, request-PoP and replay behavior are not consumed by this adapter.
ARGUMENT_CASE_IDS = frozenset(
    [f"J.15.{i}" for i in range(1, 7)]
    + [f"J.16.{i}" for i in range(1, 9)]
    + [f"J.17.{i}" for i in range(1, 9)]
    + [f"J.18.{i}" for i in range(1, 3)]
    + [f"J.19.{i}" for i in range(1, 16)]
    + ["J.21.7", "J.21.11", "J.21.12"]
    + [f"J.22.{i}" for i in range(1, 24)]
    + [f"J.26.{i}" for i in range(1, 13)]
    + [f"J.8.{i}" for i in [1, 2, 3, 4, 5, 6, *range(15, 25)]]
    + [f"J.9.{i}" for i in [1, 2, 4, 6]]
    + ["J.11", "J.11.c", "J.11.d", "J.3", "J.21.8", "J.21.10", "J.25.8", "J.25.9"]
)
ARGUMENT_CASE_PROPERTY = "signed application argument constraint evaluation and attenuation"


def _private(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(("ADAE-AAT-INTEROP-SYNTHETIC-ONLY:" + label).encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _jwk(key: Ed25519PrivateKey, kid: str) -> dict[str, str]:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"kty": "OKP", "crv": "Ed25519", "kid": kid,
            "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")}


def _sign(chain: list[dict[str, Any]], index: int, key: Ed25519PrivateKey) -> None:
    chain[index] = sign_delegation(chain[index]["payload"], key)


def _base_chain(
    now: int, *, length: int = 1, max_hops: int = 8,
    audience: Any = None, actions: Any = None, resources: Any = None,
    root_issuer: str = ROOT_ISSUER, root_signer_label: str = "root-primary",
    root_kid: str = "root-primary", reuse_holder_key: bool = False,
) -> dict[str, Any]:
    root_signer = _private(root_signer_label)
    alternate_root = _private("root-secondary")
    trust = {root_kid: _jwk(root_signer, root_kid), "root-secondary": _jwk(alternate_root, "root-secondary")}
    holders = [_private("holder-shared" if reuse_holder_key else f"holder-{i}") for i in range(max(length, 1))]
    chain: list[dict[str, Any]] = []
    parent_digest = None
    parent_principal = root_issuer
    parent_jwk = trust[root_kid]
    for index in range(length):
        payload = {
            "version": ADAE_PROFILE,
            "id": f"adae-node-{index}",
            "root_id": "adae-root-1",
            "parent_digest": parent_digest,
            "hop": index,
            "issuer": parent_principal,
            "issuer_key_id": root_kid if index == 0 else parent_jwk["kid"],
            "delegatee": "spiffe://example.test/agent/orchestrator" if index == 0 else f"spiffe://example.test/agent/worker-{index}",
            "audience": list(audience) if isinstance(audience, list) else [TARGET_AUDIENCE],
            "actions": list(actions) if isinstance(actions, list) else [TARGET_ACTION, "tool:write_file"],
            "resources": list(resources) if isinstance(resources, list) else [TARGET_RESOURCE],
            "not_before": now - 60,
            "expires_at": now + 3600,
            "max_hops": max_hops,
            "max_calls": 10,
            "max_spend_minor": 1000,
            "currency": "USD",
            "delegatee_signing_key": _jwk(holders[index], f"holder-{index}"),
        }
        if index == 0:
            signer = root_signer
        else:
            signer = holders[index - 1]
        envelope = sign_delegation(payload, signer)
        chain.append(envelope)
        parent_digest = delegation_digest(envelope)
        parent_principal = payload["delegatee"]
        parent_jwk = payload["delegatee_signing_key"]
    return {"chain": chain, "root_signer": root_signer, "alternate_root": alternate_root,
            "holders": holders, "trust": trust, "expected_issuer": root_issuer,
            "now": now, "max_chain_length": 16}


def _apply(scenario: str, state: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    chain = state["chain"]
    root = chain[0]["payload"] if chain else None
    holders = state["holders"]
    verify_kwargs: dict[str, Any] = {
        "trusted_root_keys": state["trust"],
        "expected_root_issuer": state["expected_issuer"],
        "expected_audience": TARGET_AUDIENCE,
        "required_action": TARGET_ACTION,
        "required_resource": TARGET_RESOURCE,
        "now": datetime.fromtimestamp(state["now"], UTC),
        "max_chain_length": state["max_chain_length"],
    }
    if scenario == "valid_root":
        pass
    elif scenario == "duplicate_id":
        state = _base_chain(state["now"], length=2)
        chain = state["chain"]; chain[1]["payload"]["id"] = chain[0]["payload"]["id"]; _sign(chain, 1, holders[0])
        verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "forged_child_signer":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1] = sign_delegation(chain[1]["payload"], _private("attacker")); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "forged_child_issuer_and_signer":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["issuer"] = "spiffe://example.test/attacker"; chain[1]["payload"]["issuer_key_id"] = "attacker-key"
        chain[1] = sign_delegation(chain[1]["payload"], _private("attacker")); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_issuer_mismatch":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["issuer"] = "spiffe://example.test/attacker"; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "root_audience_other":
        state = _base_chain(state["now"], audience=["https://other.example.com"]); chain = state["chain"]
        verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "empty_audience":
        root["audience"] = []; _sign(chain, 0, state["root_signer"])
    elif scenario == "mixed_audience":
        root["audience"] = [TARGET_AUDIENCE, 7]; _sign(chain, 0, state["root_signer"])
    elif scenario == "child_action_missing":
        state = _base_chain(state["now"], length=2, actions=[TARGET_ACTION, "tool:write_file"]); chain = state["chain"]
        chain[1]["payload"]["actions"] = ["tool:write_file"]; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "depth_skip":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["hop"] = 2; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_hops_raised":
        state = _base_chain(state["now"], length=2, max_hops=3); chain = state["chain"]
        chain[1]["payload"]["max_hops"] = 4; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "terminal_parent":
        state = _base_chain(state["now"], length=3, max_hops=2); chain = state["chain"]
        chain[1]["payload"]["max_hops"] = 1; _sign(chain, 1, state["holders"][0])
        chain[2]["payload"]["parent_digest"] = delegation_digest(chain[1]); chain[2]["payload"]["max_hops"] = 2
        _sign(chain, 2, state["holders"][1]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_hops_below_current":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["max_hops"] = 0; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "max_depth_boundary":
        state = _base_chain(state["now"], length=9, max_hops=8); chain = state["chain"]
        verify_kwargs.update(trusted_root_keys=state["trust"], max_chain_length=16)
    elif scenario == "child_action_widen":
        state = _base_chain(state["now"], length=2, actions=[TARGET_ACTION]); chain = state["chain"]
        chain[1]["payload"]["actions"] = [TARGET_ACTION, "tool:delete_file"]; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "parent_digest_mismatch":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["parent_digest"] = "0" * 64; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "payload_only_parent_digest":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["parent_digest"] = sha256_json(chain[0]["payload"])
        _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_expiry_widen":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["expires_at"] = chain[0]["payload"]["expires_at"] + 3600; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_nbf_widen":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["not_before"] = chain[0]["payload"]["not_before"] - 1; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_expired":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["expires_at"] = state["now"]; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_empty_window":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["not_before"] = state["now"] + 10; chain[1]["payload"]["expires_at"] = state["now"] + 10
        _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "invalid_root_signature":
        raw = bytearray(base64.urlsafe_b64decode(chain[0]["signature"] + "==")); raw[0] ^= 1
        chain[0]["signature"] = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
    elif scenario == "root_has_parent_digest":
        root["parent_digest"] = "0" * 64; _sign(chain, 0, state["root_signer"])
    elif scenario == "root_hop_nonzero":
        root["hop"] = 1; _sign(chain, 0, state["root_signer"])
    elif scenario == "root_hop_boolean":
        root["hop"] = False; _sign(chain, 0, state["root_signer"])
    elif scenario in {"root_private_delegatee_key", "child_private_delegatee_key"}:
        index = 0 if scenario.startswith("root_") else 1
        if index == 1:
            state = _base_chain(state["now"], length=2); chain = state["chain"]; verify_kwargs.update(trusted_root_keys=state["trust"])
        chain[index]["payload"]["delegatee_signing_key"]["d"] = "synthetic-private-key-material"
        _sign(chain, index, state["root_signer"] if index == 0 else state["holders"][index - 1])
    elif scenario == "root_issuer_mismatch":
        root["issuer"] = "https://other-issuer.example.com"; _sign(chain, 0, state["root_signer"])
    elif scenario == "issuer_not_bound_to_root_key":
        state = _base_chain(state["now"], root_signer_label="root-secondary", root_kid="root-secondary")
        chain = state["chain"]; verify_kwargs.update(trusted_root_keys=state["trust"], expected_root_issuer=ROOT_ISSUER)
    elif scenario == "second_root_anchor":
        state = _base_chain(state["now"], root_signer_label="root-secondary", root_kid="root-secondary", root_issuer=SECOND_ISSUER)
        chain = state["chain"]; verify_kwargs.update(trusted_root_keys=state["trust"], expected_root_issuer=SECOND_ISSUER)
    elif scenario == "empty_chain":
        chain = []
    elif scenario == "nonstring_root_id":
        root["id"] = 42; _sign(chain, 0, state["root_signer"])
    elif scenario == "empty_root_id":
        root["id"] = ""; _sign(chain, 0, state["root_signer"])
    elif scenario == "empty_child_id":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["id"] = ""; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "root_wrong_key_type":
        root["delegatee_signing_key"]["kty"] = "RSA"; _sign(chain, 0, state["root_signer"])
    elif scenario == "fractional_child_hop":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["hop"] = 1.5; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "exponent_child_hop":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["hop"] = 1.0; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "fractional_child_nbf":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["not_before"] = float(state["now"] - 60) + 0.5; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "missing_child_issuer":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"].pop("issuer"); _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "missing_child_parent_digest":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"].pop("parent_digest"); _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "duplicate_child_actions":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["actions"] = [TARGET_ACTION, TARGET_ACTION]; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_wrong_curve":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["delegatee_signing_key"]["crv"] = "P-256"; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "child_short_key":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        chain[1]["payload"]["delegatee_signing_key"]["x"] = "short"; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "unknown_claim":
        root["aat_extension_example"] = "ignored-by-aat"; _sign(chain, 0, state["root_signer"])
    elif scenario == "same_holder_key":
        state = _base_chain(state["now"], length=2); chain = state["chain"]
        # Preserve a distinct child principal while deliberately reusing the
        # exact parent-delegated holder key. This isolates key reuse from the
        # separate ADAE principal-cycle rule.
        chain[1]["payload"]["delegatee_signing_key"] = dict(chain[0]["payload"]["delegatee_signing_key"])
        _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "multi_audience_root":
        root["audience"] = ["https://other.example.com", TARGET_AUDIENCE]; _sign(chain, 0, state["root_signer"])
    elif scenario == "child_audience_other":
        state = _base_chain(state["now"], length=2, audience=[TARGET_AUDIENCE, "https://other.example.com"]); chain = state["chain"]
        chain[1]["payload"]["audience"] = ["https://other.example.com"]; _sign(chain, 1, state["holders"][0]); verify_kwargs.update(trusted_root_keys=state["trust"])
    elif scenario == "optional_jwk_member":
        root["delegatee_signing_key"]["use"] = "sig"; _sign(chain, 0, state["root_signer"])
    else:
        raise ValueError(f"unknown adapter scenario: {scenario}")
    return chain, verify_kwargs


def _evaluate_trust_anchors(
    chain: list[dict[str, Any]],
    anchors: tuple[tuple[str, dict[str, str]], ...],
    now: int,
) -> tuple[str, str | None]:
    reasons = []
    accepted = False
    for issuer, jwk in anchors:
        try:
            verify_delegation_chain(
                chain,
                trusted_root_keys={jwk["kid"]: jwk},
                expected_root_issuer=issuer,
                expected_audience=TARGET_AUDIENCE,
                required_action=TARGET_ACTION,
                required_resource=TARGET_RESOURCE,
                now=datetime.fromtimestamp(now, UTC),
            )
        except DelegationChainError as exc:
            reasons.append(f"{issuer}: {exc}")
        else:
            accepted = True
    return ("PERMIT", None) if accepted else ("DENY", "; ".join(reasons))


def _evaluate_trust_anchors_case(now: int, *, root_issuer: str) -> tuple[str, str | None]:
    primary, secondary = "root-primary", "root-secondary"
    anchors = (
        (ROOT_ISSUER, _jwk(_private(primary), primary)),
        (SECOND_ISSUER, _jwk(_private(secondary), secondary)),
    )
    chain = _base_chain(
        now, root_issuer=root_issuer, root_signer_label=secondary, root_kid=secondary,
    )["chain"]
    return _evaluate_trust_anchors(chain, anchors, now)


def _evaluate_issuer_binding(now: int) -> tuple[str, str | None]:
    # Negative control: issuer says primary, signature belongs to secondary.
    return _evaluate_trust_anchors_case(now, root_issuer=ROOT_ISSUER)


def _evaluate_second_root_anchor(now: int) -> tuple[str, str | None]:
    # Positive control: the first configured pair rejects, the second accepts.
    return _evaluate_trust_anchors_case(now, root_issuer=SECOND_ISSUER)


def _evaluate_argument_case(vector: dict[str, Any], default_now: int) -> tuple[str, str | None]:
    """Translate an AAT decoded tools map into a signed ADAE companion chain."""
    tool = vector.get("tool")
    arguments = vector.get("args")
    aat_chain = vector.get("chain")
    if not isinstance(tool, str) or not tool or not isinstance(arguments, dict):
        raise ValueError("argument-property vector must contain a tool name and JSON argument object")
    if not isinstance(aat_chain, list) or not 1 <= len(aat_chain) <= 16:
        raise ValueError("argument-property vector must contain a 1-16 hop AAT claim chain")

    tool_maps: list[Any] = []
    for index, token in enumerate(aat_chain):
        claims = token.get("payload") if isinstance(token, dict) else None
        details = claims.get("authorization_details") if isinstance(claims, dict) else None
        if not isinstance(details, list):
            raise TypeError(f"AAT hop {index} has no authorization_details array")
        entries = [
            item for item in details
            if isinstance(item, dict) and item.get("type") == "attenuating_agent_token"
        ]
        if len(entries) != 1:
            raise ValueError(f"AAT hop {index} does not have exactly one AAT authorization-details entry")
        # Preserve malformed values (array/null/etc.) as signed profile input:
        # the ADAE verifier, not this adapter, must reject their invalid shape.
        tool_maps.append(entries[0].get("tools"))

    now = int(vector.get("now", default_now))
    state = _base_chain(now, length=len(tool_maps), actions=[tool])
    delegations = state["chain"]
    verify_delegation_chain(
        delegations,
        trusted_root_keys=state["trust"],
        expected_root_issuer=state["expected_issuer"],
        expected_audience=TARGET_AUDIENCE,
        required_action=tool,
        required_resource=TARGET_RESOURCE,
        now=datetime.fromtimestamp(now, UTC),
        max_chain_length=state["max_chain_length"],
    )
    sidecars: list[dict[str, Any]] = []
    parent_digest: str | None = None
    for hop, (delegation, tools) in enumerate(zip(delegations, tool_maps, strict=True)):
        payload = delegation["payload"]
        sidecar_payload = {
            "version": ARGUMENT_CONSTRAINTS_PROFILE,
            "delegation_id": payload["id"],
            "delegation_digest": delegation_digest(delegation),
            "parent_digest": parent_digest,
            "hop": hop,
            "issuer": payload["issuer"],
            "issuer_key_id": payload["issuer_key_id"],
            "tools": tools,
        }
        signer = state["root_signer"] if hop == 0 else state["holders"][hop - 1]
        envelope = sign_argument_constraints(sidecar_payload, signer)
        sidecars.append(envelope)
        parent_digest = argument_constraints_digest(envelope)
    try:
        verify_argument_constraints_chain(
            delegations, sidecars, trusted_root_keys=state["trust"],
            tool_name=tool, arguments=arguments,
        )
        return "PERMIT", None
    except ArgumentConstraintError as exc:
        return "DENY", str(exc)


def _skip_reason(vector: dict[str, Any]) -> str:
    text = f"{vector.get('title', '')} {vector.get('description', '')}".lower()
    if vector.get("id") == "J.24.5":
        return "This vector distinguishes exponent notation in raw AAT JSON; a decoded-object adapter cannot observe the original numeric lexeme, so this wire-format case is explicitly skipped."
    requires_pop = (
        any(x in text for x in ("proof of possession", "proof-of-possession", "nonce", "replay", "hta", "aat_tool", "holder key"))
        or re.search(r"\bpop\b", text)
    )
    requires_raw_json = any(
        x in text
        for x in (
            "jcs", "number", "fraction", "exponent", "duplicate member", "repeated member",
            "repeat a member", "json", "double", "precision", "round trip",
        )
    )
    if requires_pop and requires_raw_json:
        return "This vector couples AAT proof-of-possession/hta or replay validation with raw JSON/JCS lexical or duplicate-member behavior; this adapter implements neither the AAT PoP flow nor a raw-byte request parser."
    if requires_pop:
        return "AAT proof-of-possession JWT, nonce, or replay-cache behavior is outside this envelope-only adapter; it needs a separate request-path integration mapping."
    if any(x in text for x in ("constraint", "argument", "one_of", "not_one_of", "range", "contains", "subset", "wildcard", "optional", "all:", "any:")):
        return (
            "This vector is not safely comparable through the signed companion property adapter: "
            "it requires raw JSON/JCS lexical parsing, duplicate-member handling, malformed "
            "authorization_details extraction, or semantics outside the explicitly mapped "
            "constraint/attenuation cases. No verdict is inferred from a partial mapping."
        )
    if any(x in text for x in ("jws", "jwt", "header", "authorization_details", "alg", "typ", "crit", "compact")):
        return "This vector tests AAT JOSE/JWS serialization or header processing, not a property shared with ADAE's signed JSON envelope."
    if requires_raw_json:
        return "This vector tests raw JSON/JCS parsing or numeric-lexeme behavior that is not exercised by ADAE's already-parsed envelope API."
    if any(x in text for x in ("size", "token exceeds", "chain exceeds")):
        return "AAT token/chain wire-size enforcement is not directly comparable to ADAE's configured envelope-count bound in this adapter."
    return "No semantically faithful ADAE v1 mapping is defined for this vector yet; it is explicitly skipped rather than inferred."


def _git_revision() -> str | None:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def _git_worktree_dirty() -> bool | None:
    try:
        status = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL)
        return bool(status.strip())
    except (OSError, subprocess.CalledProcessError):
        return None


def _package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _adae_package_version() -> str:
    """Return the installed ADAE distribution version or fail closed.

    The distribution metadata is generated from pyproject.toml, so reports
    cannot silently retain a stale hand-maintained version constant.
    """
    package_version = _package_version(ADAE_DISTRIBUTION)
    if package_version is None:
        raise RuntimeError(
            "ADAE package metadata is unavailable; install the checkout with "
            "`python -m pip install -e .` before generating an interop report"
        )
    return package_version


def evaluate(suite_path: Path, out_dir: Path) -> dict[str, Any]:
    raw = suite_path.read_bytes()
    suite = json.loads(raw)
    vectors = suite.get("vectors")
    if not isinstance(vectors, list) or len(vectors) != 229:
        raise ValueError(f"expected the pinned 229-vector AAT suite, got {len(vectors) if isinstance(vectors, list) else 'invalid'}")
    suite_hash = hashlib.sha256(raw).hexdigest()
    if suite_hash != EXPECTED_AAT_SUITE_SHA256:
        raise ValueError(f"AAT suite SHA-256 changed: expected {EXPECTED_AAT_SUITE_SHA256}, got {suite_hash}")
    vector_by_id = {v["id"]: v for v in vectors}
    unknown_map_ids = sorted((set(CASE_MAP) | set(ARGUMENT_CASE_IDS)) - set(vector_by_id))
    if unknown_map_ids:
        raise ValueError(f"adapter map references missing AAT vector IDs: {unknown_map_ids}")

    results: dict[str, Any] = {}
    details: list[dict[str, Any]] = []
    for vector in vectors:
        vector_id = vector["id"]
        expected = vector["expected"]["verdict"]
        mapping = CASE_MAP.get(vector_id)
        argument_case = vector_id in ARGUMENT_CASE_IDS
        if mapping is None and not argument_case:
            reason = _skip_reason(vector)
            results[vector_id] = {"verdict": "SKIP", "reason": reason}
            details.append({"id": vector_id, "title": vector.get("title"), "expected": expected,
                            "classification": "SKIP", "reason": reason})
            continue
        now = int(vector.get("now", suite["params"]["now"]))
        if argument_case:
            observed, reason = _evaluate_argument_case(vector, int(suite["params"]["now"]))
        elif mapping["scenario"] == "issuer_bound_trust_anchors":
            observed, reason = _evaluate_issuer_binding(now)
        elif mapping["scenario"] == "second_root_anchor":
            observed, reason = _evaluate_second_root_anchor(now)
        else:
            state = _base_chain(now)
            chain, kwargs = _apply(mapping["scenario"], state)
            try:
                verify_delegation_chain(chain, **kwargs)
            except DelegationChainError as exc:
                observed, reason = "DENY", str(exc)
            else:
                observed, reason = "PERMIT", None
        classification = "AGREE" if observed == expected else "MISMATCH"
        results[vector_id] = {"verdict": observed}
        if argument_case:
            details.append({
                "id": vector_id, "title": vector.get("title"), "expected": expected,
                "observed": observed, "classification": classification,
                "property": ARGUMENT_CASE_PROPERTY, "scenario": "signed_companion_argument_constraints",
                "translation": (
                    "AAT per-hop authorization_details.tools maps and invocation args are mapped to "
                    "fresh ADAE signed companion envelopes; the base ADAE delegation chain is "
                    "verified independently before terminal argument predicates and attenuation."
                ),
                "adae_reason": reason,
            })
        else:
            details.append({
                "id": vector_id, "title": vector.get("title"), "expected": expected,
                "observed": observed, "classification": classification,
                "property": mapping["property"], "scenario": mapping["scenario"],
                "translation": mapping["translation"], "adae_reason": reason,
            })

    counts = Counter(d["classification"] for d in details)
    mapped = len(CASE_MAP) + len(ARGUMENT_CASE_IDS)
    mismatches = [d for d in details if d["classification"] == "MISMATCH"]
    skipped = [d for d in details if d["classification"] == "SKIP"]
    report = {
        "report_version": "1.0",
        "evaluation": "ADAE v1 property-level comparison against Tenuo AAT JWS vectors",
        "created_at_utc": datetime.now(UTC).isoformat(),
        "aat_spec": suite.get("spec", AAT_SPEC),
        "aat_suite_file": suite_path.name,
        "aat_suite_sha256": suite_hash,
        "aat_suite_expected_sha256": EXPECTED_AAT_SUITE_SHA256,
        "aat_suite_vector_count": len(vectors),
        "aat_expected_verdict_counts": dict(Counter(v["expected"]["verdict"] for v in vectors)),
        "tenuo_repository_revision": AAT_REPOSITORY_REVISION,
        "adae_profile": ADAE_PROFILE,
        "adae_package_version": _adae_package_version(),
        "adae_verifier_source_revision": _git_revision(),
        "adae_base_revision": ADAE_BASE_REVISION,
        "adae_evaluation_commit": _git_revision(),
        "adae_worktree_dirty": _git_worktree_dirty(),
        "adapter_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "runtime": {"python": platform.python_version(), "cryptography": _package_version("cryptography")},
        "implementation_language": "Python",
        "license": "Apache-2.0",
        "adapter_mode": "manual property-level mappings to synthetic ADAE delegation envelopes and signed argument-constraint companion chains; AAT JWS bytes are not passed to ADAE",
        "totals": {
            "vectors": len(vectors), "mapped": mapped,
            "agree": counts.get("AGREE", 0), "mismatch": counts.get("MISMATCH", 0),
            "skipped": counts.get("SKIP", 0),
            "coverage_percent": round(mapped * 100 / len(vectors), 2),
        },
        "mismatches": mismatches,
        "skip_reason_counts": dict(Counter(d["reason"] for d in skipped)),
        "scope_and_limitations": [
            "This is a property-level adapter, not an AAT/JWS verifier and not a claim of full AAT interoperability.",
            "Only vector IDs explicitly listed in CASE_MAP or ARGUMENT_CASE_IDS are evaluated; all others are SKIP with a reason.",
            "The explicitly listed argument-property mappings manually translate pinned AAT authorization_details.tools maps and request args into fresh ADAE signed companion envelopes. They evaluate ADAE companion predicates and attenuation; they do not verify AAT compact JWS bytes, unrelated JWT claims, JOSE headers, PoP JWTs, nonce semantics, or replay-cache behavior.",
            "Raw JSON/JCS numeric-lexeme admissibility and duplicate-member parsing are not tested by this decoded-object property adapter and remain SKIP.",
            "Mapped cases use deterministic synthetic Ed25519 keys and freshly generated ADAE envelopes; no customer keys, identity provider, SPIRE deployment, or external side effect is used.",
            "The AAT compare utility compares verdicts only. Property-level results intentionally omit AAT Section 8 step numbers.",
            "ADAE delegation v1 uses a closed payload/JWK field set, while AAT explicitly accepts unknown non-critical claims and optional JWK members; these remain intentional profile differences in this comparison.",
            "J.21.22 evaluates each issuer and its bound key separately, permitting only if at least one issuer/key pair accepts.",
            "Do not silently change ADAE's normative profile based on a mismatch; first decide whether each profile difference is desired and document it.",
        ],
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "cases.json").write_text(json.dumps(details, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True, help="path to Tenuo tests/vectors/aat-jws-vectors.json")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "build" / "aat-interop")
    args = parser.parse_args()
    try:
        report = evaluate(args.suite, args.out_dir)
    except (OSError, ValueError, KeyError, RuntimeError, TypeError) as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"suite_sha256": report["aat_suite_sha256"], **report["totals"],
                      "mismatches": [{"id": d["id"], "expected": d["expected"], "observed": d["observed"], "reason": d["adae_reason"]}
                                     for d in report["mismatches"]],
                      "output_dir": str(args.out_dir)}, indent=2))
    return 1 if report["totals"]["mismatch"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
