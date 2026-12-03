"""``adae-verify``: offline verification of ADAE provenance evidence.

Trusts only what the verifier supplies out of band:

* the receipt public key (JWK file),
* the log's signed-note verifier key,
* the witness cosignature verifier keys and the required quorum,
* optionally a previously trusted checkpoint (to prove append-only growth).

It checks the bundle signature, the receipt signature and its binding to the
action, the RFC 6962 leaf and inclusion proof, the checkpoint's log signature
and an independent witness quorum (the log key never counts as a witness),
consistency with the trusted checkpoint, and the execution evidence chain.
Nothing is fetched from the operator.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .canonical_json import parse_json_strict, sha256_json
from .evidence import verify_execution_evidence_bundle
from .receipts import (
    EVIDENCE_TYP,
    receipt_digest,
    verify_jws,
    verify_receipt,
)
from .tlog import (
    NoteVerifier,
    leaf_hash_of_text,
    verify_checkpoint,
    verify_inclusion,
)
from .transparency import verify_consistency_proof
from .trust import TrustAnchorProofError, jwk_thumbprint


class ProvenanceVerificationError(ValueError):
    pass


def verify_provenance_evidence(
    bundle: Mapping[str, Any],
    *,
    receipt_key: Mapping[str, Any],
    log_verifier: NoteVerifier,
    witness_verifiers: Sequence[NoteVerifier],
    quorum: int,
    trusted_checkpoint: str | None = None,
    consistency_proof: Sequence[str] | None = None,
) -> dict[str, Any]:
    try:
        if not isinstance(bundle, Mapping) or bundle.get("profile") != "adae-provenance-evidence/1":
            raise ProvenanceVerificationError("unsupported_evidence_profile")
        if not isinstance(receipt_key, Mapping):
            raise ProvenanceVerificationError("receipt_key_not_an_object")
        supplied_key = bundle.get("receipt_key")
        if not isinstance(supplied_key, Mapping) or jwk_thumbprint(supplied_key) != jwk_thumbprint(receipt_key):
            raise ProvenanceVerificationError("receipt_key_not_trusted")
        unsigned = {key: value for key, value in bundle.items() if key != "signature"}
        signature_payload = verify_jws(str(bundle.get("signature")), receipt_key, EVIDENCE_TYP)
        if signature_payload != {"profile": "adae-provenance-evidence/1", "bundle_digest": sha256_json(unsigned)}:
            raise ProvenanceVerificationError("bundle_signature_mismatch")
        receipt = verify_receipt(str(bundle.get("receipt_jws")), receipt_key)
        if receipt.get("tenant_id") != bundle.get("tenant_id") or receipt.get("action_jti") != bundle.get("action_jti"):
            raise ProvenanceVerificationError("receipt_bundle_binding_mismatch")
        leaf = bundle.get("leaf")
        if not isinstance(leaf, Mapping):
            raise ProvenanceVerificationError("leaf_not_an_object")
        leaf_text = leaf.get("text")
        leaf_doc = parse_json_strict(leaf_text) if isinstance(leaf_text, str) else None
        if leaf_doc != {
            "action_digest": receipt["action_digest"], "kind": "adae-action-receipt",
            "receipt_digest": receipt_digest(bundle["receipt_jws"]), "tenant_id": receipt["tenant_id"],
        }:
            raise ProvenanceVerificationError("leaf_does_not_bind_receipt")
        checkpoint = verify_checkpoint(
            str(bundle.get("checkpoint")), log_verifier=log_verifier, witness_verifiers=witness_verifiers,
            quorum=quorum, expected_origin=receipt.get("log_origin"),
        )
        index = leaf.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or not verify_inclusion(
            leaf_hash_of_text(leaf_text), index=index, tree_size=checkpoint.tree_size,
            proof=list(bundle.get("inclusion_proof") or []), root_hash=checkpoint.root_hash,
        ):
            raise ProvenanceVerificationError("inclusion_proof_failed")
        consistency = None
        if trusted_checkpoint is not None:
            old = verify_checkpoint(trusted_checkpoint, log_verifier=log_verifier,
                                    witness_verifiers=witness_verifiers, quorum=quorum,
                                    expected_origin=checkpoint.origin)
            if not verify_consistency_proof(old_size=old.tree_size, new_size=checkpoint.tree_size,
                                            old_root_hash=old.root_hash, new_root_hash=checkpoint.root_hash,
                                            proof=list(consistency_proof or [])):
                raise ProvenanceVerificationError("checkpoint_not_consistent_with_trusted_checkpoint")
            consistency = {"from_tree_size": old.tree_size, "to_tree_size": checkpoint.tree_size}
        execution = bundle.get("execution")
        execution_result = None
        if execution is not None:
            execution_result = verify_execution_evidence_bundle(execution)
            receipts = execution_result["verified_receipts"]
            if len(receipts) != 1 or receipts[0]["action_digest"] != receipt["action_digest"]:
                raise ProvenanceVerificationError("execution_evidence_not_bound_to_receipt")
    except ProvenanceVerificationError:
        raise
    except (ValueError, KeyError, TypeError, RecursionError, TrustAnchorProofError) as exc:
        raise ProvenanceVerificationError(str(exc) or type(exc).__name__) from exc
    return {
        "valid": True,
        "tenant_id": receipt["tenant_id"],
        "action_jti": receipt["action_jti"],
        "action_digest": receipt["action_digest"],
        "log_origin": checkpoint.origin,
        "tree_size": checkpoint.tree_size,
        "root_hash": checkpoint.root_hash,
        "leaf_index": leaf["index"],
        "witnesses": list(checkpoint.witnesses),
        "quorum": quorum,
        "consistency": consistency,
        "execution_events": None if execution_result is None else execution_result["verified_receipts"][0]["event_count"],
        "verification_method": "Ed25519 receipt + RFC 6962 inclusion + C2SP checkpoint with independent witness quorum",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adae-verify", description="Offline verification of ADAE provenance evidence")
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--receipt-key", required=True, type=Path, help="trusted receipt public JWK (JSON file)")
    parser.add_argument("--log-key", required=True, help="log signed-note verifier key (name+hash+base64)")
    parser.add_argument("--witness-key", action="append", default=[], help="witness cosignature verifier key (repeat)")
    parser.add_argument("--quorum", type=int, default=2)
    parser.add_argument("--trusted-checkpoint", type=Path)
    parser.add_argument("--consistency-proof", type=Path, help="JSON array of hex hashes")
    args = parser.parse_args(argv)
    try:
        bundle = parse_json_strict(args.evidence.read_bytes())
        result = verify_provenance_evidence(
            bundle,
            receipt_key=parse_json_strict(args.receipt_key.read_bytes()),
            log_verifier=NoteVerifier.parse(args.log_key),
            witness_verifiers=[NoteVerifier.parse(item) for item in args.witness_key],
            quorum=args.quorum,
            trusted_checkpoint=args.trusted_checkpoint.read_text() if args.trusted_checkpoint else None,
            consistency_proof=parse_json_strict(args.consistency_proof.read_bytes()) if args.consistency_proof else None,
        )
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
