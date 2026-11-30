from __future__ import annotations

import base64
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ada_ledger.transparency import (
    TransparencyError,
    build_consistency_proof,
    build_inclusion_proof,
    checkpoint_digest,
    create_witness_checkpoint,
    leaf_hash,
    merkle_root,
    verify_checkpoint_transition,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_witness_checkpoint,
)

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def jwk(key, kid):
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "kty": "OKP", "crv": "Ed25519", "kid": kid,
        "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii"),
    }


def witnesses():
    keys = {f"witness-{i}": Ed25519PrivateKey.generate() for i in range(3)}
    signers = {
        name: {"kid": f"{name}-key", "private_key": key}
        for name, key in keys.items()
    }
    trusted = {
        name: {f"{name}-key": jwk(key, f"{name}-key")}
        for name, key in keys.items()
    }
    return signers, trusted


def test_leaf_hash_and_merkle_root_are_deterministic():
    records = [{"id": "a"}, {"id": "b"}, {"id": "c"}]
    assert leaf_hash(records[0]) == leaf_hash({"id": "a"})
    assert merkle_root(records) == merkle_root(records)
    assert merkle_root(records) != merkle_root(list(reversed(records)))


@pytest.mark.parametrize("size", range(1, 13))
def test_every_leaf_has_a_valid_offline_inclusion_proof(size):
    records = [{"seq": index, "payload": f"event-{index}"} for index in range(size)]
    root = merkle_root(records)
    for index, record in enumerate(records):
        proof = build_inclusion_proof(records, index)
        assert verify_inclusion_proof(
            record, leaf_index=index, tree_size=size,
            proof=proof, expected_root_hash=root,
        )
        assert not verify_inclusion_proof(
            {**record, "tampered": True}, leaf_index=index, tree_size=size,
            proof=proof, expected_root_hash=root,
        )


def test_inclusion_proof_rejects_invalid_index_and_corrupted_path():
    records = [{"seq": 0}, {"seq": 1}, {"seq": 2}]
    proof = build_inclusion_proof(records, 1)
    assert not verify_inclusion_proof(
        records[1], leaf_index=3, tree_size=3, proof=proof,
        expected_root_hash=merkle_root(records),
    )
    corrupted = ["0" * 64, *proof[1:]]
    assert not verify_inclusion_proof(
        records[1], leaf_index=1, tree_size=3, proof=corrupted,
        expected_root_hash=merkle_root(records),
    )


def test_consistency_proofs_verify_for_all_small_tree_size_pairs():
    records = [{"seq": index} for index in range(16)]
    for new_size in range(1, len(records) + 1):
        for old_size in range(new_size + 1):
            proof = build_consistency_proof(records[:new_size], old_size)
            old_root = merkle_root(records[:old_size])
            new_root = merkle_root(records[:new_size])
            assert verify_consistency_proof(
                old_size=old_size, new_size=new_size,
                old_root_hash=old_root, new_root_hash=new_root, proof=proof,
            ), (old_size, new_size, proof)


def test_empty_tree_consistency_requires_the_canonical_empty_root():
    empty = merkle_root([])
    nonempty = merkle_root([{"seq": 1}])
    assert verify_consistency_proof(
        old_size=0, new_size=1, old_root_hash=empty,
        new_root_hash=nonempty, proof=[],
    )
    assert not verify_consistency_proof(
        old_size=0, new_size=1, old_root_hash="0" * 64,
        new_root_hash=nonempty, proof=[],
    )


def test_consistency_proof_rejects_forked_old_root():
    records = [{"seq": index} for index in range(6)]
    proof = build_consistency_proof(records, 3)
    assert not verify_consistency_proof(
        old_size=3, new_size=6,
        old_root_hash=merkle_root([{"seq": "fork"}]),
        new_root_hash=merkle_root(records), proof=proof,
    )


def test_witness_checkpoint_requires_independent_quorum_and_valid_signatures():
    records = [{"seq": 0}, {"seq": 1}]
    signers, trusted = witnesses()
    checkpoint = create_witness_checkpoint(
        log_id="adae-main", records=records, witness_signers=signers, timestamp=int(NOW.timestamp())
    )
    verified = verify_witness_checkpoint(
        checkpoint, trusted_witness_keys=trusted, min_quorum=2,
        expected_log_id="adae-main", now=NOW,
    )
    assert verified.tree_size == 2
    assert len(verified.witnesses) == 3

    checkpoint["signatures"][0]["signature"] = "A" * 86
    with pytest.raises(TransparencyError, match="signature failed"):
        verify_witness_checkpoint(
            checkpoint, trusted_witness_keys=trusted, min_quorum=2,
            expected_log_id="adae-main", now=NOW,
        )


def test_checkpoint_transition_rejects_timestamp_rollback():
    records = [{"seq": 0}, {"seq": 1}, {"seq": 2}]
    signers, trusted = witnesses()
    old = create_witness_checkpoint(
        log_id="adae-main", records=records[:1], witness_signers=signers,
        timestamp=int(NOW.timestamp()) + 10,
    )
    new = create_witness_checkpoint(
        log_id="adae-main", records=records, witness_signers=signers,
        timestamp=int(NOW.timestamp()),
        previous_checkpoint_digest=checkpoint_digest(old),
    )
    with pytest.raises(TransparencyError, match="timestamp cannot move backwards"):
        verify_checkpoint_transition(
            old, new, consistency_proof=build_consistency_proof(records, 1),
            trusted_witness_keys=trusted, min_quorum=2,
            expected_log_id="adae-main", now=NOW,
        )


def test_quorum_rejects_same_public_key_under_two_witness_identities():
    private = Ed25519PrivateKey.generate()
    public = jwk(private, "shared-key")
    signers = {
        "witness-a": {"kid": "shared-key", "private_key": private},
        "witness-b": {"kid": "shared-key", "private_key": private},
    }
    trusted = {
        "witness-a": {"shared-key": public},
        "witness-b": {"shared-key": public},
    }
    checkpoint = create_witness_checkpoint(
        log_id="adae-main", records=[{"seq": 1}], witness_signers=signers,
        timestamp=int(NOW.timestamp()),
    )
    with pytest.raises(TransparencyError, match="reuses the same public key"):
        verify_witness_checkpoint(
            checkpoint, trusted_witness_keys=trusted, min_quorum=2,
            expected_log_id="adae-main", now=NOW,
        )


def test_checkpoint_transition_binds_prior_checkpoint_and_consistency():
    records = [{"seq": index} for index in range(5)]
    signers, trusted = witnesses()
    old_records = records[:2]
    old_checkpoint = create_witness_checkpoint(
        log_id="adae-main", records=old_records, witness_signers=signers,
        timestamp=int(NOW.timestamp()),
    )
    new_checkpoint = create_witness_checkpoint(
        log_id="adae-main", records=records, witness_signers=signers,
        timestamp=int(NOW.timestamp()) + 1,
        previous_checkpoint_digest=checkpoint_digest(old_checkpoint),
    )
    proof = build_consistency_proof(records, len(old_records))
    old, new = verify_checkpoint_transition(
        old_checkpoint, new_checkpoint, consistency_proof=proof,
        trusted_witness_keys=trusted, min_quorum=2,
        expected_log_id="adae-main", now=NOW,
    )
    assert old.tree_size == 2
    assert new.tree_size == 5

    forked = dict(new_checkpoint)
    forked["payload"] = {**new_checkpoint["payload"], "previous_checkpoint_digest": "0" * 64}
    # Re-signing is required for the altered payload; unsigned tampering fails first.
    with pytest.raises(TransparencyError):
        verify_checkpoint_transition(
            old_checkpoint, forked, consistency_proof=proof,
            trusted_witness_keys=trusted, min_quorum=2,
            expected_log_id="adae-main", now=NOW,
        )

