# ADAE Merkle Transparency and Witness Checkpoints v1

The Python reference module `ada_ledger.transparency` implements RFC 6962-style domain-separated SHA-256 leaf/node hashing, Merkle roots, offline inclusion proofs, append-only consistency proofs, and Ed25519 witness-signed checkpoints.

## Profiles

- Leaf hash: `SHA-256(0x00 || JCS(record))`.
- Internal node hash: `SHA-256(0x01 || left_hash || right_hash)`.
- Empty tree root: `SHA-256(empty)`.
- Checkpoint payload profile: `adae-merkle-checkpoint/1`, containing log ID, tree size, root hash, timestamp, and the digest of the exact preceding checkpoint.
- Each witness signs JCS(checkpoint payload). The verifier requires a configurable quorum of distinct witness IDs and distinct Ed25519 public-key thumbprints.
- A transition requires the next checkpoint to reference the digest of the exact prior checkpoint and a valid Merkle consistency proof; tree size cannot move backwards.

## Important deployment boundary

This is a reference implementation only. It does not deploy witness services, distribute or independently retain checkpoints, gossip roots between operators, provide a trusted witness registry, or guarantee witness independence in operations. A production deployment must place witness keys and signing services under separate administrative control, publish checkpoints to independently controlled durable stores, monitor split views, and provide a documented witness replacement/recovery process. Until those independent operators and external stores are live and tested, ADAE must not claim independently anchored provenance.
