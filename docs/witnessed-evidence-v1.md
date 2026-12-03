<!-- coderabbit-ai-generated:v1 -->

# Witnessed execution evidence

Export the exact execution bundle. Witness operators commit the **entire JSON bundle** as one leaf of the Merkle log, sign a checkpoint of that log, and provide its inclusion proof. Assemble an object with profile `adae-witnessed-evidence/1`, bundle, checkpoint, leaf_index and proof. The reference functions create_witness_checkpoint and build_inclusion_proof in transparency.py demonstrate the wire format using synthetic keys.

Run `adae-verify-evidence --trust policy.json package.json`. Load policy.json independently from the evidence producer. Its keys are expected_log_id, min_quorum and trusted_witness_keys (witness ID → key ID → public Ed25519 JWK). An invalid quorum or inclusion proof fails verification. A successful result authenticates inclusion in the signed checkpoint; it does not prove the contents reflect a real external payment. For unsigned exports use `--consistency-only`; authenticated is false.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e03aaad7d84b5f8534f160e4af0b13167d44fa81b3de2aaadebac953fc27f1d1 -->

For independence, operate witness keys under separate administrative control, persist and monitor checkpoints externally and compare consistency proofs against a prior trusted checkpoint. A local demo quorum does not establish independent operation. Preserve the trust roots, policy versions and terms that were in effect when the receipt was authorized.


To also check historical delegation and responsibility signatures, add authorization_policy to the verifier's independent policy file. It contains tenant_id; trusted_roots keyed by issuer then kid; trusted_principal_keys keyed by principal then kid; relay_policy, relay_policy_id, relay_policy_version and svid_audience; and hop_terms keyed by delegation digest with authority_basis_digest, terms_digest and terms_version. Use the policy snapshot from the authorization time. The verifier reports authorization_verified separately from authenticated. The latter means a quorum signed a checkpoint containing this exact export; neither flag attests legal enforceability or that a third-party provider carried out a payment.


<!-- /coderabbit-ai-generated:v1 -->