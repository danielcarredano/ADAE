import ada_ledger


def test_021_exports_new_security_primitives_without_removing_020_runtime_api():
    required = (
        # Existing 0.20 distributed runtime contracts.
        "CloudflareTrustCoordinator",
        "SpiffeX509SvidVerifier",
        "SpiffeX509OutboundClient",
        "RevocationWorkerService",
        "VerifiedWitnessCheckpoint",
        "RdsIamDatabasePasswordProvider",
        "PostgresLedger",
        # 0.21 request, revocation, provenance, and cross-org responsibility contracts (legacy liability names kept).
        "AcceptanceRequest",
        "DELEGATEE_PROOF_PROFILE",
        "DELEGATEE_PROOF_TYP",
        "RequestDenied",
        "RevocationEpochClaim",
        "RevocationConnectionGuard",
        "RevocationScopeError",
        "VerifiedRevocationRequest",
        "LocalEd25519Signer",
        "LiabilityStatementError",
        "VerifiedLiabilityStatement",
        "ResponsibilityStatementError",
        "VerifiedResponsibilityStatement",
        "VerifiedRequestBinding",
        "RevocationSubject",
        "chain_revocation_subjects",
        "create_delegatee_proof",
        "principal_subject_digest",
        "request_digest",
        "sign_liability_statement",
        "verify_liability_statement",
        "sign_responsibility_statement",
        "verify_responsibility_statement",
        "verify_provenance_evidence",
        "verify_receipt",
        "verify_checkpoint",
        "verify_delegatee_proof",
        "verify_request_binding",
    )
    for name in required:
        assert hasattr(ada_ledger, name), f"missing public API export: {name}"


def test_public_export_list_has_no_duplicate_names():
    exports = ada_ledger.__all__
    assert len(exports) == len(set(exports))
    assert all(hasattr(ada_ledger, name) for name in exports)
