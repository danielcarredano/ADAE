from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from ada_ledger.binding import verify_cross_layer_binding
from ada_ledger.interop import VerifiedSpiffeJwtSvid, parse_spiffe_id

ROOT = Path(__file__).resolve().parents[1]


def test_shared_cross_layer_vector_matches_python_reference_digest() -> None:
    vector = json.loads((ROOT / "interop/vectors/cross-layer-binding-v1.json").read_text())
    delegation_vectors = json.loads((ROOT / "conformance/vectors/delegation.json").read_text())
    source = next(item for item in delegation_vectors if item["id"] == vector["source_delegation_vector"])
    source_input = source["input"]
    jwt = vector["jwt_svid"]
    now = datetime.fromtimestamp(vector["now"], tz=UTC)
    verified_svid = VerifiedSpiffeJwtSvid(
        spiffe_id=parse_spiffe_id(vector["transport_peer_spiffe_id"]),
        audience=tuple(jwt["audience"]),
        expires_at=datetime.fromtimestamp(jwt["expires_at"], tz=UTC),
        key_id=jwt["key_id"],
        algorithm=jwt["algorithm"],
        jwt_id=jwt["jti"],
        claims={},
    )

    result = verify_cross_layer_binding(
        transport_peer_spiffe_id=vector["transport_peer_spiffe_id"],
        transport_connection_id=vector["transport_connection_id"],
        verified_svid=verified_svid,
        expected_svid_audience=jwt["audience"][0],
        delegation_chain=source_input["chain"],
        trusted_root_keys=source_input["trusted_root_keys"],
        expected_root_issuer=vector["expected_root_issuer"],
        application_audience=vector["application_audience"],
        action=vector["action"],
        resource=vector["resource"],
        relay_policy=vector["relay_policy"],
        relay_policy_id=vector["relay_policy_id"],
        relay_policy_version=vector["relay_policy_version"],
        now=now,
        expected_application_principal=vector["application_principal"],
    )

    assert result.profile == vector["profile"]
    assert list(result.delegation_ids) == vector["expected"]["delegation_ids"]
    assert result.delegation_chain_digest == vector["expected"]["delegation_chain_digest"]
    assert result.binding_digest == vector["expected"]["binding_digest"]
