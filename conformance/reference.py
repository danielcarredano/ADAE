"""Read one offline decision vector. Inputs representing authenticated peers are fixtures."""

import json
import sys
from datetime import UTC, datetime

from ada_ledger.binding import verify_cross_layer_binding
from ada_ledger.canonical_json import parse_json_strict
from ada_ledger.delegation import verify_delegation_chain
from ada_ledger.interop import VerifiedSpiffeJwtSvid, parse_spiffe_id
from ada_ledger.revocation_graph import compute_revocation_cascade


def decide(vector):
    operation = vector.pop("operation")
    if operation == "cascade":
        target = vector.pop("target")
        return target not in compute_revocation_cascade(**vector)
    vector["now"] = datetime.fromtimestamp(vector["now"], UTC)
    if operation == "binding":
        svid = vector.pop("svid")
        vector["verified_svid"] = VerifiedSpiffeJwtSvid(
            spiffe_id=parse_spiffe_id(svid["subject"]),
            audience=tuple(svid["audience"]),
            expires_at=datetime.fromtimestamp(svid["expires_at"], UTC),
            key_id=None,
            algorithm="RS256",
            jwt_id=None,
            claims={},
        )
        verify_cross_layer_binding(**vector)
    elif operation == "delegation":
        verify_delegation_chain(**vector)
    else:
        raise RuntimeError("unsupported operation")
    return True


try:
    allowed = decide(parse_json_strict(sys.stdin.read()))
except ValueError:
    allowed = False
print(json.dumps({"decision": "allow" if allowed else "deny"}))
