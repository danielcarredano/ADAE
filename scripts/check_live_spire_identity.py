from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from ada_ledger.interop import verify_jwt_svid
from ada_ledger.spiffe_workload_api import SpiffeWorkloadApiClient
from ada_ledger.spiffe_x509_workload_api import SpiffeX509WorkloadApiClient


async def main() -> int:
    socket_path = os.environ.get("ADAE_SPIFFE_WORKLOAD_API_SOCKET")
    spiffe_id = os.environ.get("ADAE_SPIFFE_X509_SVID_ID")
    audience = os.environ.get("ADAE_SPIFFE_JWT_AUDIENCE")
    if not socket_path or not spiffe_id or not audience:
        print(
            "Set ADAE_SPIFFE_WORKLOAD_API_SOCKET, ADAE_SPIFFE_X509_SVID_ID, "
            "and ADAE_SPIFFE_JWT_AUDIENCE.",
            file=sys.stderr,
        )
        return 2
    if not Path(socket_path).is_absolute():
        print("ADAE_SPIFFE_WORKLOAD_API_SOCKET must be absolute.", file=sys.stderr)
        return 2

    x509_client = SpiffeX509WorkloadApiClient(socket_path=socket_path, spiffe_id=spiffe_id)
    jwt_client = SpiffeWorkloadApiClient(socket_path=socket_path, spiffe_id=spiffe_id)
    try:
        await x509_client.start()
        x509_bundle = x509_client.get_bundle(x509_client.trust_domain)
        x509_svid = x509_client.get_svid()
        await jwt_client.start()
        token, jwt_bundle = await jwt_client.fetch(audience=audience)
        verified_jwt = verify_jwt_svid(
            token,
            trust_domain=jwt_client.trust_domain,
            bundle=jwt_bundle,
            audience=audience,
        )
        print(json.dumps({
            "status": "ok",
            "spiffe_id": spiffe_id,
            "x509_svid_generation": x509_svid.generation,
            "x509_bundle_generation": x509_bundle.generation,
            "x509_chain_length": len(x509_svid.certificate_chain),
            "x509_trust_anchor_count": len(x509_bundle.bundles[f"spiffe://{x509_client.trust_domain}"]),
            "x509_crl_count": len(x509_bundle.crls),
            "jwt_audience": list(verified_jwt.audience),
            "jwt_key_id": verified_jwt.key_id,
        }, sort_keys=True))
        return 0
    except Exception as exc:  # noqa: BLE001 - smoke-test CLI boundary
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}), file=sys.stderr)
        return 1
    finally:
        await jwt_client.close()
        await x509_client.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
