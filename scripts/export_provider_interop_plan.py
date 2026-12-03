from __future__ import annotations

import argparse
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from ada_ledger.provider_interop import (
    AembitAdapter,
    AWSBedrockAgentCoreAdapter,
    GoogleCloudAdapter,
    MicrosoftEntraAdapter,
    scenario_matrix_as_dict,
)


def build_plan() -> dict:
    """Build a credential-free, plan-only interop matrix from environment config."""
    adapters = (
        AWSBedrockAgentCoreAdapter(
            region=os.getenv("ADAE_AWS_REGION", "us-west-2"),
            gateway_name=os.getenv("ADAE_AGENTCORE_GATEWAY_NAME", "adae-interop-gateway-placeholder"),
        ),
        MicrosoftEntraAdapter(
            tenant_id=os.getenv("ADAE_ENTRA_TENANT_ID", "00000000-0000-0000-0000-000000000001"),
            client_id=os.getenv("ADAE_ENTRA_CLIENT_ID", "00000000-0000-0000-0000-000000000002"),
            scope=os.getenv("ADAE_ENTRA_SCOPE", "https://graph.microsoft.com/.default"),
        ),
        GoogleCloudAdapter(
            audience=os.getenv(
                "ADAE_GOOGLE_WIF_AUDIENCE",
                "//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/adae-placeholder/providers/spire",
            ),
            scope=os.getenv("ADAE_GOOGLE_WIF_SCOPE", "https://www.googleapis.com/auth/cloud-platform"),
        ),
        AembitAdapter(
            server_spiffe_id=os.getenv(
                "ADAE_AEMBIT_SERVER_SPIFFE_ID",
                "spiffe://example.org/ns/production/sa/adae-inbound-server",
            ),
            server_origin=os.getenv("ADAE_AEMBIT_SERVER_ORIGIN", "https://aembit-agent-proxy.example.invalid"),
        ),
    )
    result = scenario_matrix_as_dict(adapters)
    result["generated_at"] = datetime.now(UTC).isoformat()
    result["configuration"] = "environment overrides supported; defaults are non-routable placeholders"
    result["vendor_credentials_included"] = False
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Export ADAE's common provider identity scenario plan")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = build_plan()
    rendered = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output is None:
        print(rendered, end="")
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(f".{args.output.name}.tmp")
        temporary.write_text(rendered, encoding="utf-8")
        temporary.replace(args.output)
        print(json.dumps({"output": str(args.output), "scenario_count": result["scenario_count_per_provider"], "providers": result["providers"], "live_vendor_results": result["live_vendor_results"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
