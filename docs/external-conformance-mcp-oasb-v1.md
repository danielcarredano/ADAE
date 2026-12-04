<!-- coderabbit-ai-generated:v1 -->

# External conformance: MCP and OASB

MCP wire conformance and the ADAE authorization checks answer different questions. The official MCP runner verifies selected protocol behavior on a loopback host. The native checks verify ADAE's controls against synthetic identities and a disposable PostgreSQL ledger.

## Official MCP scenarios

The [CI step](../.github/workflows/ci.yml) runs these scenarios against [the test host](../tests/mcp_conformance_host.py) and uploads `checks.json` under `build/conformance/mcp/`.

| Protocol | Pinned runner | Scenarios |
| --- | --- | --- |
| 2025-11-25 | `@modelcontextprotocol/conformance@0.1.16` | `server-initialize`, `ping`, `tools-list` |
| 2026-07-28 | `@modelcontextprotocol/conformance@0.2.0-alpha.12` | `tools-list`, `server-stateless` |

The host uses ADAE's MCP server, synthetic bearer authentication and a backend that refuses authorization and revocation calls. Its three diagnostic tools are registered only in this fixture. The sampling diagnostic uses the SDK's capability check. The change diagnostics update the actual prompt or tool list and publish notifications through the SDK.

These scenarios cover initialization, ping, tool listing, stateless request metadata, capability errors and subscription behavior. They do not certify all MCP scenarios, production OAuth, or authorization and execution against a real deployment. The stateless scenario includes optional branches for logging and streaming elicitation that this host does not exercise. See [ADAE's MCP integration](mcp-integration-v1.md) for deployment behavior.

To reproduce, use the pinned Node version from [`.node-version`](../.node-version) and install the locked Python environment using the commands below. Run `python tests/mcp_conformance_host.py` from the repository root in one terminal. Run the two scenario loops in the linked CI step in another terminal with the same environment. Stop the host after the run.

## OASB capability comparison

This comparison uses the 19 capability labels in the [pinned OASB adapter contract](https://github.com/opena2a-org/oasb/blob/069964843a58907f96256893af3584cb7bdac6ee/src/harness/adapter.ts). **No official OASB score was produced.** Related ADAE features demonstrate their own controls; they do not satisfy OASB capabilities by analogy.

| OASB capabilities | ADAE evidence and boundary |
| --- | --- |
| `mcp-scanning` | [MCP integration tests](../tests/test_mcp_integration.py) cover authenticated subject and tenant binding, scope checks, and failing closed. ADAE authorizes specific calls; it does not implement OASB's content scanner. |
| `budget-management` | [PostgreSQL request path tests](../tests/test_request_path_postgres.py) exercise concurrent actions under a signed delegation cap and reject a second spend. Caps use signed call limits and integer currency amounts, rather than OASB's USD and hourly call manager interface. |
| `enforcement-log` | [Request path tests](../tests/test_request_path_postgres.py) check hash linked action and execution evidence; [offline verifier tests](../tests/test_verify_evidence_cli.py) cover valid and altered bundles. This is evidence for authorization and execution, distinct from OASB's event collection API. |
| `enforcement-alert`, `enforcement-pause`, `enforcement-kill`, `enforcement-resume` | Outside this gateway's boundary. [Revocation authority tests](../tests/test_revocation_authority.py) check scoped authority and descendant denial; revocation does not manage OS processes or implement OASB alerts. |
| `a2a-scanning`, `prompt-input-scanning`, `prompt-output-scanning`, `http-response-scanning`, `pattern-scanning` | No equivalent scanner established. Delegation verification and request field validation do not prove traffic or prompt scanning. |
| `process-monitoring`, `network-monitoring`, `connection-burst-detection`, `filesystem-monitoring` | Outside the gateway's scope; no OS monitoring capability claimed. |
| `anomaly-detection`, `baseline-persistence`, `event-correlation` | No equivalent OASB event classification, behavioral baseline, or correlation capability established. Ledger persistence and receipt links serve a different purpose. |

### Reproduce the native checks

From the repository root, use Python 3.11 and a fresh, disposable PostgreSQL 17 instance. Set `ADA_TEST_BASE_DATABASE_URL` to its administrative DSN. The database environment variables are required: without them, the ledger checks can be skipped.

```bash
set -euo pipefail
python -m pip install --only-binary=:all: --require-hashes -r requirements/ci.txt
python -m pip install --no-build-isolation --no-deps -e .
: "${ADA_TEST_BASE_DATABASE_URL:?Set the DSN for disposable PostgreSQL 17}"
ADA_TEST_DATABASE_URL="$(PYTHONPATH=tests python - <<'PY'
import os
from supabase_layout import create_layout_database
print(create_layout_database(os.environ["ADA_TEST_BASE_DATABASE_URL"], prefix="adae_interop"))
PY
)"
export ADA_TEST_DATABASE_URL
python -m pytest -q -rs --junitxml=/tmp/adae-native-controls.xml \
  tests/test_mcp_integration.py tests/test_request_path_postgres.py \
  tests/test_revocation_authority.py tests/test_verify_evidence_cli.py
```

Read the skipped count in the report before interpreting the result. Tear down the disposable PostgreSQL instance afterward.
