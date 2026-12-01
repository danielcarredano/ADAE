from __future__ import annotations

import pytest

from ada_ledger.provider_interop import (
    INTEROP_SCENARIOS,
    AembitAdapter,
    AWSBedrockAgentCoreAdapter,
    CredentialKind,
    GoogleCloudAdapter,
    MicrosoftEntraAdapter,
    ProviderInteropError,
    ProviderScenarioObservation,
    ScenarioDecision,
    compile_scenario_matrix,
    run_scenario_corpus,
    scenario_matrix_as_dict,
)


@pytest.fixture
def adapters():
    return (
        AWSBedrockAgentCoreAdapter(region="us-west-2", gateway_name="adae-interop"),
        MicrosoftEntraAdapter(
            tenant_id="00000000-0000-0000-0000-000000000001",
            client_id="00000000-0000-0000-0000-000000000002",
            scope="https://graph.microsoft.com/.default",
        ),
        GoogleCloudAdapter(
            audience="//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/adae/providers/spire",
            scope="https://www.googleapis.com/auth/cloud-platform",
        ),
        AembitAdapter(
            server_spiffe_id="spiffe://example.org/ns/production/sa/adae-inbound-server",
            server_origin="https://adae.internal.example.org",
        ),
    )


def test_same_ordered_scenario_corpus_compiles_for_all_providers(adapters):
    plans = compile_scenario_matrix(adapters)
    assert len(plans) == len(adapters) * len(INTEROP_SCENARIOS)
    for index, adapter in enumerate(adapters):
        offset = index * len(INTEROP_SCENARIOS)
        provider_plans = plans[offset:offset + len(INTEROP_SCENARIOS)]
        assert [item.scenario_id for item in provider_plans] == [item.scenario_id for item in INTEROP_SCENARIOS]
        assert {item.provider for item in provider_plans} == {adapter.provider}
        assert [item.expected for item in provider_plans] == [item.expected for item in INTEROP_SCENARIOS]
        assert all(item.no_side_effects_on_deny for item in provider_plans)


def test_agentcore_adapter_keeps_native_jwt_svid_distinct_from_spire_x509(adapters):
    adapter = adapters[0]
    plan = adapter.plan(INTEROP_SCENARIOS[0])
    assert plan.credential_kind is CredentialKind.AGENTCORE_JWT_SVID
    assert plan.protocol == "spiffe-jwt-svid"
    assert "Preview" in " ".join(plan.prerequisites)
    assert adapter.authorization_headers("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.signature") == {
        "Authorization": "Bearer eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ3b3JrbG9hZCJ9.signature"
    }
    with pytest.raises(ProviderInteropError, match="compact JWT-SVID"):
        adapter.authorization_headers("not-a-token")


def test_entra_adapter_builds_exact_spiffe_federation_assertion_request(adapters):
    adapter = adapters[1]
    token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzcGlmZmUifQ.signature"
    request = adapter.build_exchange_request(token)
    assert request.method == "POST"
    assert request.url.endswith("/oauth2/v2.0/token")
    assert request.form["client_assertion"] == token
    assert request.form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assert request.form["grant_type"] == "client_credentials"
    assert adapter.token_audience == "api://AzureADTokenExchange"


def test_google_cloud_adapter_builds_rfc8693_sts_exchange(adapters):
    adapter = adapters[2]
    token = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzcGlmZmUifQ.signature"
    request = adapter.build_exchange_request(token)
    assert request.method == "POST"
    assert request.url == "https://sts.googleapis.com/v1/token"
    assert request.form["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert request.form["subject_token_type"] == "urn:ietf:params:oauth:token-type:jwt"
    assert request.form["subject_token"] == token
    assert request.form["audience"] == adapter.audience


def test_aembit_adapter_uses_x509_svid_mtls_not_jwt_token_exchange(adapters):
    adapter = adapters[3]
    plan = adapter.plan(INTEROP_SCENARIOS[0])
    assert plan.credential_kind is CredentialKind.AEMBIT_X509_SVID
    assert plan.transport == "aembit-agent-proxy-outbound-mtls"
    assert "clientAuth EKU" in " ".join(plan.assertions)
    assert "Standalone CA" in " ".join(plan.prerequisites)


def test_matrix_evidence_is_plan_only_and_does_not_claim_live_vendor_passes(adapters):
    report = scenario_matrix_as_dict(adapters)
    assert report["execution_mode"] == "plan-only"
    assert report["live_vendor_results"] == "not-run"
    assert report["scenario_count_per_provider"] == len(INTEROP_SCENARIOS)
    assert len(report["plans"]) == 4 * len(INTEROP_SCENARIOS)
    assert len(report["corpus_hash"]) == 64


@pytest.mark.asyncio
async def test_runner_enforces_same_expected_outcome_for_each_scenario(adapters):
    adapter = adapters[2]

    async def executor(plan):
        return ProviderScenarioObservation(
            provider=plan.provider,
            scenario_id=plan.scenario_id,
            expected=plan.expected,
            observed=plan.expected,
            evidence_reference=f"mock://{plan.scenario_id}",
        )

    observations = await run_scenario_corpus(adapter, executor)
    assert len(observations) == len(INTEROP_SCENARIOS)
    assert all(item.passed for item in observations)


@pytest.mark.asyncio
async def test_runner_rejects_an_executor_that_changes_provider_neutral_expectations(adapters):
    adapter = adapters[1]

    async def executor(plan):
        return ProviderScenarioObservation(
            provider=plan.provider,
            scenario_id=plan.scenario_id,
            expected=ScenarioDecision.ALLOW,
            observed=ScenarioDecision.ALLOW,
        )

    with pytest.raises(ProviderInteropError, match="changed the shared scenario expectation"):
        await run_scenario_corpus(adapter, executor)


def test_provider_configs_fail_closed_when_identity_target_is_ambiguous():
    with pytest.raises(ProviderInteropError):
        GoogleCloudAdapter(audience="not-a-pool-provider", scope="scope")
    with pytest.raises(ProviderInteropError):
        AembitAdapter(
            server_spiffe_id="spiffe://example.org/workload",
            server_origin="http://example.org",
        )
