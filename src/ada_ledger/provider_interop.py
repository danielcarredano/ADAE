from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from urllib.parse import urlencode

from .interop import parse_spiffe_id


class ProviderInteropError(ValueError):
    """A provider adapter is missing a required, explicitly approved setting."""


class ScenarioDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


class CredentialKind(StrEnum):
    AGENTCORE_JWT_SVID = "agentcore-jwt-svid"
    SPIRE_JWT_SVID = "spire-jwt-svid"
    AEMBIT_X509_SVID = "aembit-x509-svid"


@dataclass(frozen=True, slots=True)
class InteropScenario:
    """A provider-neutral identity, authorization, or revocation test case."""

    scenario_id: str
    mutation: str
    expected: ScenarioDecision
    purpose: str
    no_side_effects_on_deny: bool = True


SCENARIO_CORPUS_VERSION = "1.0"
INTEROP_SCENARIOS: tuple[InteropScenario, ...] = (
    InteropScenario("identity.valid", "none", ScenarioDecision.ALLOW, "Accept the currently attested and authorized workload"),
    InteropScenario("identity.wrong_issuer", "wrong_issuer", ScenarioDecision.DENY, "Reject an identity from an untrusted issuer"),
    InteropScenario("identity.wrong_subject", "wrong_subject", ScenarioDecision.DENY, "Reject a workload subject outside the exact registration"),
    InteropScenario("identity.wrong_audience", "wrong_audience", ScenarioDecision.DENY, "Reject a token minted for another relying party"),
    InteropScenario("identity.expired", "expired", ScenarioDecision.DENY, "Reject an expired workload credential"),
    InteropScenario("revocation.credential", "revoked", ScenarioDecision.DENY, "Reject a revoked credential or SVID"),
    InteropScenario("rotation.ca_overlap", "ca_overlap", ScenarioDecision.ALLOW, "Accept new and still-trusted old identities during CA overlap"),
    InteropScenario("rotation.old_ca_pruned", "old_ca_pruned", ScenarioDecision.DENY, "Reject credentials chaining to a pruned CA"),
    InteropScenario("authorization.revoked_before_execute", "revoked_before_execute", ScenarioDecision.DENY, "Recheck revocation immediately before an external side effect"),
    InteropScenario("authorization.scope_attenuation", "scope_attenuation", ScenarioDecision.ALLOW, "Accept only the explicitly attenuated scope"),
    InteropScenario("replay.one_time", "replay", ScenarioDecision.DENY, "Reject a repeated one-time authorization or execution proof"),
)


SCENARIO_CORPUS_SHA256 = hashlib.sha256(
    json.dumps(
        [
            {
                "scenario_id": item.scenario_id,
                "mutation": item.mutation,
                "expected": item.expected.value,
                "purpose": item.purpose,
                "no_side_effects_on_deny": item.no_side_effects_on_deny,
            }
            for item in INTEROP_SCENARIOS
        ],
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()

@dataclass(frozen=True, slots=True)
class ProviderScenarioPlan:
    provider: str
    scenario_id: str
    expected: ScenarioDecision
    credential_kind: CredentialKind
    protocol: str
    transport: str
    target: str
    assertions: tuple[str, ...]
    prerequisites: tuple[str, ...]
    no_side_effects_on_deny: bool


@dataclass(frozen=True, slots=True)
class ProviderHttpRequest:
    method: str
    url: str
    headers: Mapping[str, str]
    form: Mapping[str, str]

    def encoded_body(self) -> bytes:
        return urlencode(self.form).encode("ascii")


class ProviderAdapter:
    """Base class for a provider's mapping of the shared scenario semantics."""

    provider: str
    credential_kind: CredentialKind
    protocol: str
    transport: str
    target: str
    assertions: tuple[str, ...]
    prerequisites: tuple[str, ...]

    def plan(self, scenario: InteropScenario) -> ProviderScenarioPlan:
        return ProviderScenarioPlan(
            provider=self.provider,
            scenario_id=scenario.scenario_id,
            expected=scenario.expected,
            credential_kind=self.credential_kind,
            protocol=self.protocol,
            transport=self.transport,
            target=self.target,
            assertions=self.assertions,
            prerequisites=self.prerequisites,
            no_side_effects_on_deny=scenario.no_side_effects_on_deny,
        )


class AWSBedrockAgentCoreAdapter(ProviderAdapter):
    """Maps the suite to AgentCore Gateway's native IAM workload JWT-SVID path."""

    provider = "aws-bedrock-agentcore"
    credential_kind = CredentialKind.AGENTCORE_JWT_SVID
    protocol = "spiffe-jwt-svid"
    transport = "agentcore-gateway-outbound-jwt"
    assertions = (
        "issuer and JWKS are pinned to the configured SPIFFE workload identity provider",
        "subject and audience match the exact target trust policy",
        "token expiry and signature are validated by the target",
        "gateway service role remains independently least-privileged",
        "denied invocations produce no target side effects",
    )
    prerequisites = (
        "AgentCore Gateway configured with IAM Agent and workload identity (Preview)",
        "SPIFFE-scheme IAM workload identity provider and attestation template",
        "gateway service role allowed sts:GetWebIdentityToken",
        "target configured to validate the AgentCore-issued JWT-SVID issuer and subject",
    )

    def __init__(self, *, region: str, gateway_name: str) -> None:
        if not isinstance(region, str) or not re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-\d", region):
            raise ProviderInteropError("AgentCore region must be an AWS region identifier")
        if not gateway_name or len(gateway_name) > 128:
            raise ProviderInteropError("AgentCore gateway name is required")
        self.region = region
        self.gateway_name = gateway_name
        self.target = f"gateway:{gateway_name}@{region}"

    @staticmethod
    def authorization_headers(agentcore_jwt_svid: str) -> dict[str, str]:
        if not agentcore_jwt_svid or agentcore_jwt_svid.count(".") != 2:
            raise ProviderInteropError("AgentCore must provide a compact JWT-SVID")
        # This token is issued by the AgentCore/IAM workload identity provider,
        # not ADAE's SPIRE X.509 client credential.
        return {"Authorization": f"Bearer {agentcore_jwt_svid}"}


class MicrosoftEntraAdapter(ProviderAdapter):
    """Exchanges an audience-bound SPIRE JWT-SVID for an Entra access token."""

    provider = "microsoft-entra"
    credential_kind = CredentialKind.SPIRE_JWT_SVID
    protocol = "oauth2-client-credentials-jwt-client-assertion"
    transport = "spire-jwt-svid-token-exchange"
    assertions = (
        "external OIDC issuer and JWKS are reachable and pinned",
        "Federated Identity Credential subject exactly matches the SPIFFE ID",
        "JWT-SVID audience is api://AzureADTokenExchange",
        "token is signed with an Entra-supported RS256 key and has not expired",
        "Entra application permissions are least-privileged",
        "denied exchanges cannot reach the protected resource",
    )
    prerequisites = (
        "Microsoft Entra tenant and app registration",
        "Federated Identity Credential with exact issuer, subject, and token-exchange audience",
        "public SPIRE OIDC discovery and JWKS endpoints with signing-key use metadata",
        "resource API scope and least-privilege app permissions",
    )
    token_audience = "api://AzureADTokenExchange"

    def __init__(self, *, tenant_id: str, client_id: str, scope: str) -> None:
        if not isinstance(tenant_id, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,128}", tenant_id) or tenant_id in {".", ".."}:
            raise ProviderInteropError("Entra tenant ID must be a tenant GUID or verified domain")
        for label, value in (("client ID", client_id), ("scope", scope)):
            if not isinstance(value, str) or not value.strip() or any(ch in value for ch in "\r\n"):
                raise ProviderInteropError(f"Entra {label} is required")
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.scope = scope
        self.target = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"

    def build_exchange_request(self, jwt_svid: str) -> ProviderHttpRequest:
        if not jwt_svid or jwt_svid.count(".") != 2:
            raise ProviderInteropError("Entra exchange requires a compact SPIRE JWT-SVID")
        return ProviderHttpRequest(
            method="POST",
            url=self.target,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            form={
                "client_id": self.client_id,
                "scope": self.scope,
                "grant_type": "client_credentials",
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": jwt_svid,
            },
        )


class GoogleCloudAdapter(ProviderAdapter):
    """Exchanges a SPIRE JWT-SVID through Google Cloud Security Token Service."""

    provider = "google-cloud-wif"
    credential_kind = CredentialKind.SPIRE_JWT_SVID
    protocol = "rfc8693-oauth-token-exchange"
    transport = "spire-jwt-svid-google-sts"
    assertions = (
        "OIDC provider issuer and JWKS are pinned in the workload identity pool",
        "attribute condition binds the SPIFFE trust domain and exact workload subject",
        "STS audience identifies the exact workload identity pool provider",
        "subject token type is JWT and token expiry/signature are validated",
        "service-account impersonation is separately constrained when enabled",
        "denied exchanges cannot reach the protected resource",
    )
    prerequisites = (
        "Google Cloud project number and workload identity pool/provider",
        "OIDC provider configured with issuer and JWKS",
        "attribute mapping/condition for the exact SPIFFE subject",
        "optional service-account impersonation grant limited to the external principal",
    )

    def __init__(self, *, audience: str, scope: str, service_account_impersonation_url: str | None = None) -> None:
        prefix = "//iam.googleapis.com/projects/"
        if not isinstance(audience, str) or not audience.startswith(prefix) or "/workloadIdentityPools/" not in audience or "/providers/" not in audience:
            raise ProviderInteropError("Google WIF audience must name an exact workload identity pool provider")
        if not scope or any(ch in scope for ch in "\r\n"):
            raise ProviderInteropError("Google WIF scope is required")
        if service_account_impersonation_url is not None and not service_account_impersonation_url.startswith(
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
        ):
            raise ProviderInteropError("Google service-account impersonation URL must use the IAM Credentials API")
        self.audience = audience
        self.scope = scope
        self.service_account_impersonation_url = service_account_impersonation_url
        self.target = "https://sts.googleapis.com/v1/token"

    def build_exchange_request(self, jwt_svid: str) -> ProviderHttpRequest:
        if not jwt_svid or jwt_svid.count(".") != 2:
            raise ProviderInteropError("Google WIF exchange requires a compact SPIRE JWT-SVID")
        return ProviderHttpRequest(
            method="POST",
            url=self.target,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            form={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "audience": self.audience,
                "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                "subject_token": jwt_svid,
                "scope": self.scope,
            },
        )


class AembitAdapter(ProviderAdapter):
    """Maps scenarios to Aembit's X.509-SVID credential provider and Agent Proxy."""

    provider = "aembit"
    credential_kind = CredentialKind.AEMBIT_X509_SVID
    protocol = "spiffe-x509-svid"
    transport = "aembit-agent-proxy-outbound-mtls"
    assertions = (
        "Agent Proxy presents an X.509-SVID with clientAuth EKU",
        "the server workload validates the client SPIFFE URI SAN and Aembit CA chain",
        "the server certificate has serverAuth EKU and the configured server SPIFFE ID",
        "expired, wrong-subject, untrusted, or revoked credentials are rejected before application work",
        "old CA material is not accepted after the configured trust transition completes",
        "denied connections produce no application side effects",
    )
    prerequisites = (
        "Aembit tenant with X.509-SVID Credential Provider and assigned Standalone CA",
        "Agent Proxy v1.31 or later configured for outbound mTLS",
        "destination Server Workload configured for X.509 certificate mTLS authentication",
        "destination trusts the selected Aembit Standalone CA and exact server SPIFFE identity",
    )

    def __init__(self, *, server_spiffe_id: str, server_origin: str) -> None:
        try:
            parsed = parse_spiffe_id(server_spiffe_id)
        except (TypeError, ValueError) as exc:
            raise ProviderInteropError("Aembit server SPIFFE ID must be a valid SPIFFE URI") from exc
        if not parsed.path:
            raise ProviderInteropError("Aembit server SPIFFE ID must include a workload path")
        if not server_origin.startswith("https://"):
            raise ProviderInteropError("Aembit server origin must be HTTPS")
        self.server_spiffe_id = server_spiffe_id
        self.server_origin = server_origin.rstrip("/")
        self.target = f"{self.server_spiffe_id}@{self.server_origin}"


PROVIDER_ADAPTER_TYPES = (
    AWSBedrockAgentCoreAdapter,
    MicrosoftEntraAdapter,
    GoogleCloudAdapter,
    AembitAdapter,
)


def compile_scenario_matrix(adapters: tuple[ProviderAdapter, ...]) -> tuple[ProviderScenarioPlan, ...]:
    """Compile the same ordered corpus for each selected provider adapter."""
    names = [adapter.provider for adapter in adapters]
    if not adapters or len(names) != len(set(names)):
        raise ProviderInteropError("scenario matrix requires unique, non-empty provider adapters")
    return tuple(adapter.plan(scenario) for adapter in adapters for scenario in INTEROP_SCENARIOS)


@dataclass(frozen=True, slots=True)
class ProviderScenarioObservation:
    provider: str
    scenario_id: str
    expected: ScenarioDecision
    observed: ScenarioDecision
    evidence_reference: str | None = None

    @property
    def passed(self) -> bool:
        return self.expected == self.observed


ScenarioExecutor = Callable[[ProviderScenarioPlan], Awaitable[ProviderScenarioObservation]]


async def run_scenario_corpus(
    adapter: ProviderAdapter,
    executor: ScenarioExecutor,
) -> tuple[ProviderScenarioObservation, ...]:
    """Run the neutral scenario corpus through an injected live/test provider executor.

    This runner intentionally does not manufacture credentials or connect to a
    vendor tenant. A live executor must be explicitly configured by the caller.
    """
    observations: list[ProviderScenarioObservation] = []
    for scenario in INTEROP_SCENARIOS:
        plan = adapter.plan(scenario)
        observation = await executor(plan)
        if observation.provider != adapter.provider or observation.scenario_id != scenario.scenario_id:
            raise ProviderInteropError("provider executor returned an observation for a different test case")
        if observation.expected != scenario.expected:
            raise ProviderInteropError("provider executor changed the shared scenario expectation")
        observations.append(observation)
    return tuple(observations)


def scenario_matrix_as_dict(adapters: tuple[ProviderAdapter, ...]) -> dict[str, Any]:
    """Return a credential-free, deterministic plan suitable for audit evidence."""
    plans = compile_scenario_matrix(adapters)
    return {
        "schema_version": "adae.provider-interop-plan.v1",
        "corpus_version": SCENARIO_CORPUS_VERSION,
        "corpus_hash": SCENARIO_CORPUS_SHA256,
        "execution_mode": "plan-only",
        "live_vendor_results": "not-run",
        "providers": sorted({plan.provider for plan in plans}),
        "scenario_count_per_provider": len(INTEROP_SCENARIOS),
        "scenarios": [
            {
                "scenario_id": scenario.scenario_id,
                "mutation": scenario.mutation,
                "expected": scenario.expected.value,
                "purpose": scenario.purpose,
                "no_side_effects_on_deny": scenario.no_side_effects_on_deny,
            }
            for scenario in INTEROP_SCENARIOS
        ],
        "plans": [
            {
                "provider": plan.provider,
                "scenario_id": plan.scenario_id,
                "expected": plan.expected.value,
                "credential_kind": plan.credential_kind.value,
                "protocol": plan.protocol,
                "transport": plan.transport,
                "target": plan.target,
                "assertions": list(plan.assertions),
                "prerequisites": list(plan.prerequisites),
                "no_side_effects_on_deny": plan.no_side_effects_on_deny,
            }
            for plan in plans
        ],
    }
