from __future__ import annotations

import copy
from dataclasses import replace

import httpx2 as httpx
import pytest

from ada_ledger.authzen_http import AuthzenCaller, create_authzen_app
from ada_ledger.demo import EnterpriseDemo
from ada_ledger.postgres import LedgerRejected


@pytest.fixture
def setup():
    demo = EnterpriseDemo()
    context = demo.ledger.receipts[demo.payment_jti]["receipt_context"]
    action = context["action_record_json"]
    body = {
        "subject": {"type": "adae-principal", "id": demo.principal.subject},
        "resource": {"type": "adae-resource", "id": action["resource"]},
        "action": {
            "name": action["action"],
            "properties": {
                "audience": action["audience"], "amount_minor": action["amount_minor"],
                "currency": action["currency"], "parameters": action["parameters"],
            },
        },
        "context": {"adae": {"action_jti": demo.payment_jti, "action_digest": action["action_digest"]}},
    }

    async def auth(request):
        return AuthzenCaller(demo.principal) if request.headers.get("authorization") == "Bearer valid" else None

    async def preview(**kwargs):
        if kwargs["tenant_id"] != demo.principal.tenant_id or kwargs["action_jti"] != demo.payment_jti:
            raise LedgerRejected("no matching receipt")
        return copy.deepcopy(context)

    demo.ledger.preview_action_execution = preview
    return demo, body, create_authzen_app(gateway=demo.gateway, authenticate=auth, auth_challenge="Bearer")


@pytest.mark.asyncio
async def test_matching_receipt_allows_but_does_not_claim_or_execute(setup):
    demo, body, app = setup
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://pdp.example") as client:
        for _ in range(2):
            result = await client.post("/access/v1/evaluation", json=body, headers={
                "Authorization": "Bearer valid", "X-Request-ID": "request-123",
            })
            assert result.status_code == 200
            assert result.headers["X-Request-ID"] == "request-123"
            assert result.json() == {"decision": True}
        assert demo.ledger.attempts == {}
        assert demo.ledger.payment_executor.operation_count == 0
        executed = await demo.execute(demo.payment_jti)
        assert executed["status"] == "succeeded"
        assert demo.ledger.payment_executor.operation_count == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["subject", "resource", "action", "amount", "parameter", "digest", "missing_receipt"])
async def test_modified_action_or_receipt_is_denied(setup, change):
    demo, body, app = setup
    if change == "subject":
        body["subject"]["id"] = "other"
    elif change == "resource":
        body["resource"]["id"] = "other"
    elif change == "action":
        body["action"]["name"] = "other"
    elif change == "amount":
        body["action"]["properties"]["amount_minor"] = True
    elif change == "parameter":
        body["action"]["properties"]["parameters"] = {"beneficiary": "other"}
    elif change == "digest":
        body["context"]["adae"]["action_digest"] = "0" * 64
    else:
        del body["context"]["adae"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://pdp.example") as client:
        result = await client.post("/access/v1/evaluation", json=body, headers={"Authorization": "Bearer valid"})
    assert result.status_code == 200 and result.json() == {"decision": False}
    assert demo.ledger.attempts == {}


@pytest.mark.asyncio
async def test_authentication_validation_and_errors(setup):
    _demo, body, app = setup
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://pdp.example") as client:
        unauthorized = await client.post("/access/v1/evaluation", json=body)
        assert unauthorized.status_code == 401 and unauthorized.headers["www-authenticate"] == "Bearer"
        headers = {"Authorization": "Bearer valid", "X-Request-ID": "xyz"}
        wrong_method = await client.get("/access/v1/evaluation", headers=headers)
        assert wrong_method.status_code == 405 and wrong_method.headers["allow"] == "POST"
        assert wrong_method.headers["x-request-id"] == "xyz"
        invalid = await client.post("/access/v1/evaluation", content=b"{", headers={
            **headers, "Content-Type": "application/json",
        })
        assert invalid.status_code == 400 and invalid.headers["x-request-id"] == "xyz"
        assert (await client.post("/access/v1/evaluation", content=b"{}", headers=headers)).status_code == 415


@pytest.mark.asyncio
async def test_authenticated_principal_and_scope_are_required(setup):
    demo, body, _ = setup

    async def auth(_request):
        return AuthzenCaller(replace(demo.principal, scopes=frozenset()))

    app = create_authzen_app(gateway=demo.gateway, authenticate=auth)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://pdp.example") as client:
        response = await client.post("/access/v1/evaluation", json=body)
    assert response.json() == {"decision": False}
