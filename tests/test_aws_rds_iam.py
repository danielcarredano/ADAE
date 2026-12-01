from __future__ import annotations

import pytest

from ada_ledger.aws_rds import RdsIamConfigurationError, RdsIamDatabasePasswordProvider


class FakeRdsClient:
    def __init__(self):
        self.calls = []

    def generate_db_auth_token(self, **kwargs):
        self.calls.append(kwargs)
        return f"signed-rds-token-{len(self.calls)}"


@pytest.mark.asyncio
async def test_rds_iam_provider_generates_a_new_token_for_each_pool_connection():
    client = FakeRdsClient()
    provider = RdsIamDatabasePasswordProvider.from_database_url(
        "postgresql://adae_runtime@adae.cluster-abc123.us-west-2.rds.amazonaws.com:5432/adae?sslmode=verify-full",
        region="us-west-2",
        rds_client=client,
    )
    first = await provider()
    second = await provider()
    assert first == "signed-rds-token-1"
    assert second == "signed-rds-token-2"
    assert client.calls == [
        {
            "DBHostname": "adae.cluster-abc123.us-west-2.rds.amazonaws.com",
            "Port": 5432,
            "DBUsername": "adae_runtime",
            "Region": "us-west-2",
        },
        {
            "DBHostname": "adae.cluster-abc123.us-west-2.rds.amazonaws.com",
            "Port": 5432,
            "DBUsername": "adae_runtime",
            "Region": "us-west-2",
        },
    ]


def test_rds_iam_provider_rejects_custom_dns_and_embedded_passwords():
    client = FakeRdsClient()
    with pytest.raises(RdsIamConfigurationError, match="actual AWS RDS endpoint"):
        RdsIamDatabasePasswordProvider.from_database_url(
            "postgresql://adae_runtime@db.example.net:5432/adae?sslmode=verify-full", region="us-west-2", rds_client=client,
        )
    with pytest.raises(RdsIamConfigurationError, match="remove the static password"):
        RdsIamDatabasePasswordProvider.from_database_url(
            "postgresql://adae_runtime:secret@adae.abc.us-west-2.rds.amazonaws.com/adae?sslmode=verify-full",
            region="us-west-2", rds_client=client,
        )
    with pytest.raises(RdsIamConfigurationError, match="sslmode=verify-full"):
        RdsIamDatabasePasswordProvider.from_database_url(
            "postgresql://adae_runtime@adae.abc.us-west-2.rds.amazonaws.com/adae",
            region="us-west-2", rds_client=client,
        )
