from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit


class RdsIamConfigurationError(ValueError):
    """Invalid host configuration for AWS RDS IAM database authentication."""


class RdsIamDatabasePasswordProvider:
    """Mint an AWS RDS IAM auth token each time the PostgreSQL pool opens a connection.

    The AWS SDK uses the host's normal credential provider chain (for example an
    ECS task role, EKS workload identity/IRSA, or EC2 instance profile). No AWS
    access key or database password is stored in this object.
    """

    def __init__(
        self,
        *,
        hostname: str,
        port: int,
        username: str,
        region: str,
        rds_client: Any | None = None,
    ) -> None:
        if not isinstance(hostname, str) or not hostname or "/" in hostname:
            raise RdsIamConfigurationError("use the exact RDS endpoint hostname")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise RdsIamConfigurationError("database port must be between 1 and 65535")
        if not isinstance(username, str) or not username or len(username) > 128:
            raise RdsIamConfigurationError("RDS IAM database username is required")
        if not isinstance(region, str) or not region or len(region) > 64:
            raise RdsIamConfigurationError("AWS region is required")
        self.hostname = hostname
        self.port = port
        self.username = username
        self.region = region
        if rds_client is None:
            try:
                import boto3
            except ImportError as exc:  # pragma: no cover - exercised in aws-rds extra environments
                raise RuntimeError("Install ADAE with the [aws-rds] extra to use RDS IAM authentication") from exc
            rds_client = boto3.client("rds", region_name=region)
        self._rds_client = rds_client

    @classmethod
    def from_database_url(cls, database_url: str, *, region: str, rds_client: Any | None = None):
        parsed = urlsplit(database_url)
        if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname or not parsed.username:
            raise RdsIamConfigurationError("database URL must include an RDS hostname and IAM database username")
        if parsed.password is not None:
            raise RdsIamConfigurationError("remove the static password from the database URL when using RDS IAM")
        if parse_qs(parsed.query).get("sslmode") != ["verify-full"]:
            raise RdsIamConfigurationError("RDS IAM database URLs must require sslmode=verify-full")
        if not parsed.hostname.endswith((".rds.amazonaws.com", ".rds.amazonaws.com.cn")):
            raise RdsIamConfigurationError("RDS IAM token signing requires the actual AWS RDS endpoint hostname")
        try:
            port = parsed.port or 5432
        except ValueError as exc:
            raise RdsIamConfigurationError("database URL contains an invalid port") from exc
        return cls(
            hostname=parsed.hostname,
            port=port,
            username=unquote(parsed.username),
            region=region,
            rds_client=rds_client,
        )

    def _generate_token(self) -> str:
        token = self._rds_client.generate_db_auth_token(
            DBHostname=self.hostname,
            Port=self.port,
            DBUsername=self.username,
            Region=self.region,
        )
        if not isinstance(token, str) or not token:
            raise RuntimeError("AWS RDS returned an invalid database authentication token")
        return token

    async def __call__(self) -> str:
        """Generate a fresh, short-lived database password off the event loop."""
        return await asyncio.to_thread(self._generate_token)
