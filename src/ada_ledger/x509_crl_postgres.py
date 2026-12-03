from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from .x509_crl import _MAX_CRL_NUMBER, X509CrlValidationError

_HEX_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_UPDATES = 128


class PostgresX509CrlStateStore:
    """Cross-host CRL high-water store backed by PostgreSQL transactions.

    The companion migration installs narrowly scoped SECURITY DEFINER
    functions. Runtime roles receive EXECUTE on those functions, not direct
    access to the private state table. PostgreSQL row locks serialize updates
    across processes and hosts. The database must use TLS in production.

    This protects against application-instance restarts and concurrent
    application writers. It does not protect against a privileged database
    administrator restoring an older database snapshot or rewriting the
    function/table; deployments with that threat model need an independent
    monotonic authority outside the database's restore boundary.
    """

    def __init__(
        self,
        conninfo: str,
        *,
        connection_factory: Callable[..., Any] | None = None,
        require_tls: bool = True,
        connect_timeout: int = 5,
    ) -> None:
        if not isinstance(conninfo, str) or not conninfo.strip():
            raise ValueError("PostgreSQL connection information is required")
        if not isinstance(require_tls, bool):
            raise TypeError("require_tls must be a boolean")
        if (
            not isinstance(connect_timeout, int)
            or isinstance(connect_timeout, bool)
            or not 1 <= connect_timeout <= 30
        ):
            raise ValueError("connect_timeout must be between 1 and 30 seconds")
        try:
            from psycopg.conninfo import conninfo_to_dict
        except ImportError as exc:  # pragma: no cover - project dependency
            raise RuntimeError(
                "Install psycopg to use the PostgreSQL CRL state backend"
            ) from exc
        if require_tls:
            try:
                connection_options = conninfo_to_dict(conninfo)
            except Exception as exc:
                raise ValueError("invalid PostgreSQL connection information") from exc
            if connection_options.get("sslmode", "prefer") != "verify-full":
                raise ValueError(
                    "the shared CRL state database requires sslmode=verify-full"
                )
        if connection_factory is None:
            try:
                import psycopg
            except ImportError as exc:  # pragma: no cover - project dependency
                raise RuntimeError(
                    "Install psycopg to use the PostgreSQL CRL state backend"
                ) from exc
            connection_factory = psycopg.connect
        self._conninfo = conninfo
        self._connection_factory = connection_factory
        self.require_tls = require_tls
        self.connect_timeout = connect_timeout

    def _connect(self):
        try:
            connection = self._connection_factory(
                self._conninfo,
                connect_timeout=self.connect_timeout,
                autocommit=False,
            )
        except Exception as exc:
            raise X509CrlValidationError(
                "shared PostgreSQL CRL state database is unavailable"
            ) from exc
        return connection

    def _validate_tls(self, connection: Any) -> None:
        if not self.require_tls:
            return
        info = getattr(connection, "info", None)
        if info is None or getattr(info, "ssl_in_use", False) is not True:
            raise X509CrlValidationError(
                "shared PostgreSQL CRL state connection is not protected by TLS"
            )

    @staticmethod
    def _decode_rows(rows: Any) -> dict[str, tuple[int, str]]:
        state: dict[str, tuple[int, str]] = {}
        for row in rows:
            if not isinstance(row, (tuple, list)) or len(row) != 3:
                raise X509CrlValidationError(
                    "shared PostgreSQL CRL state returned a malformed record"
                )
            issuer_identity_digest, raw_number, crl_fingerprint = row
            if (
                not isinstance(issuer_identity_digest, str)
                or not _HEX_SHA256.fullmatch(issuer_identity_digest)
                or not isinstance(crl_fingerprint, str)
                or not _HEX_SHA256.fullmatch(crl_fingerprint)
            ):
                raise X509CrlValidationError(
                    "shared PostgreSQL CRL state contains an invalid fingerprint"
                )
            try:
                number = int(raw_number)
            except (TypeError, ValueError) as exc:
                raise X509CrlValidationError(
                    "shared PostgreSQL CRL state contains an invalid CRL number"
                ) from exc
            if (
                isinstance(raw_number, bool)
                or number < 0
                or number >= _MAX_CRL_NUMBER
                or (isinstance(raw_number, str) and not re.fullmatch(r"0|[1-9][0-9]*", raw_number))
            ):
                raise X509CrlValidationError(
                    "shared PostgreSQL CRL state contains an out-of-range CRL number"
                )
            if issuer_identity_digest in state:
                raise X509CrlValidationError(
                    "shared PostgreSQL CRL state contains duplicate issuer rows"
                )
            state[issuer_identity_digest] = (number, crl_fingerprint)
        return state

    def load(self) -> dict[str, tuple[int, str]]:
        try:
            with self._connect() as connection:
                self._validate_tls(connection)
                cursor = connection.execute(
                    """
                    SELECT issuer_identity_digest, crl_number::text, crl_fingerprint
                    FROM public.adae_x509_crl_state_load_v1()
                    ORDER BY issuer_identity_digest
                    """
                )
                rows = cursor.fetchall()
            return self._decode_rows(rows)
        except X509CrlValidationError:
            raise
        except Exception as exc:
            raise X509CrlValidationError(
                "failed to read shared PostgreSQL CRL high-water state; "
                "verify the migration and runtime EXECUTE grants"
            ) from exc

    def update_monotonic(
        self, updates: Mapping[str, tuple[int, str]]
    ) -> dict[str, tuple[int, str]]:
        if not isinstance(updates, Mapping) or len(updates) > _MAX_UPDATES:
            raise X509CrlValidationError("invalid or oversized PostgreSQL CRL state update")
        normalized: list[dict[str, Any]] = []
        for issuer_identity_digest, candidate in sorted(updates.items()):
            if (
                not isinstance(issuer_identity_digest, str)
                or not _HEX_SHA256.fullmatch(issuer_identity_digest)
                or not isinstance(candidate, tuple)
                or len(candidate) != 2
            ):
                raise X509CrlValidationError("invalid PostgreSQL CRL state update")
            number, crl_fingerprint = candidate
            if (
                not isinstance(number, int)
                or isinstance(number, bool)
                or not 0 <= number < _MAX_CRL_NUMBER
                or not isinstance(crl_fingerprint, str)
                or not _HEX_SHA256.fullmatch(crl_fingerprint)
            ):
                raise X509CrlValidationError("invalid PostgreSQL CRL high-water update")
            normalized.append(
                {
                    "issuer_identity_digest": issuer_identity_digest,
                    "crl_number": number,
                    "crl_fingerprint": crl_fingerprint,
                }
            )

        if not normalized:
            return self.load()

        encoded = json.dumps(
            normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        try:
            with self._connect() as connection:
                self._validate_tls(connection)
                cursor = connection.execute(
                    "SELECT issuer_identity_digest, crl_number::text, crl_fingerprint "
                    "FROM public.adae_x509_crl_state_update_v1(%s::jsonb) "
                    "ORDER BY issuer_identity_digest",
                    (encoded,),
                )
                rows = cursor.fetchall()
            return self._decode_rows(rows)
        except X509CrlValidationError:
            raise
        except Exception as exc:
            message = str(exc).lower()
            if "rollback" in message:
                reason = "CRLNumber rollback detected in shared PostgreSQL state"
            elif "equivocation" in message:
                reason = "CRL equivocation detected in shared PostgreSQL state"
            else:
                reason = (
                    "failed to atomically update shared PostgreSQL CRL state; "
                    "verify the migration and runtime EXECUTE grants"
                )
            raise X509CrlValidationError(reason) from exc
