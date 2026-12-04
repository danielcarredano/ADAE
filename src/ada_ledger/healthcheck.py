"""Container readiness probe for the local ADAE host listener."""

import http.client
import os
import socket
import ssl
import sys
from collections.abc import Mapping


class _LoopbackTLSConnection(http.client.HTTPSConnection):
    def __init__(self, server_name: str, port: int, context: ssl.SSLContext):
        super().__init__(server_name, port=port, timeout=3, context=context)
        self._tls_context = context

    def connect(self) -> None:
        # Use the certificate's DNS name for SNI and verification, but keep
        # the connection on loopback even if that name resolves elsewhere.
        with socket.create_connection(("127.0.0.1", self.port), timeout=self.timeout) as raw:
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)



def _check(environ: Mapping[str, str]) -> bool:
    port = int(environ.get("PORT", "8080"))
    if not 1 <= port <= 65535:
        raise ValueError("PORT out of range")
    mtls = environ.get("ADAE_REQUIRE_MTLS", "false").lower()
    if mtls in {"true", "1", "yes"}:
        cafile = environ["ADAE_HEALTH_CA_FILE"]
        context = ssl.create_default_context(cafile=cafile)
        context.load_cert_chain(environ["ADAE_HEALTH_CLIENT_CERT_FILE"], environ["ADAE_HEALTH_CLIENT_KEY_FILE"])
        name = environ.get("ADAE_MTLS_SERVER_NAME") or environ["ADAE_HEALTH_SERVER_NAME"]
        conn = _LoopbackTLSConnection(name, port, context)
    elif mtls in {"false", "0", "no"}:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    else:
        raise ValueError("invalid ADAE_REQUIRE_MTLS")
    try:
        conn.request("GET", "/health/ready")
        with conn.getresponse() as response:
            return response.status == 200
    finally:
        conn.close()


def main() -> int:
    try:
        ready = _check(os.environ)
    except (ValueError, OSError, KeyError, http.client.HTTPException):
        ready = False
    if not ready:
        print("ADAE readiness check failed; verify listener and probe configuration.", file=sys.stderr)
    return 0 if ready else 1


if __name__ == "__main__":
    sys.exit(main())
