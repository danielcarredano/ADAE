"""``adae-witness``: an independent tlog-witness process with its own key.

Implements the C2SP ``tlog-witness`` ``add-checkpoint`` interaction:

    POST /add-checkpoint
    old <size>\\n
    <base64 consistency hash>\\n ...   (from <size> to the new checkpoint)
    \\n
    <signed checkpoint note>

The witness verifies the log's signature with the configured log verifier key,
checks that the checkpoint is consistent with the last tree it cosigned for
that origin, durably records the new size/root **before** answering, and
returns a ``cosignature/v1`` signature line. ``409 Conflict`` returns its
current size when ``old`` does not match; a proof failure is ``422``; an
unknown origin ``404``; a bad log signature ``403``.

The witness never talks to the log database and never shares keys with the
log operator; a split view (two different trees for one origin) can therefore
not obtain cosignatures from an honest witness for both branches.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import tempfile
import threading
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .signing import LocalEd25519Signer
from .tlog import NoteVerifier, TlogError, cosignature_line, parse_note, verifier_for
from .transparency import verify_consistency_proof


class Witness:
    def __init__(self, *, signer, name: str, log_verifiers: Mapping[str, NoteVerifier], state_path: str | Path):
        self.signer = signer
        self.name = name
        self.verifier = verifier_for(signer, name, cosignature=True)
        for origin, item in log_verifiers.items():
            if item.public_key == self.verifier.public_key:
                raise TlogError(f"witness key must differ from the log key for {origin}")
        self.log_verifiers = dict(log_verifiers)
        self.state_path = Path(state_path)
        self._lock = threading.Lock()
        self.state: dict[str, dict[str, object]] = (
            json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        )

    def _persist(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.state_path.parent, prefix=".witness-state-")
        with os.fdopen(fd, "w") as handle:
            json.dump(self.state, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self.state_path)

    def add_checkpoint(self, request: str) -> tuple[int, str]:
        try:
            head, _, note = request.partition("\n\n")
            lines = head.split("\n")
            if not lines[0].startswith("old "):
                return 400, "request must start with 'old <size>'\n"
            old_size = int(lines[0][4:])
            proof = [base64.b64decode(item, validate=True).hex() for item in lines[1:] if item]
            checkpoint = parse_note(note)
        except (ValueError, TlogError) as exc:
            return 400, f"malformed request: {exc}\n"
        log_verifier = self.log_verifiers.get(checkpoint.origin)
        if log_verifier is None:
            return 404, "unknown log origin\n"
        from .tlog import _verify

        log_signed = any(
            name == log_verifier.name and blob[:4] == log_verifier.key_hash
            and _verify(log_verifier.public_key, blob[4:], checkpoint.body.encode())
            for name, blob in checkpoint.signatures
        )
        if not log_signed:
            return 403, "checkpoint is not signed by the configured log key\n"
        with self._lock:
            current = self.state.get(checkpoint.origin, {"size": 0, "root": None})
            if old_size != current["size"]:
                return 409, f"{current['size']}\n"
            if checkpoint.tree_size < old_size:
                return 400, "checkpoint is older than the witnessed tree\n"
            if old_size == 0:
                if proof:
                    return 422, "no proof expected from an empty tree\n"
            elif not verify_consistency_proof(
                old_size=old_size, new_size=checkpoint.tree_size, old_root_hash=str(current["root"]),
                new_root_hash=checkpoint.root_hash, proof=proof,
            ):
                return 422, "consistency proof failed (possible split view)\n"
            self.state[checkpoint.origin] = {"size": checkpoint.tree_size, "root": checkpoint.root_hash}
            self._persist()
        return 200, cosignature_line(checkpoint.body, self.signer, self.name)


def build_add_checkpoint_request(old_size: int, proof_hex: list[str], note: str) -> str:
    proof_lines = "".join(base64.b64encode(bytes.fromhex(item)).decode() + "\n" for item in proof_hex)
    return f"old {old_size}\n{proof_lines}\n{note}"


def make_handler(witness: Witness):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/add-checkpoint":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1 << 20:
                self.send_response(413)
                self.end_headers()
                return
            status, body = witness.add_checkpoint(self.rfile.read(length).decode("utf-8"))
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/x.tlog.size" if status == 409 else "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            body = (self.server.witness_vkey + "\n").encode()  # type: ignore[attr-defined]
            self.send_response(200 if self.path == "/vkey" else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            return

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adae-witness", description="Independent ADAE transparency-log witness")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="generate a witness key; prints the cosignature verifier key")
    keygen.add_argument("--name", required=True)
    keygen.add_argument("--out", required=True, type=Path)
    serve = sub.add_parser("serve", help="serve POST /add-checkpoint")
    serve.add_argument("--name", required=True)
    serve.add_argument("--key", required=True, type=Path)
    serve.add_argument("--state", required=True, type=Path)
    serve.add_argument("--log", action="append", required=True, metavar="ORIGIN=VKEY",
                       help="trusted log origin and its signed-note verifier key (repeatable)")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=7380)
    serve.add_argument("--port-file", type=Path)
    vkey = sub.add_parser("vkey", help="print the cosignature verifier key for a key file")
    vkey.add_argument("--name", required=True)
    vkey.add_argument("--key", required=True, type=Path)
    args = parser.parse_args(argv)
    if args.command == "keygen":
        signer = LocalEd25519Signer.generate(args.name)
        args.out.write_text(signer.seed_b64() + "\n")
        os.chmod(args.out, 0o600)
        print(verifier_for(signer, args.name, cosignature=True).vkey())
        return 0
    signer = LocalEd25519Signer.from_seed_file(args.key, args.name)
    if args.command == "vkey":
        print(verifier_for(signer, args.name, cosignature=True).vkey())
        return 0
    logs = {}
    for item in args.log:
        origin, _, key = item.partition("=")
        logs[origin] = NoteVerifier.parse(key)
    witness = Witness(signer=signer, name=args.name, log_verifiers=logs, state_path=args.state)
    server = ThreadingHTTPServer((args.host, args.port), make_handler(witness))
    server.witness_vkey = witness.verifier.vkey()  # type: ignore[attr-defined]
    if args.port_file:
        args.port_file.write_text(str(server.server_address[1]))
    print(f"adae-witness {args.name} listening on {args.host}:{server.server_address[1]}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover
        pass
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())


class HttpWitnessClient:
    """Client for a remote ``adae-witness`` (or any C2SP tlog-witness) endpoint."""

    def __init__(self, url: str, *, timeout: float = 10.0) -> None:
        self.url = url.rstrip("/") + "/add-checkpoint"
        self.timeout = timeout

    def _post(self, request: str) -> tuple[int, str]:
        import urllib.error
        import urllib.request

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(self.url, data=request.encode(), method="POST",
                                     headers={"Content-Type": "text/plain"})
        try:
            with opener.open(req, timeout=self.timeout) as response:
                return response.status, response.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    async def add_checkpoint(self, request: str) -> tuple[int, str]:
        import asyncio

        return await asyncio.to_thread(self._post, request)
