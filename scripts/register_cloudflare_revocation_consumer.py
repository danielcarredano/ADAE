#!/usr/bin/env python3
"""Explicitly register a Cloudflare trust Worker public key in ADAE's ledger.

This operator tool requires a tenant-admin approval reference and an explicit
confirmation flag. It accepts only a public Ed25519 JWK; never pass a private
key file. It performs no schema migration.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from ada_ledger.canonical_json import parse_json_strict
from ada_ledger.postgres import PostgresLedger


def read_public_jwk(path: Path, expected_key_id: str) -> dict:
    raw = path.read_bytes()
    if not 1 <= len(raw) <= 16 * 1024:
        raise ValueError("public JWK file is empty or exceeds the 16 KiB limit")
    value = parse_json_strict(raw)
    if not isinstance(value, dict):
        raise TypeError("public JWK document must be an object")
    if (
        value.get("kty") != "OKP"
        or value.get("crv") != "Ed25519"
        or value.get("alg") != "EdDSA"
        or value.get("kid") != expected_key_id
        or "d" in value
    ):
        raise ValueError("JWK must be public-only Ed25519, EdDSA, and match --key-id")
    return value


async def register(args: argparse.Namespace, database_url: str, public_jwk: dict) -> str:
    ledger = PostgresLedger(database_url, min_size=1, max_size=2)
    await ledger.open()
    try:
        return await ledger.register_revocation_consumer(
            tenant_id=args.tenant_id,
            consumer_id=args.consumer_id,
            display_name=args.display_name,
            key_id=args.key_id,
            public_jwk=public_jwk,
        )
    finally:
        await ledger.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--consumer-id", required=True)
    parser.add_argument("--display-name", default="ADAE Cloudflare Trust Coordinator")
    parser.add_argument("--key-id", required=True)
    parser.add_argument("--public-jwk", required=True, type=Path)
    parser.add_argument("--approval-reference", required=True)
    parser.add_argument("--confirm-tenant-admin-approval", action="store_true")
    args = parser.parse_args()
    if not args.confirm_tenant_admin_approval:
        parser.error("registration requires --confirm-tenant-admin-approval after approval is recorded out of band")
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", args.tenant_id):
        parser.error("--tenant-id must be a UUID")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", args.consumer_id):
        parser.error("--consumer-id is invalid")
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", args.key_id):
        parser.error("--key-id is invalid")
    if not args.approval_reference.strip() or len(args.approval_reference) > 256:
        parser.error("--approval-reference must be 1..256 characters")
    database_url = os.environ.get("ADAE_DATABASE_URL")
    if not database_url:
        parser.error("ADAE_DATABASE_URL must be set in the operator environment")
    parsed = urlsplit(database_url)
    sslmode = parse_qs(parsed.query).get("sslmode", [""])[0].lower()
    if sslmode not in {"require", "verify-ca", "verify-full"}:
        parser.error("ADAE_DATABASE_URL must use sslmode=require, verify-ca, or verify-full")
    try:
        public_jwk = read_public_jwk(args.public_jwk, args.key_id)
        registration_id = asyncio.run(register(args, database_url, public_jwk))
    except Exception as exc:  # noqa: BLE001 - sanitize all DB/provider errors at the CLI boundary
        print(f"Consumer registration failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps({
        "registered": True,
        "registration_id": registration_id,
        "tenant_id": args.tenant_id,
        "consumer_id": args.consumer_id,
        "key_id": args.key_id,
        "approval_reference": args.approval_reference,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
