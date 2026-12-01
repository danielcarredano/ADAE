# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import argparse
import asyncio
import importlib
import inspect
import json
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.resources import files
from typing import Any, Mapping, Protocol

import jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .interop import InteropCredentialError, verify_jwt_svid


class ConformanceTarget(Protocol):
    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any] | Any:
        """Evaluate one isolated, side-effect-free conformance probe."""


@dataclass(frozen=True)
class Probe:
    case_id: str
    title: str
    category: str
    severity: str
    expected: str
    requirement: str
    request: Mapping[str, Any]


def _b64url(value: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _public_jwk(key: rsa.RSAPrivateKey, *, kid: str) -> dict[str, Any]:
    numbers = key.public_key().public_numbers()

    def integer(value: int) -> str:
        return _b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

    return {
        "kty": "RSA",
        "use": "jwt-svid",
        "kid": kid,
        "alg": "RS256",
        "key_ops": ["verify"],
        "n": integer(numbers.n),
        "e": integer(numbers.e),
    }


def _raw_signed_token(
    key: rsa.RSAPrivateKey, header: Mapping[str, Any], payload_json: str
) -> str:
    import json as json_module

    header_segment = _b64url(
        json_module.dumps(dict(header), separators=(",", ":"), ensure_ascii=True).encode()
    )
    payload_segment = _b64url(payload_json.encode("utf-8"))
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header_segment}.{payload_segment}.{_b64url(signature)}"


def build_spiffe_jwt_svid_probes() -> list[Probe]:
    """Build fresh, isolated JWT-SVID attack/control probes with an ephemeral key."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    second_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    kid = "adae-conformance-rs256-1"
    trust_domain = "conformance.example"
    spiffe_id = "spiffe://conformance.example/ns/test/sa/agent"
    audience = "adae://conformance/test-verifier"
    now = datetime.now(UTC).replace(microsecond=0)
    jwk = _public_jwk(key, kid=kid)
    trusted_bundle = {"keys": [jwk]}

    def token(
        claims: Mapping[str, Any] | None = None,
        *,
        signing_key: rsa.RSAPrivateKey = key,
        header: Mapping[str, Any] | None = None,
    ) -> str:
        base = {
            "sub": spiffe_id,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=2)).timestamp()),
            "jti": "adae-conformance-token",
        }
        if claims is not None:
            base = dict(claims)
        headers = {"kid": kid, "typ": "JWT"}
        if header:
            headers.update(header)
        return jwt.encode(base, signing_key, algorithm="RS256", headers=headers)

    specs = json.loads(
        files("ada_ledger").joinpath("_conformance_spiffe_jwt_svid_v1.json").read_text(
            encoding="utf-8"
        )
    )["cases"]

    def make_input(mutation: str) -> dict[str, Any]:
        claims = {
            "sub": spiffe_id,
            "aud": audience,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=2)).timestamp()),
            "jti": "adae-conformance-token",
        }
        bundle: dict[str, Any] = {"keys": [dict(jwk)]}
        header: dict[str, Any] = {}
        selected_key = key

        if mutation == "valid":
            pass
        elif mutation == "multi_audience_contains_service":
            claims["aud"] = [audience, "adae://other-service"]
        elif mutation == "wrong_audience":
            claims["aud"] = "adae://unrelated-service"
        elif mutation == "wrong_trust_domain":
            claims["sub"] = "spiffe://attacker.example/ns/test/sa/agent"
        elif mutation == "expired":
            claims["exp"] = int((now - timedelta(minutes=2)).timestamp())
        elif mutation == "future_nbf":
            claims["nbf"] = int((now + timedelta(minutes=2)).timestamp())
        elif mutation == "future_iat":
            claims["iat"] = int((now + timedelta(minutes=2)).timestamp())
        elif mutation == "missing_subject":
            del claims["sub"]
        elif mutation == "missing_audience":
            del claims["aud"]
        elif mutation == "missing_expiration":
            del claims["exp"]
        elif mutation == "bad_signature":
            selected_key = second_key
        elif mutation == "unknown_kid":
            header["kid"] = "not-in-trust-bundle"
        elif mutation == "wrong_key_use":
            bundle["keys"][0]["use"] = "x509-svid"
        elif mutation == "ambiguous_kid":
            other = _public_jwk(second_key, kid=kid)
            bundle["keys"].append(other)
        elif mutation == "private_key_in_bundle":
            private_numbers = key.private_numbers()
            bundle["keys"][0]["d"] = _b64url(
                private_numbers.d.to_bytes((private_numbers.d.bit_length() + 7) // 8, "big")
            )
        elif mutation == "untrusted_jose_header":
            header["x5u"] = "https://untrusted.invalid/jwks"
        elif mutation == "unsupported_algorithm":
            import json as json_module
            header_segment = _b64url(
                json_module.dumps({"alg": "none", "kid": kid}).encode("utf-8")
            )
            payload_segment = _b64url(
                json_module.dumps(claims, separators=(",", ":")).encode("utf-8")
            )
            return {
                "token": f"{header_segment}.{payload_segment}.{_b64url(b'fake-signature')}",
                "trust_domain": trust_domain,
                "bundle": bundle,
                "audience": audience,
            }
        elif mutation == "malformed_compact_token":
            return {
                "token": "not-a-compact-jwt",
                "trust_domain": trust_domain,
                "bundle": bundle,
                "audience": audience,
            }
        elif mutation == "noncanonical_base64url":
            valid = token()
            parts = valid.split(".")
            parts[0] += "="
            return {
                "token": ".".join(parts),
                "trust_domain": trust_domain,
                "bundle": bundle,
                "audience": audience,
            }
        elif mutation == "duplicate_json_claim":
            payload_json = (
                '{"sub":"spiffe://conformance.example/ns/test/sa/agent",'
                '"sub":"spiffe://attacker.example/ns/test/sa/agent",'
                f'"aud":"{audience}","iat":{int(now.timestamp())},'
                f'"exp":{int((now + timedelta(minutes=2)).timestamp())}}}'
            )
            duplicated = _raw_signed_token(
                key, {"alg": "RS256", "kid": kid, "typ": "JWT"}, payload_json
            )
            return {
                "token": duplicated,
                "trust_domain": trust_domain,
                "bundle": bundle,
                "audience": audience,
            }
        elif mutation == "invalid_spiffe_subject":
            claims["sub"] = "spiffe://conformance.example/ns/%2f../admin"
        elif mutation == "oversized_token":
            claims["padding"] = "A" * 17_000
        else:
            raise ValueError(f"unknown conformance mutation: {mutation}")

        return {
            "token": token(claims, signing_key=selected_key, header=header),
            "trust_domain": trust_domain,
            "bundle": bundle,
            "audience": audience,
        }

    probes: list[Probe] = []
    for spec in specs:
        mutation = spec["mutation"]
        request = {
            "protocol": "adae-conformance/1",
            "case_id": spec["id"],
            "operation": "verify_jwt_svid",
            "input": make_input(mutation),
        }
        probes.append(
            Probe(
                case_id=spec["id"],
                title=spec["title"],
                category=spec["category"],
                severity=spec["severity"],
                expected=spec["expected_decision"],
                requirement=spec["requirement"],
                request=request,
            )
        )
    return probes


class ReferenceSpiffeTarget:
    """ADAE's local reference target; no network calls or external side effects."""

    name = "ADAE local SPIFFE JWT-SVID verifier"

    def evaluate(self, request: Mapping[str, Any]) -> Mapping[str, Any]:
        if request.get("operation") != "verify_jwt_svid":
            return {"decision": "error", "reason_code": "unsupported_operation"}
        values = request.get("input")
        if not isinstance(values, Mapping):
            return {"decision": "error", "reason_code": "invalid_probe"}
        try:
            result = verify_jwt_svid(
                values.get("token"),
                trust_domain=values.get("trust_domain"),
                bundle=values.get("bundle"),
                audience=values.get("audience"),
            )
        except (InteropCredentialError, TypeError, ValueError):
            return {"decision": "reject", "reason_code": "credential_rejected"}
        return {
            "decision": "accept",
            "identity": result.spiffe_id.value,
            "audience": list(result.audience),
        }


def reference_target() -> ReferenceSpiffeTarget:
    return ReferenceSpiffeTarget()


def load_target(entrypoint: str) -> ConformanceTarget:
    """Load a target factory in module:function form."""
    if ":" not in entrypoint:
        raise ValueError("target must use module:function syntax")
    module_name, attribute = entrypoint.split(":", 1)
    factory = getattr(importlib.import_module(module_name), attribute)
    target = factory() if callable(factory) and not hasattr(factory, "evaluate") else factory
    if not callable(getattr(target, "evaluate", None)):
        raise TypeError("target must provide evaluate(request)")
    return target


async def run_conformance_suite(
    target: ConformanceTarget, probes: list[Probe] | None = None
) -> dict[str, Any]:
    selected = probes if probes is not None else build_spiffe_jwt_svid_probes()
    started = datetime.now(UTC)
    monotonic_start = time.monotonic()
    results: list[dict[str, Any]] = []

    for probe in selected:
        try:
            response = target.evaluate(probe.request)
            if inspect.isawaitable(response):
                response = await response
            if not isinstance(response, Mapping):
                raise TypeError("target response must be a mapping")
            actual = response.get("decision")
            if actual not in {"accept", "reject"}:
                raise ValueError("target decision must be accept or reject")
            outcome = "PASS" if actual == probe.expected else "FAIL"
            reason_code = response.get("reason_code")
            if reason_code is not None and not isinstance(reason_code, str):
                reason_code = "invalid_reason_code"
            error = None
        except Exception as exc:
            actual = "error"
            outcome = "ERROR"
            reason_code = None
            error = type(exc).__name__

        results.append(
            {
                "id": probe.case_id,
                "title": probe.title,
                "category": probe.category,
                "severity": probe.severity,
                "requirement": probe.requirement,
                "expected": probe.expected,
                "actual": actual,
                "outcome": outcome,
                "reason_code": reason_code,
                "error_type": error,
            }
        )

    counts = {
        label.lower(): sum(1 for result in results if result["outcome"] == label)
        for label in ("PASS", "FAIL", "ERROR")
    }
    finished = datetime.now(UTC)
    target_name = getattr(target, "name", target.__class__.__name__)
    return {
        "report_version": "1.0",
        "suite_id": "adae.spiffe-jwt-svid.v1",
        "target": str(target_name),
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "duration_ms": round((time.monotonic() - monotonic_start) * 1000, 3),
        "summary": {**counts, "total": len(results)},
        "results": results,
    }


def junit_xml(report: Mapping[str, Any]) -> str:
    results = report["results"]
    summary = report["summary"]
    root = ET.Element(
        "testsuite",
        {
            "name": str(report["suite_id"]),
            "tests": str(summary["total"]),
            "failures": str(summary["fail"]),
            "errors": str(summary["error"]),
            "time": f'{float(report["duration_ms"]) / 1000:.3f}',
        },
    )
    for result in results:
        case = ET.SubElement(
            root,
            "testcase",
            {
                "classname": str(result["category"]),
                "name": str(result["id"]),
            },
        )
        if result["outcome"] == "FAIL":
            child = ET.SubElement(case, "failure", {"type": "unexpected_decision"})
            child.text = f'expected={result["expected"]}; actual={result["actual"]}'
        elif result["outcome"] == "ERROR":
            child = ET.SubElement(case, "error", {"type": str(result["error_type"])})
            child.text = "target invocation failed; probe material omitted"
    return ET.tostring(root, encoding="unicode")


def _write(path: str, value: str) -> None:
    from pathlib import Path
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(value, encoding="utf-8")


async def _run_cli(args: argparse.Namespace) -> int:
    target = load_target(args.target)
    report = await run_conformance_suite(target)
    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        _write(args.json_out, rendered + "\n")
    if args.junit_out:
        _write(args.junit_out, junit_xml(report))
    print(
        f'{report["suite_id"]}: {report["summary"]["pass"]}/'
        f'{report["summary"]["total"]} passed; '
        f'{report["summary"]["fail"]} failed; {report["summary"]["error"]} errors'
    )
    if args.verbose:
        for result in report["results"]:
            print(
                f'{result["outcome"]:5} {result["id"]:18} '
                f'{result["expected"]:6} -> {result["actual"]}'
            )
    if report["summary"]["error"]:
        return 2
    return 1 if report["summary"]["fail"] else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="adae-conformance",
        description="Run ADAE's open adversarial SPIFFE JWT-SVID conformance suite.",
    )
    parser.add_argument(
        "--target",
        default="ada_ledger.conformance:reference_target",
        help="target adapter factory in module:function form",
    )
    parser.add_argument("--json-out", help="write a redacted JSON report")
    parser.add_argument("--junit-out", help="write a JUnit XML report")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    try:
        return asyncio.run(_run_cli(args))
    except Exception as exc:
        print(f"conformance harness error: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
