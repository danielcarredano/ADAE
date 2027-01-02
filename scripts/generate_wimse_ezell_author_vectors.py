# SPDX-License-Identifier: Apache-2.0
"""Generate interop vectors for three questions answered by the author of
draft-ezell-wimse-delegation-interop-profile-01 (correspondence 2026-12-22).

Run from the repository root:

    python scripts/generate_wimse_ezell_author_vectors.py

The output is deterministic. Keys come from fixed seeds and Ed25519
signatures are deterministic. ADAE results are recorded by running the ADAE
code paths named in each vector. tests/test_wimse_ezell_author_vectors.py
regenerates the files and runs ADAE again from each recorded input.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ada_ledger.argument_constraints import (
    ArgumentConstraintError,
    sign_argument_constraints,
    verify_argument_constraints_chain,
)
from ada_ledger.canonical_json import sha256_json
from ada_ledger.delegation import DelegationChainError, verify_delegation_chain
from ada_ledger.revocation_delivery import (
    RevocationFreshnessError,
    RevocationFreshnessStatus,
)
from conformance.keys import FIXED_NOW
from conformance.vectors import PRINCIPALS, SIGNERS, _delegation_input, chain

OUT_DIR = ROOT / "interop/vectors/wimse-ezell-01"
DRAFT = "draft-ezell-wimse-delegation-interop-profile-01"
DRAFT_URL = "https://www.ietf.org/archive/id/draft-ezell-wimse-delegation-interop-profile-01.txt"
CLARIFICATION = {
    "source": "Author correspondence 2026-12-22 (Theo Ezell). The -01 text is unchanged.",
    "status": "author clarified, pending -02",
}
NOW_ISO = datetime.fromtimestamp(FIXED_NOW, tz=UTC).isoformat()
SAME = {"same_as_draft_01": True}


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _expected(status: int | None, reason: str | None, outcome_class: str | None, basis: str, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "http_status": status,
        "reason_code": reason,
        "outcome_class": outcome_class,
        "basis": basis,
    }
    out.update(extra)
    return out


def _not_applicable(reason: str) -> dict[str, Any]:
    return {"applicable": False, "status": reason}


def _file(case_group: str, title: str, vectors: list[dict[str, Any]], notes: list[str]) -> dict[str, Any]:
    return {
        "suite_id": "adae.interop.wimse-ezell-01-author-questions.v1",
        "status": "informative",
        "created_for_test_only": True,
        "draft": {"name": DRAFT, "url": DRAFT_URL},
        "author_clarification": CLARIFICATION,
        "case_group": case_group,
        "title": title,
        "current_time": FIXED_NOW,
        "notes": notes,
        "vectors": vectors,
    }


# --------------------------------------------------------------------------
# (a) Status data: revocation_stale vs status_unknown
# --------------------------------------------------------------------------

MAX_STATUS_AGE = 300
CLOCK_SKEW = 30
STATUS_URI = "https://status.example.test/lists/1"
VALID_LST = _b64u(zlib.compress(bytes([0])))


def _status_list(iat: int | None, lst: str = VALID_LST) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "sub": STATUS_URI,
        "exp": FIXED_NOW + 3600,
        "status_list": {"bits": 1, "lst": lst},
    }
    if iat is not None:
        claims["iat"] = iat
    return dict(sorted(claims.items()))


def _wimse_status_input(status_list: dict[str, Any]) -> dict[str, Any]:
    return {
        "pep_config": {"max_status_age_secs": MAX_STATUS_AGE, "clock_skew_secs": CLOCK_SKEW},
        "token_status_claim": {"status_list": {"idx": 0, "uri": STATUS_URI}},
        "status_list_token_claims": status_list,
        "status_endpoint_reachable": True,
        "signature": "omitted: the status list is shown as a verified claim set",
    }


def _freshness_input(**changes: Any) -> dict[str, Any]:
    now = datetime.fromtimestamp(FIXED_NOW, tz=UTC)
    status = {
        "tenant_id": "tenant-1",
        "consumer_id": "consumer-a",
        "current_epoch": 7,
        "acknowledged_epoch": 7,
        "latest_event_digest": hashlib.sha256(b"head").hexdigest(),
        "checked_at": (now - timedelta(seconds=1)).isoformat(),
        "history_integrity_ok": True,
        "pending_epoch": None,
        "last_ack_received_at": (now - timedelta(seconds=1)).isoformat(),
    }
    status.update(changes)
    return {
        "code_path": "ada_ledger.revocation_delivery.RevocationFreshnessStatus.assert_fresh",
        "status": status,
        "max_cache_age_seconds": MAX_STATUS_AGE,
        "clock_skew_seconds": CLOCK_SKEW,
        "now": now.isoformat(),
    }


def run_freshness(adae_input: dict[str, Any]) -> dict[str, Any]:
    raw = adae_input["status"]
    status = RevocationFreshnessStatus(
        tenant_id=raw["tenant_id"],
        consumer_id=raw["consumer_id"],
        current_epoch=raw["current_epoch"],
        acknowledged_epoch=raw["acknowledged_epoch"],
        latest_event_digest=raw["latest_event_digest"],
        checked_at=datetime.fromisoformat(raw["checked_at"]),
        history_integrity_ok=raw["history_integrity_ok"],
        pending_epoch=raw["pending_epoch"],
        last_ack_received_at=(
            datetime.fromisoformat(raw["last_ack_received_at"]) if raw["last_ack_received_at"] else None
        ),
    )
    try:
        status.assert_fresh(
            max_cache_age_seconds=adae_input["max_cache_age_seconds"],
            clock_skew_seconds=adae_input["clock_skew_seconds"],
            now=datetime.fromisoformat(adae_input["now"]),
        )
    except RevocationFreshnessError as exc:
        return {"decision": "reject", "exception": "RevocationFreshnessError", "message": str(exc)}
    return {"decision": "accept"}


def _adae_freshness(analog: str, adae_input: dict[str, Any], note: str) -> dict[str, Any]:
    return {"applicable": True, "analog": analog, "input": adae_input, "result": run_freshness(adae_input), "note": note}


NO_CODE = (
    "ADAE raises one RevocationFreshnessError class for every freshness failure. "
    "It emits no reason code that separates revocation_stale from status_unknown."
)


def status_vectors() -> dict[str, Any]:
    now = datetime.fromtimestamp(FIXED_NOW, tz=UTC)
    stale = _expected(503, "revocation_stale", "availability", "Section 3.5 half-open interval and NEG-12a")
    unknown_clarified = _expected(503, "status_unknown", "availability", "Section 3.5 is normative. NEG-12a means stale only.")
    ambiguous_01 = _expected(
        503, None, "availability",
        "Section 3.5 gives status_unknown. NEG-12a lists stale or malformed list as revocation_stale.",
        candidate_reason_codes=["status_unknown", "revocation_stale"],
    )
    vectors = [
        {
            "id": "WEZ01-A-01",
            "title": "Stale status list: age 301 s against max_status_age 300 s",
            "wimse_input": _wimse_status_input(_status_list(FIXED_NOW - 301)),
            "draft_01_expected": stale,
            "author_clarified_02_expected": SAME,
            "adae": _adae_freshness(
                "checked_at 301 s before now with max_cache_age_seconds 300",
                _freshness_input(checked_at=(now - timedelta(seconds=301)).isoformat()),
                "Same class as FRESH-010. " + NO_CODE,
            ),
        },
        {
            "id": "WEZ01-A-02",
            "title": "Stale at the boundary: age equals max_status_age (300 s)",
            "wimse_input": _wimse_status_input(_status_list(FIXED_NOW - 300)),
            "draft_01_expected": stale,
            "author_clarified_02_expected": SAME,
            "adae": _adae_freshness(
                "checked_at exactly 300 s before now with max_cache_age_seconds 300",
                _freshness_input(checked_at=(now - timedelta(seconds=300)).isoformat()),
                "Known divergence. ADAE treats age == max as fresh (age > max rejects). The draft interval is half-open.",
            ),
        },
        {
            "id": "WEZ01-A-03",
            "title": "Malformed status list: lst is not base64url",
            "wimse_input": _wimse_status_input(_status_list(FIXED_NOW - 10, lst="%%not-base64url%%")),
            "draft_01_expected": ambiguous_01,
            "author_clarified_02_expected": unknown_clarified,
            "adae": _adae_freshness(
                "durable head digest is not a lowercase SHA-256 hex digest (FRESH-009 class)",
                _freshness_input(latest_event_digest="g" * 64),
                "Nearest ADAE malformed-status input. " + NO_CODE,
            ),
        },
        {
            "id": "WEZ01-A-04",
            "title": "Missing status data: status list has no iat",
            "wimse_input": _wimse_status_input(_status_list(None)),
            "draft_01_expected": _expected(503, "status_unknown", "availability", "Section 3.5 names missing iat. NEG-12a does not name missing data."),
            "author_clarified_02_expected": SAME,
            "adae": _adae_freshness(
                "durable head digest missing while the epoch is non-zero",
                _freshness_input(latest_event_digest=None),
                "ADAE checked_at is a required field of the status object and cannot be absent. The nearest missing-data input is a missing head digest. " + NO_CODE,
            ),
        },
        {
            "id": "WEZ01-A-05",
            "title": "Future-dated status list: iat 60 s ahead with clock skew 30 s",
            "wimse_input": _wimse_status_input(_status_list(FIXED_NOW + 60)),
            "draft_01_expected": _expected(503, "status_unknown", "availability", "Section 3.5 future iat beyond clock_skew_secs"),
            "author_clarified_02_expected": SAME,
            "adae": _adae_freshness(
                "checked_at 60 s after now with clock_skew_seconds 30 (FRESH-011 class)",
                _freshness_input(checked_at=(now + timedelta(seconds=60)).isoformat()),
                NO_CODE,
            ),
        },
    ]
    return _file(
        "a",
        "Status data: revocation_stale vs status_unknown",
        vectors,
        [
            "The WIMSE status list follows the Token Status List shape (status_list.bits and status_list.lst). Signatures are omitted. Each status list is shown as a verified claim set.",
            "ADAE has no status-list artifact. Its freshness input is a database-derived consumer watermark with a checked_at time. Each adae.input is the nearest ADAE analog and not the same artifact.",
            "Mapping used for the analog: status list iat to checked_at. max_status_age_secs to max_cache_age_seconds. clock_skew_secs to clock_skew_seconds.",
        ],
    )


# --------------------------------------------------------------------------
# (b) Child with an unrecognized constraint key
# --------------------------------------------------------------------------


def _detail(constraints: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"type": "agent_delegation", "scopes": ["payment:create"], "constraints": constraints}]


PARENT_CONSTRAINTS = {"max_amount": 100, "allowed_resources": ["account:123"]}


def _wimse_constraint_input(mode: str, child_extra: dict[str, Any], implemented: list[str]) -> dict[str, Any]:
    return {
        "pep_mode": mode,
        "pep_implemented_constraint_keys": implemented,
        "parent_authorization_details": _detail(PARENT_CONSTRAINTS),
        "child_authorization_details": _detail(PARENT_CONSTRAINTS | child_extra),
        "request": {"scope": "payment:create", "amount": 10, "resource": "account:123"},
        "signature": "omitted: only the authorization_details of each hop are shown",
    }


def _sidecar_chain(delegation_chain: list[dict], child_tools: dict[str, Any]) -> list[dict]:
    parent_tools = {"payment:create": {"amount_minor": {"constraint_type": "range", "min": 1, "max": 1000}}}
    sidecars: list[dict] = []
    for hop, envelope in enumerate(delegation_chain):
        payload = {
            "version": "adae-argument-constraints/1",
            "delegation_id": envelope["payload"]["id"],
            "delegation_digest": sha256_json(envelope),
            "parent_digest": sha256_json(sidecars[-1]) if sidecars else None,
            "hop": hop,
            "issuer": envelope["payload"]["issuer"],
            "issuer_key_id": envelope["payload"]["issuer_key_id"],
            "tools": parent_tools if hop == 0 else child_tools,
        }
        sidecars.append(sign_argument_constraints(payload, SIGNERS[PRINCIPALS[hop]]._private))
    return sidecars


def _argument_input(child_tools: dict[str, Any]) -> dict[str, Any]:
    delegation_chain = chain()
    return {
        "code_path": "ada_ledger.argument_constraints.verify_argument_constraints_chain",
        "delegation_chain": delegation_chain,
        "argument_constraints_chain": _sidecar_chain(delegation_chain, child_tools),
        "trusted_root_keys": {"org:acme-key": SIGNERS["org:acme"].public_jwk()},
        "tool_name": "payment:create",
        "arguments": {"amount_minor": 10},
    }


def run_argument_constraints(adae_input: dict[str, Any]) -> dict[str, Any]:
    try:
        verify_argument_constraints_chain(
            adae_input["delegation_chain"],
            adae_input["argument_constraints_chain"],
            trusted_root_keys=adae_input["trusted_root_keys"],
            tool_name=adae_input["tool_name"],
            arguments=adae_input["arguments"],
        )
    except ArgumentConstraintError as exc:
        return {"decision": "reject", "exception": "ArgumentConstraintError", "message": str(exc)}
    return {"decision": "accept"}


def _delegation_case_input(overrides: dict[int, dict[str, Any]]) -> dict[str, Any]:
    data = _delegation_input(chain(overrides))
    return {"code_path": "ada_ledger.delegation.verify_delegation_chain", **data, "now": FIXED_NOW}


def run_delegation(adae_input: dict[str, Any]) -> dict[str, Any]:
    try:
        verify_delegation_chain(
            adae_input["chain"],
            trusted_root_keys=adae_input["trusted_root_keys"],
            expected_root_issuer=adae_input["expected_root_issuer"],
            expected_audience=adae_input["audience"],
            required_action=adae_input["action"],
            required_resource=adae_input["resource"],
            now=datetime.fromtimestamp(adae_input["now"], tz=UTC),
        )
    except DelegationChainError as exc:
        return {"decision": "reject", "exception": "DelegationChainError", "message": str(exc)}
    return {"decision": "accept"}


RUNNERS = {
    "ada_ledger.revocation_delivery.RevocationFreshnessStatus.assert_fresh": run_freshness,
    "ada_ledger.argument_constraints.verify_argument_constraints_chain": run_argument_constraints,
    "ada_ledger.delegation.verify_delegation_chain": run_delegation,
}


def run_adae(adae_input: dict[str, Any]) -> dict[str, Any]:
    return RUNNERS[adae_input["code_path"]](copy.deepcopy(adae_input))


def _adae_case(analog: str, adae_input: dict[str, Any], note: str) -> dict[str, Any]:
    return {"analog": analog, "input": adae_input, "result": run_adae(adae_input), "note": note}


def constraint_vectors() -> dict[str, Any]:
    ambiguous_01 = _expected(
        None, None, "policy",
        "Section 2.2 gives 400 unsupported_constraint for an unrecognized constraint key. Section 3.2 gives 403 scope_widened for an unknown key in the child not authorized by the parent.",
        candidate=[{"http_status": 400, "reason_code": "unsupported_constraint"}, {"http_status": 403, "reason_code": "scope_widened"}],
    )
    vectors = [
        {
            "id": "WEZ01-B-01",
            "title": "Native attenuation: child adds a constraint key the parent did not authorize",
            "wimse_input": _wimse_constraint_input("native", {"x_region": "eu"}, ["path_prefix", "max_amount", "allowed_resources", "x_region"]),
            "draft_01_expected": ambiguous_01,
            "author_clarified_02_expected": _expected(403, "scope_widened", "policy", "Author: 403 scope_widened covers native attenuation where a child adds a constraint the parent did not authorize."),
            "adae": {
                "applicable": True,
                "cases": [
                    _adae_case(
                        "Argument-constraint sidecar: the child adds an argument rule (region) that the parent map does not authorize",
                        _argument_input({"payment:create": {
                            "amount_minor": {"constraint_type": "range", "min": 1, "max": 500},
                            "region": {"constraint_type": "exact", "value": "eu"},
                        }}),
                        "ADAE rejects the child as outside parent authority. It emits a message and no reason code.",
                    ),
                ],
            },
        },
        {
            "id": "WEZ01-B-02",
            "title": "Native mode: child carries a constraint key the PEP does not implement at all",
            "wimse_input": _wimse_constraint_input("native", {"x_unknown_rule": {"limit": 1}}, ["path_prefix", "max_amount", "allowed_resources"]),
            "draft_01_expected": ambiguous_01,
            "author_clarified_02_expected": _expected(400, "unsupported_constraint", "policy", "Author: 400 unsupported_constraint applies to unrecognized keys the PEP does not implement at all."),
            "adae": {
                "applicable": True,
                "cases": [
                    _adae_case(
                        "Delegation payload: hop 1 carries an extra payload member named constraints",
                        _delegation_case_input({1: {"constraints": {"x_unknown_rule": {"limit": 1}}}}),
                        "Same class as DEL-026. The closed adae-delegation/1 schema rejects the member as envelope_malformed.",
                    ),
                    _adae_case(
                        "Argument-constraint sidecar: the child uses an unrecognized constraint_type",
                        _argument_input({"payment:create": {
                            "amount_minor": {"constraint_type": "x_unknown_rule", "limit": 1},
                        }}),
                        "ADAE rejects the unknown constraint type. It emits a message and no reason code.",
                    ),
                ],
            },
        },
        {
            "id": "WEZ01-B-03",
            "title": "Compatibility or translation mode: unrecognized constraint key",
            "wimse_input": _wimse_constraint_input("translation", {"x_unknown_rule": {"limit": 1}}, ["path_prefix", "max_amount", "allowed_resources"]),
            "draft_01_expected": _expected(400, "unsupported_constraint", "policy", "Section 2.2 compatibility rules"),
            "author_clarified_02_expected": SAME,
            "adae": _not_applicable("not applicable: ADAE has no compatibility or translation mode"),
        },
    ]
    return _file(
        "b",
        "Child with an unrecognized constraint key",
        vectors,
        [
            "pep_implemented_constraint_keys lists the keys the PEP evaluates. x_region and x_unknown_rule are test-only extension keys. They are not defined by the draft.",
            "The -02 text is not published. The author_clarified_02_expected values restate the author's answer. They are not draft text.",
            "ADAE has no authorization_details constraints. Each adae case is the nearest ADAE input and not the same artifact.",
        ],
    )


# --------------------------------------------------------------------------
# (c) sub mismatch across hops
# --------------------------------------------------------------------------

JKT = {name: _b64u(hashlib.sha256(name.encode()).digest()) for name in ("agent-a", "agent-b", "agent-c")}


def _dt(i: int, sub: str, client: str, parent_label: str | None) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "iss": "https://as.example.test" if i == 0 else f"https://agents.example.test/{parent_label}",
        "sub": sub,
        "client_id": client,
        "aud": "https://payments.example.test",
        "iat": FIXED_NOW - 600 + i * 60,
        "exp": FIXED_NOW + 3000 - i * 60,
        "jti": f"wez01-c-dt{i}",
        "cnf": {"jkt": JKT[client]},
        "del_depth": i,
        "del_max_depth": 3,
        "allow_redelegation": True,
        "authorization_details": _detail({"max_amount": 100}),
    }
    if i > 0:
        claims["par_hash"] = f"<b64u SHA-256 of DT_{i - 1} JWS Signing Input>"
    return claims


def _chain_claims(subs: list[str]) -> list[dict[str, Any]]:
    clients = ["agent-a", "agent-b", "agent-c"]
    return [_dt(i, sub, clients[i], clients[i - 1] if i else None) for i, sub in enumerate(subs)]


def subject_vectors() -> dict[str, Any]:
    draft = _expected(403, "grant_replayed", "policy", "Section 2.2: any sub mismatch across hops fails closed with 403 grant_replayed")
    clarified = _expected(
        403, None, "policy",
        "Author: a sub mismatch across hops is a chain-integrity fault and not a grant replay. -02 may add a dedicated code.",
        candidate_reason_codes=["invalid_subject", "principal_mismatch"],
        not_reason_code="grant_replayed",
    )
    adae = _not_applicable(
        "different by design: root pinned via expected_root_issuer. ADAE carries no per-hop sub. No ADAE result is claimed for this vector."
    )
    vectors = [
        {
            "id": "WEZ01-C-01",
            "title": "Control: sub byte-equal at every hop",
            "wimse_input": {"chain_claims": _chain_claims(["user:alice"] * 3)},
            "draft_01_expected": {"decision": "no sub fault", "basis": "Section 2.2. Other checks still apply."},
            "author_clarified_02_expected": SAME,
            "adae": adae,
        },
        {
            "id": "WEZ01-C-02",
            "title": "sub differs at hop 1",
            "wimse_input": {"chain_claims": _chain_claims(["user:alice", "user:mallory", "user:mallory"])},
            "draft_01_expected": draft,
            "author_clarified_02_expected": clarified,
            "adae": adae,
        },
        {
            "id": "WEZ01-C-03",
            "title": "sub differs only at the leaf (hop 2)",
            "wimse_input": {"chain_claims": _chain_claims(["user:alice", "user:alice", "user:mallory"])},
            "draft_01_expected": draft,
            "author_clarified_02_expected": clarified,
            "adae": adae,
        },
        {
            "id": "WEZ01-C-04",
            "title": "sub differs only by letter case at hop 1 (byte equality)",
            "wimse_input": {"chain_claims": _chain_claims(["user:alice", "User:alice", "User:alice"])},
            "draft_01_expected": draft,
            "author_clarified_02_expected": clarified,
            "adae": adae,
        },
    ]
    return _file(
        "c",
        "sub mismatch across hops",
        vectors,
        [
            "Each chain is shown as decoded JWT claim sets. Signatures are omitted and par_hash is a placeholder. A harness signs the tokens and computes par_hash before use.",
            "Every other claim is valid so that the sub check is the only fault.",
            "ADAE pins the root principal out of band with expected_root_issuer and binds the terminal delegatee to the authenticated principal. That mechanism is not compared here.",
        ],
    )


FILES = {
    "status-unknown-vs-revocation-stale.json": status_vectors,
    "child-unrecognized-constraint-key.json": constraint_vectors,
    "sub-mismatch.json": subject_vectors,
}


def render() -> dict[str, str]:
    return {name: json.dumps(build(), indent=2, ensure_ascii=False) + "\n" for name, build in FILES.items()}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for name, text in render().items():
        (OUT_DIR / name).write_text(text, encoding="utf-8")
        print(OUT_DIR / name)


if __name__ == "__main__":
    main()
