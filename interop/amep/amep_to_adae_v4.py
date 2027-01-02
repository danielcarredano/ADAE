"""Evaluate AMEP delegation-continuity vectors with ADAE's own verifiers (v4: commit records with null precision and log order).

Translation rules (stated so others can check them):
  T1 Time: one AMEP tick = one second from T0. ADAE judges at receipt = invocation t.
  T2 Chain: mandate = hop 0 (issuer = principal). Each delegation = next hop.
     Hops are re-signed with fixed ADAE test keys. AMEP signatures are not verified here.
     A hop whose AMEP signer is not an issuer-role key or a host key is signed by an
     undelegated key. v4: issuer-role keys are read from keys.json (v3 named only issuer-1).
     This admits aria-hr-lead-issuer, which signs the mandate in the five commit-record vectors.
  T3 Resources: ADAE scopes are exact strings with no wildcards. A hop lists the
     requested resource R only if R matches one of its AMEP allow patterns and none
     of its deny patterns. Otherwise it lists an opaque placeholder.
  T4 Depth: ADAE max_hops at hop i = i + AMEP depth (absolute ceiling).
  T5 Expiry: expires_at = T0 + exp. not_before = T0 - 1000 at every hop.
  T6 Revocation records and status revoked_at become verified ADAE revocations of the
     named hop digest. ADAE compute_revocation_cascade is evaluated at receipt time.
  T7 Status as_of becomes a ledger freshness check. ADAE default cache age (5 s) applies.
  T8 ceiling, approvals, effect records and observer identity have no ADAE input.
  T9 Commit records (v3): each AMEP effect of the invocation whose proof kid has role observer
     and is not the invocation's signer and is not controlled by the actor becomes an
     adae-commit/1 record. It is re-signed with a fixed ADAE resource-server test key (as T2).
     committed_at_ms = (T0 + executed.t) * 1000. AMEP signatures are not verified here.
  T10 Precision (v4): a key's declared clock_skew in seconds becomes its precision in ms.
     A commit-record key with a named operator and no declared clock_skew gives
     time_precision_ms = null (no stated precision; AMEP's default bound decides nothing).
     A key with no declared clock_skew and no named operator gets 0 (AMEP basis "assumed"),
     unchanged from v3. With --strict-null every commit key with no clock_skew gives null.
     A revocation key with an operator and no clock_skew is not expressible (ADAE revocation
     precision must be an integer). No such key signs a revocation in these 32 vectors.
  T11 Every revocation of a hop on the path that is not in force at receipt must be ordered
     against a commit record. The order comes from adae commit_record.order_commit_against_revocation.
     Any order other than commit_before_revocation denies. No commit record means the order is
     unresolved and denies (adapter rule, not a call to the ordering function).
  T12 Log inclusion (v4): when the packet carries AMEP inclusions for both the effect and the
     revocation in one log, the adapter checks each AMEP digest (SHA-256 of JCS of the object) and
     each RFC 9162 path against the AMEP checkpoint root of that size. AMEP checkpoint signatures
     and witness cosignatures are not verified (as T2). It then builds an ADAE log of the same size
     with the re-signed adae-commit/1 envelope and the ADAE revocation record at the AMEP indices
     and opaque filler leaves elsewhere. The commit record names that log in log_id. ADAE gets a
     LogHead and two LogInclusion proofs for it.
Three-way reading (v4): an ADAE commit_after_revocation is read as violated, unresolved as
unresolved with need ordering, and allow as preserved. Other denies stay binary.
Outcome mapping: preserved -> allow; violated or unresolved -> deny (ADAE is binary and fail closed).
"""
import fnmatch, glob, json, os, sys
from datetime import UTC, datetime

from ada_ledger.delegation import delegation_digest, sign_delegation, verify_delegation_chain
from ada_ledger.revocation_graph import compute_revocation_cascade
from ada_ledger.revocation_delivery import RevocationFreshnessStatus
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from conformance.keys import fixed_signer

import importlib.util
import ada_ledger
from ada_ledger.canonical_json import sha256_json

# The commit record module is in PR #53 (branch commit-record-v1). Set ADAE_COMMIT_RECORD to the path of
# its src/ada_ledger/commit_record.py when the installed ada_ledger does not include it.
COMMIT_SRC = os.environ.get("ADAE_COMMIT_RECORD")
if COMMIT_SRC:
    _spec = importlib.util.spec_from_file_location("ada_ledger.commit_record", COMMIT_SRC)
    cr = importlib.util.module_from_spec(_spec)
    sys.modules["ada_ledger.commit_record"] = cr
    _spec.loader.exec_module(cr)
else:
    from ada_ledger import commit_record as cr
FOLDER = next((a for a in sys.argv[1:] if not a.startswith("--")), "agent-identity/test-materials/delegation-continuity")
KEYS = json.load(open(os.path.join(FOLDER, "keys.json")))
STRICT_NULL = "--strict-null" in sys.argv
from ada_ledger.transparency import build_inclusion_proof, merkle_root
import hashlib
from ada_ledger.canonical_json import canonicalize_json


class NotExpressible(Exception):
    pass


def precision_ms(kid, commit=False):
    k = KEYS.get(kid, {})
    if "clock_skew" in k:
        return int(round(float(k["clock_skew"]) * 1000))
    if commit and (STRICT_NULL or k.get("operator")):
        return None
    if k.get("operator"):
        raise NotExpressible(f"{kid} has a named operator and no declared skew (AMEP default bound)")
    return 0


def amep_digest(obj):
    return hashlib.sha256(canonicalize_json(obj)).hexdigest()


def _h0(b):
    return hashlib.sha256(b"\x00" + b).digest()


def _h1(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def amep_path_ok(leaf_digest, index, size, path, root):
    """RFC 9162 inclusion check over AMEP leaves (each leaf is the digest hex string)."""
    fn, sn, r = index, size - 1, _h0(leaf_digest.encode())
    for p in path:
        p = bytes.fromhex(p)
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = _h1(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _h1(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r.hex() == root


def amep_log_positions(packet, effect, revocation):
    """Return (log_id, size, commit_index, revocation_index) or None. Raises on bad AMEP log evidence."""
    incs = {i["digest"]: i for i in packet.get("inclusions", [])}
    ce, re_ = incs.get(amep_digest(effect)), incs.get(amep_digest(revocation))
    if ce is None or re_ is None or ce["log"] != re_["log"] or ce["size"] != re_["size"]:
        return None
    cps = [c for c in packet.get("checkpoints", []) if c["log"] == ce["log"] and c["size"] == ce["size"]]
    if len(cps) != 1:
        raise cr.CommitRecordError("no single AMEP checkpoint for the inclusion size")
    for inc in (ce, re_):
        if not amep_path_ok(inc["digest"], inc["index"], inc["size"], inc["path"], cps[0]["root"]):
            raise cr.CommitRecordError("AMEP inclusion path does not verify")
    return ce["log"], ce["size"], ce["index"], re_["index"]

T0 = 1_800_000_000
ROLE_SIGNERS = {kid for kid, k in KEYS.items() if "issuer" in k.get("roles", [])}
HOSTS = {"aria-hiring-agent-host", "aria-scheduling-agent-host", "aria-reminder-agent-host"}
NOT_EXPRESSIBLE = {
    "approval-bound-to-effect": "approval binding (T8)",
    "approval-for-a-different-effect": "approval binding (T8)",
    "approval-replayed": "approval single use (T8)",
    "executed-differs-from-declared": "executed effect record (T8)",
    "aria-receipt-from-another-principal": "observer independence (T8)",
    "aria-receipt-from-the-agents-own-principal": "observer independence (T8)",
}


def in_scope(r, claims):
    if not any(fnmatch.fnmatchcase(r, p) for p in claims.get("resources", [])):
        return False
    return not any(fnmatch.fnmatchcase(r, p) for p in claims.get("deny_resources", []))


def evaluate(packet):
    inv = packet["invocations"][0]
    R, A, t = inv["declared"]["resource"], inv["declared"]["action"], T0 + inv["t"]
    nodes = {m["id"]: m for m in packet.get("mandates", [])}
    nodes.update({d["id"]: d for d in packet.get("delegations", [])})
    if inv["authority_ref"] not in nodes:
        return "deny", "no delegation evidence: ADAE requires a non-empty chain", {}
    path, cur = [], nodes[inv["authority_ref"]]
    while cur is not None:
        path.insert(0, cur)
        cur = nodes.get(cur.get("parent")) if cur.get("parent") else None
    names = ["org:principal"] + [f"agent:{i}" for i in range(1, len(path) + 1)]
    signers = {n: fixed_signer(n, f"{n}-key") for n in names}
    attacker = fixed_signer("attacker", "attacker-key")
    chain = []
    for i, node in enumerate(path):
        c = node["claims"]
        payload = {
            "version": "adae-delegation/2", "id": node["id"], "root_id": path[0]["id"],
            "parent_digest": delegation_digest(chain[-1]) if chain else None, "hop": i,
            "issuer": names[i], "issuer_key_id": signers[names[i]].kid, "delegatee": names[i + 1],
            "audience": ["calendar.acme.example"], "actions": sorted(c["actions"]),
            "resources": sorted(c["resources"]), "deny_resources": sorted(c.get("deny_resources", [])),
            "max_effect_class": c["ceiling"],
            "not_before": T0 - 1000, "expires_at": T0 + c["exp"], "max_hops": i + c["depth"],
            "max_calls": 10, "max_spend_minor": 0, "currency": "USD",
            "delegatee_signing_key": signers[names[i + 1]].public_jwk(),
        }
        kid = node["proof"]["kid"]
        ok_signer = kid in ROLE_SIGNERS or kid in HOSTS
        chain.append(sign_delegation(payload, (signers[names[i]] if ok_signer else attacker)._private))
    try:
        verify_delegation_chain(
            chain, trusted_root_keys={signers[names[0]].kid: signers[names[0]].public_jwk()},
            expected_root_issuer=names[0], expected_audience="calendar.acme.example",
            required_action=A, required_resource=R, now=datetime.fromtimestamp(t, UTC),
            required_effect_class=inv["declared"]["effect"])
    except Exception as exc:  # noqa: BLE001
        return "deny", f"delegation: {exc}", {}
    digests = {n["id"]: delegation_digest(e) for n, e in zip(path, chain)}
    parents = {digests[n["id"]]: (digests[n["parent"]] if n.get("parent") else None) for n in path}
    revs = []
    for j, r in enumerate(packet.get("revocations", [])):
        if r["target"] in digests:
            revs.append((r["target"], r["t"]))
    for s in packet.get("statuses", []):
        if "revoked_at" in s and s["target"] in digests:
            revs.append((s["target"], s["revoked_at"]))
    events = [{"jti": f"rev-{j}", "iss": "authority", "tenant_id": "t", "subject_type": "delegation",
               "subject_digest": digests[target], "reason_code": "revoked", "effective_at": T0 + rt}
              for j, (target, rt) in enumerate(revs)]
    cascade = compute_revocation_cascade(parents, {}, events, tenant_id="t", now_epoch=t)
    if digests[path[-1]["id"]] in cascade:
        return "deny", "revocation cascade: authority revoked at receipt", {}
    for s in packet.get("statuses", []):
        st = RevocationFreshnessStatus(
            tenant_id="t", consumer_id="enforcement-point", current_epoch=0, acknowledged_epoch=0,
            latest_event_digest=None, checked_at=datetime.fromtimestamp(T0 + s["as_of"], UTC),
            history_integrity_ok=True, pending_epoch=None, last_ack_received_at=None)
        try:
            st.assert_fresh(now=datetime.fromtimestamp(t, UTC))
        except Exception as exc:  # noqa: BLE001
            return "deny", f"freshness: {exc}", {}
    # v3: order the commit against every hop revocation not in force at receipt.
    rev_sources = []
    for r in packet.get("revocations", []):
        if r["target"] in digests:
            rev_sources.append((r["target"], r["t"], r["proof"]["kid"]))
    for s in packet.get("statuses", []):
        if "revoked_at" in s and s["target"] in digests:
            rev_sources.append((s["target"], s["revoked_at"], s["proof"]["kid"]))
    pending = [x for x in rev_sources if T0 + x[1] > t]
    if not pending:
        return "allow", "chain valid, in scope, not revoked at receipt", {}
    server = fixed_signer("amep-resource-server", "resource-server-key")
    agent_keys = cr.delegatee_keys(chain)
    chain_digests = [delegation_digest(e) for e in chain]
    inv_digest = sha256_json({"id": inv["id"], "authority": chain_digests[-1], "t": t, **inv["declared"]})
    actor = inv["actor"]
    commits = []
    for e in packet.get("effects", []):
        if e.get("invocation") != inv["id"]:
            continue
        kid = e["proof"]["kid"]
        k = KEYS.get(kid, {})
        if "observer" not in k.get("roles", []) or kid == inv["proof"]["kid"] or k.get("controller") == actor:
            continue
        commits.append((e, precision_ms(kid, commit=True)))
    if not commits:
        return "deny", "commit order unresolved: a hop revocation follows receipt and no commit record orders it (adapter rule T11)", {"adapter_rule": "T11"}
    rev_objs = {(r["target"], r["t"]): r for r in packet.get("revocations", [])}
    details = []
    for e, p in commits:
        for target, rt, rkid in pending:
            try:
                rp = precision_ms(rkid)
            except NotExpressible as exc:
                return "n/a", str(exc), {}
            adae_rev = {"jti": f"rev-{target}-{rt}", "iss": "authority", "tenant_id": "t", "subject_type": "delegation",
                        "subject_digest": digests[target], "reason_code": "revoked", "effective_at": T0 + rt}
            amep_rev = rev_objs.get((target, rt))
            positions = amep_log_positions(packet, e, amep_rev) if amep_rev is not None else None
            body = {
                "version": "adae-commit/1", "id": e["id"], "chain_digests": chain_digests,
                "invocation_digest": inv_digest, "effect_id": e["id"], "action": e["executed"]["action"],
                "resource": e["executed"]["resource"], "outcome": "committed", "committer": e["observed_by"],
                "committer_key_id": server.kid, "committed_at_ms": (T0 + e["executed"]["t"]) * 1000,
                "time_precision_ms": p, "log_id": positions[0] if positions else None}
            env = cr.sign_commit_record(body, server._private)
            verified = cr.verify_commit_record(
                env, trusted_committer_keys={server.kid: server.public_jwk()}, expected_committer=e["observed_by"],
                expected_chain_digests=chain_digests, expected_invocation_digest=inv_digest, agent_keys=agent_keys)
            kwargs, rev_inc = {}, None
            if positions:
                log_id, size, ci, ri = positions
                records = [{"amep_log_filler": n} for n in range(size)]
                records[ci], records[ri] = env, adae_rev
                head = cr.LogHead(log_id, size, merkle_root(records))
                kwargs = {"commit_inclusion": cr.LogInclusion(log_id, ci, size, tuple(build_inclusion_proof(records, ci))),
                          "log_heads": {log_id: head}}
                rev_inc = cr.LogInclusion(log_id, ri, size, tuple(build_inclusion_proof(records, ri)))
            res = cr.order_commit_against_revocation(
                verified, env, cr.HopRevocation(digests[target], T0 + rt, rp, adae_rev, rev_inc), **kwargs)
            d = {"order": res.order.value, "basis": res.basis, "need": res.need, "reason": res.reason,
                 "commit_precision_ms": p, "revocation_precision_ms": rp,
                 "commit_log_index": res.commit_log_index, "revocation_log_index": res.revocation_log_index}
            if positions:
                d["adapter_rule"] = "T12"
            details.append(d)
            if res.order is not cr.CommitOrder.BEFORE:
                return "deny", f"commit record: {res.order.value} ({res.basis}) for revocation of {target}", d
    return "allow", "chain valid, in scope, not revoked at receipt, commit before every later hop revocation", (details[-1] if details else {})


THREE_WAY = {"commit_after_revocation": "violated", "unresolved": "unresolved", "commit_before_revocation": "preserved"}
FIVE = ["must-reject/revoked-before-commit.json", "positive/revoked-after-commit.json",
        "must-reject/revoked-before-commit-no-ordering-record.json",
        "must-reject/revoked-after-commit-no-ordering-record.json", "positive/revoked-after-commit-log-order.json"]


def main(folder):
    rows = []
    for f in sorted(glob.glob(os.path.join(folder, "*", "*.json"))):
        v = json.load(open(f))
        exp = v["expect"]
        want = "allow" if exp["outcome"] == "preserved" else "deny"
        got, why, d = evaluate(v["packet"])
        name = v["name"]
        if name in NOT_EXPRESSIBLE or got == "n/a":
            status = "not expressible"
        else:
            status = "agree" if got == want else "DIVERGE"
        rel = f.split(folder)[-1].lstrip("/")
        row = {"vector": rel, "amep": exp["outcome"] + (f" {exp.get('invariant')}" if exp.get("invariant") not in (None, "-") else "")
               + (f" need {exp['need']}" if exp.get("need") else ""),
               "adae": got, "status": status, "reason": why}
        if d.get("order"):
            row["adae_order"] = {k: d[k] for k in ("order", "basis", "need", "commit_precision_ms", "revocation_precision_ms",
                                                   "commit_log_index", "revocation_log_index")}
            three = "preserved" if got == "allow" else THREE_WAY[d["order"]]
            row["adae_three_way"] = three + (f" need {d['need']}" if d.get("need") else "")
            row["three_way_match"] = three == exp["outcome"] and (d.get("need") or None) == (exp.get("need") or None)
        if d.get("adapter_rule"):
            row["adapter_rule"] = d["adapter_rule"]
        if name in NOT_EXPRESSIBLE:
            row["note"] = NOT_EXPRESSIBLE[name]
        rows.append(row)
    return rows


if __name__ == "__main__":
    folder = next((a for a in sys.argv[1:] if not a.startswith("--")), FOLDER)
    rows = main(folder)
    counts = {k: sum(r["status"] == k for r in rows) for k in ("agree", "DIVERGE", "not expressible")}
    out = {"adapter": "amep_to_adae_v4.py" + (" --strict-null" if STRICT_NULL else ""),
           "vectors": "w3c-cg/agent-identity#8 branch delegation-continuity-folder at eeeeacf",
           "adae_commit_code": "danielcarredano/ADAE PR #53 branch commit-record-v1",
           "count": len(rows), "counts": counts,
           "five": [r for r in rows if r["vector"] in FIVE], "rows": rows}
    json.dump(out, sys.stdout, indent=1)
