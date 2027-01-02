"""Evaluate AMEP delegation-continuity vectors with ADAE's own verifiers.

Translation rules (stated so others can check them):
  T1 Time: one AMEP tick = one second from T0. ADAE judges at receipt = invocation t.
  T2 Chain: mandate = hop 0 (issuer = principal). Each delegation = next hop.
     Hops are re-signed with fixed ADAE test keys. AMEP signatures are not verified here.
     A hop whose AMEP signer is not an issuer-role key or the holder of its parent
     is signed by an undelegated key.
  T3 Resources: ADAE scopes are exact strings with no wildcards. A hop lists the
     requested resource R only if R matches one of its AMEP allow patterns and none
     of its deny patterns. Otherwise it lists an opaque placeholder.
  T4 Depth: ADAE max_hops at hop i = i + AMEP depth (absolute ceiling).
  T5 Expiry: expires_at = T0 + exp. not_before = T0 - 1000 at every hop.
  T6 Revocation records and status revoked_at become verified ADAE revocations of the
     named hop digest. ADAE compute_revocation_cascade is evaluated at receipt time.
  T7 Status as_of becomes a ledger freshness check. ADAE default cache age (5 s) applies.
  T8 ceiling, approvals, effect records and observer identity have no ADAE input.
Outcome mapping: preserved -> allow; violated or unresolved -> deny (ADAE is binary and fail closed).
"""
import fnmatch, glob, json, os, sys
from pathlib import Path
from datetime import UTC, datetime

from ada_ledger.delegation import delegation_digest, sign_delegation, verify_delegation_chain
from ada_ledger.revocation_graph import compute_revocation_cascade
from ada_ledger.revocation_delivery import RevocationFreshnessStatus
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from conformance.keys import fixed_signer

T0 = 1_800_000_000
ROLE_SIGNERS = {"issuer-1"}  # keys.json role "issuer"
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
        return "deny", "no delegation evidence: ADAE requires a non-empty chain"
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
            "version": "adae-delegation/1", "id": node["id"], "root_id": path[0]["id"],
            "parent_digest": delegation_digest(chain[-1]) if chain else None, "hop": i,
            "issuer": names[i], "issuer_key_id": signers[names[i]].kid, "delegatee": names[i + 1],
            "audience": ["calendar.acme.example"], "actions": sorted(c["actions"]),
            "resources": [R] if in_scope(R, c) else [f"amep-scope:{node['id']}"],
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
            required_action=A, required_resource=R, now=datetime.fromtimestamp(t, UTC))
    except Exception as exc:  # noqa: BLE001
        return "deny", f"delegation: {exc}"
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
        return "deny", "revocation cascade: authority revoked at receipt"
    for s in packet.get("statuses", []):
        st = RevocationFreshnessStatus(
            tenant_id="t", consumer_id="enforcement-point", current_epoch=0, acknowledged_epoch=0,
            latest_event_digest=None, checked_at=datetime.fromtimestamp(T0 + s["as_of"], UTC),
            history_integrity_ok=True, pending_epoch=None, last_ack_received_at=None)
        try:
            st.assert_fresh(now=datetime.fromtimestamp(t, UTC))
        except Exception as exc:  # noqa: BLE001
            return "deny", f"freshness: {exc}"
    return "allow", "chain valid, in scope, not revoked at receipt"


def main(folder):
    rows = []
    for f in sorted(glob.glob(os.path.join(folder, "*", "*.json"))):
        v = json.load(open(f))
        exp = v["expect"]["outcome"]
        want = "allow" if exp == "preserved" else "deny"
        got, why = evaluate(v["packet"])
        name = v["name"]
        if name in NOT_EXPRESSIBLE:
            status = "not expressible"
        else:
            status = "agree" if got == want else "DIVERGE"
        rows.append({"vector": f.split(folder)[-1].lstrip("/"), "amep": exp + (f" {v['expect'].get('invariant')}" if v['expect'].get('invariant') not in (None, '-') else ""),
                     "adae": got, "status": status, "reason": why,
                     **({"note": NOT_EXPRESSIBLE[name]} if name in NOT_EXPRESSIBLE else {})})
    return rows


if __name__ == "__main__":
    rows = main(sys.argv[1])
    json.dump(rows, sys.stdout, indent=1)
