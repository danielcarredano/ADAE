"""Item 5 (H5): signed receipts, C2SP checkpoints, independent witnesses, adae-verify."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ada_ledger.receipts import RECEIPT_TYP, ReceiptError, sign_jws, verify_receipt
from ada_ledger.signing import LocalEd25519Signer
from ada_ledger.tlog import (
    NoteVerifier,
    TlogError,
    add_signature_lines,
    checkpoint_body,
    consistency_proof,
    cosignature_line,
    inclusion_proof,
    parse_note,
    root_from_leaf_hashes,
    sign_checkpoint,
    verifier_for,
    verify_checkpoint,
    verify_inclusion,
)
from ada_ledger.transparency import (
    build_consistency_proof,
    build_inclusion_proof,
    leaf_hash,
    merkle_root,
    verify_consistency_proof,
)
from ada_ledger.witness import Witness, build_add_checkpoint_request

ORIGIN = "adae.test/tlog/tenant-1"
LOG = LocalEd25519Signer("log")
W1, W2, W3 = (LocalEd25519Signer(f"w{i}") for i in (1, 2, 3))


def wv(signer, name):
    return verifier_for(signer, name, cosignature=True)


def leaves(n):
    return [leaf_hash({"i": i}) for i in range(n)]


def test_hash_proofs_match_the_reference_merkle_library():
    for n in range(1, 18):
        records = [{"i": i} for i in range(n)]
        hashes = leaves(n)
        assert root_from_leaf_hashes(hashes) == merkle_root(records)
        for i in range(n):
            assert inclusion_proof(hashes, i) == build_inclusion_proof(records, i)
            assert verify_inclusion(hashes[i], index=i, tree_size=n, proof=inclusion_proof(hashes, i), root_hash=merkle_root(records))
            assert not verify_inclusion(hashes[i], index=(i + 1) % n if n > 1 else 1, tree_size=n,
                                        proof=inclusion_proof(hashes, i), root_hash=merkle_root(records))
        for m in range(n + 1):
            assert consistency_proof(hashes, m) == build_consistency_proof(records, m)


def test_note_signatures_and_verifier_keys_round_trip():
    body = checkpoint_body(ORIGIN, 5, root_from_leaf_hashes(leaves(5)))
    note = sign_checkpoint(body, LOG, "log")
    parsed = parse_note(note)
    assert parsed.tree_size == 5 and parsed.origin == ORIGIN
    vkey = verifier_for(LOG, "log").vkey()
    assert NoteVerifier.parse(vkey) == verifier_for(LOG, "log")
    with pytest.raises(TlogError):
        name, _hash_hex, key = vkey.split("+", 2)
        NoteVerifier.parse(f"{name}+{'0' * 8}+{key}")
    for bad in ("", "x\n", body, note.replace("\u2014", "-")):
        with pytest.raises(TlogError):
            parse_note(bad)


def _cosigned(size=5, signers=((W1, "w1"), (W2, "w2"))):
    body = checkpoint_body(ORIGIN, size, root_from_leaf_hashes(leaves(size)))
    note = sign_checkpoint(body, LOG, "log")
    return add_signature_lines(note, [cosignature_line(body, s, n) for s, n in signers]), body


def test_checkpoint_requires_log_signature_and_independent_witness_quorum():
    note, body = _cosigned()
    witnesses = [wv(W1, "w1"), wv(W2, "w2"), wv(W3, "w3")]
    verified = verify_checkpoint(note, log_verifier=verifier_for(LOG, "log"), witness_verifiers=witnesses, quorum=2,
                                 expected_origin=ORIGIN)
    assert verified.witnesses == ("w1", "w2")
    with pytest.raises(TlogError, match="quorum is 3"):
        verify_checkpoint(note, log_verifier=verifier_for(LOG, "log"), witness_verifiers=witnesses, quorum=3)
    # Witness collusion below quorum / log operator cosigning for itself.
    with pytest.raises(TlogError, match="log operator key cannot also serve"):
        verify_checkpoint(note, log_verifier=verifier_for(LOG, "log"),
                          witness_verifiers=[wv(LOG, "w-log"), wv(W1, "w1")], quorum=1)
    self_cosigned = add_signature_lines(sign_checkpoint(body, LOG, "log"), [cosignature_line(body, LOG, "w-log")])
    with pytest.raises(TlogError, match="quorum"):
        verify_checkpoint(self_cosigned, log_verifier=verifier_for(LOG, "log"), witness_verifiers=witnesses, quorum=1)
    # One key under two names counts once.
    alias = add_signature_lines(sign_checkpoint(body, LOG, "log"),
                                [cosignature_line(body, W1, "w1"), cosignature_line(body, W1, "w1-alias")])
    with pytest.raises(TlogError):
        verify_checkpoint(alias, log_verifier=verifier_for(LOG, "log"),
                          witness_verifiers=[wv(W1, "w1"), wv(W1, "w1-alias"), wv(W2, "w2")], quorum=2)
    # Unsigned by the log, tampered body, wrong origin.
    unsigned = body + "\n" + "".join(cosignature_line(body, s, n) for s, n in ((W1, "w1"), (W2, "w2")))
    with pytest.raises(TlogError, match="not signed by the log"):
        verify_checkpoint(unsigned, log_verifier=verifier_for(LOG, "log"), witness_verifiers=witnesses, quorum=2)
    with pytest.raises(TlogError):
        verify_checkpoint(note.replace("\n5\n", "\n6\n", 1), log_verifier=verifier_for(LOG, "log"),
                          witness_verifiers=witnesses, quorum=2)
    with pytest.raises(TlogError, match="origin"):
        verify_checkpoint(note, log_verifier=verifier_for(LOG, "log"), witness_verifiers=witnesses, quorum=2,
                          expected_origin="other")


def test_witness_detects_split_view_and_persists_state(tmp_path):
    state = tmp_path / "w1.json"
    witness = Witness(signer=W1, name="w1", log_verifiers={ORIGIN: verifier_for(LOG, "log")}, state_path=state)
    tree = leaves(4)
    note4 = sign_checkpoint(checkpoint_body(ORIGIN, 4, root_from_leaf_hashes(tree)), LOG, "log")
    status, line = witness.add_checkpoint(build_add_checkpoint_request(0, [], note4))
    assert status == 200 and line.startswith("\u2014 w1 ")
    grown = tree + leaves(7)[4:]
    note7 = sign_checkpoint(checkpoint_body(ORIGIN, 7, root_from_leaf_hashes(grown)), LOG, "log")
    assert witness.add_checkpoint(build_add_checkpoint_request(0, [], note7)) == (409, "4\n")
    assert witness.add_checkpoint(build_add_checkpoint_request(4, consistency_proof(grown, 4), note7))[0] == 200
    # Split view: a fork of the same origin whose history differs is refused.
    fork = tree[:3] + [leaf_hash({"evil": True})] + grown[4:] + [leaf_hash({"x": 1})]
    fork_note = sign_checkpoint(checkpoint_body(ORIGIN, 8, root_from_leaf_hashes(fork)), LOG, "log")
    assert witness.add_checkpoint(build_add_checkpoint_request(7, consistency_proof(fork, 7), fork_note))[0] == 422
    forged = sign_checkpoint(checkpoint_body(ORIGIN, 8, root_from_leaf_hashes(fork)), W2, "log")
    assert witness.add_checkpoint(build_add_checkpoint_request(7, [], forged))[0] == 403
    other = sign_checkpoint(checkpoint_body("other/origin", 1, tree[0]), LOG, "log")
    assert witness.add_checkpoint(build_add_checkpoint_request(0, [], other))[0] == 404
    restarted = Witness(signer=W1, name="w1", log_verifiers={ORIGIN: verifier_for(LOG, "log")}, state_path=state)
    assert restarted.state[ORIGIN]["size"] == 7
    with pytest.raises(TlogError):
        Witness(signer=LOG, name="w-log", log_verifiers={ORIGIN: verifier_for(LOG, "log")}, state_path=tmp_path / "x")


def test_receipt_jws_rejects_alg_confusion_kid_confusion_and_tampering():
    signer = LocalEd25519Signer("receipt-k1")
    jws = sign_jws({"profile": "adae-action-receipt/1", "x": 1}, signer, RECEIPT_TYP)
    assert verify_receipt(jws, signer.public_jwk())["x"] == 1
    h, p, s = jws.split(".")
    import base64

    def enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()

    for header in ({"alg": "none", "kid": "receipt-k1", "typ": RECEIPT_TYP}, {"alg": "HS256", "kid": "receipt-k1", "typ": RECEIPT_TYP},
                   {"alg": "EdDSA", "kid": "other", "typ": RECEIPT_TYP}, {"alg": "EdDSA", "kid": "receipt-k1", "typ": RECEIPT_TYP, "jku": "x"}):
        with pytest.raises(ReceiptError):
            verify_receipt(f"{enc(header)}.{p}.{s}", signer.public_jwk())
    with pytest.raises(ReceiptError):
        verify_receipt(f"{h}.{enc({'profile': 'adae-action-receipt/1', 'x': 2})}.{s}", signer.public_jwk())
    with pytest.raises(ReceiptError):
        verify_receipt(f"{h}.{p}.", signer.public_jwk())
    with pytest.raises(ReceiptError):
        verify_receipt(jws, LocalEd25519Signer("receipt-k1").public_jwk())


# --------------------------------------------------------------------------- end to end with separate witness processes

DSN = os.getenv("ADA_TEST_DATABASE_URL")
pg = pytest.mark.skipif(not DSN or not os.getenv("ADA_TEST_BASE_DATABASE_URL"), reason="needs PostgreSQL")


def _start_witness(tmp_path: Path, name: str, log_vkey: str, origin: str):
    key = tmp_path / f"{name}.key"
    vkey = subprocess.run([sys.executable, "-m", "ada_ledger.witness", "keygen", "--name", name, "--out", str(key)],
                          check=True, capture_output=True, text=True).stdout.strip()
    port_file = tmp_path / f"{name}.port"
    proc = subprocess.Popen([sys.executable, "-m", "ada_ledger.witness", "serve", "--name", name, "--key", str(key),
                             "--state", str(tmp_path / f"{name}.state"), "--log", f"{origin}={log_vkey}",
                             "--port", "0", "--port-file", str(port_file)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + 15
    while not port_file.exists() or not port_file.read_text():
        if time.time() > deadline:
            proc.kill()
            raise RuntimeError("witness did not start")
        time.sleep(0.05)
    return proc, vkey, f"http://127.0.0.1:{port_file.read_text()}"


@pg
def test_end_to_end_signed_receipts_witnessed_checkpoints_and_offline_verification(tmp_path):
    from adae_testkit import (
        RECEIPT_SIGNER,
        KeySigner,
        ack_all,
        add_trust_anchor,
        build_chain,
        new_tenant,
        register_consumer,
        verification_record,
    )

    from ada_ledger.postgres import LedgerRejected, PostgresLedger
    from ada_ledger.provenance_verify import (
        ProvenanceVerificationError,
        main,
        verify_provenance_evidence,
    )
    from ada_ledger.witness import HttpWitnessClient

    tenant = new_tenant(DSN)
    ledger = PostgresLedger(DSN, receipt_signer=RECEIPT_SIGNER, min_size=1, max_size=3, log_origin_prefix="adae.test/tlog")
    origin = ledger.log_origin(tenant)
    log_signer = LocalEd25519Signer("operator-log")
    log_vkey = verifier_for(log_signer, "adae-log").vkey()
    procs = [_start_witness(tmp_path, name, log_vkey, origin) for name in ("witness-a", "witness-b", "witness-c")]
    try:
        witness_verifiers = [NoteVerifier.parse(vkey) for _p, vkey, _u in procs]
        clients = [HttpWitnessClient(url) for _p, _v, url in procs]

        async def run():
            await ledger.open()
            try:
                root = KeySigner("root-key")
                add_trust_anchor(DSN, tenant, key_type="root_authority", subject="org:acme", jwk=root.public_jwk())
                consumer = "spiffe://example.org/ns/prod/adae-executor"
                ack = await register_consumer(ledger, tenant, consumer)
                chain, _ = build_chain(root_signer=root)

                async def accept():
                    await ack_all(ledger, tenant, consumer, ack)
                    return await ledger.accept_request(
                        tenant_id=tenant, consumer_id=consumer, delegation_chain=chain,
                        action={"action": "payment:create", "resource": "account:123", "audience": "payments-api",
                                "principal_subject": "agent:c", "oauth_client_id": "agent-client"},
                        verification=verification_record(tenant, consumer), nonce=uuid.uuid4().hex,
                        nonce_expires_at=datetime.now(UTC) + timedelta(minutes=5),
                        epoch_claim=await ledger.get_revocation_epoch(tenant_id=tenant))

                first = await accept()
                assert first["leaf_index"] == 0 and first["tree_size"] == 1
                with pytest.raises(LedgerRejected):
                    await ledger.get_provenance_evidence(tenant_id=tenant, action_jti=first["action_jti"])
                cp1 = await ledger.publish_checkpoint(tenant_id=tenant, log_signer=log_signer, log_name="adae-log",
                                                      witnesses=clients, witness_verifiers=witness_verifiers, quorum=2)
                assert len(cp1["witnesses"]) == 3
                second = await accept()
                third = await accept()
                cp2 = await ledger.publish_checkpoint(tenant_id=tenant, log_signer=log_signer, log_name="adae-log",
                                                      witnesses=clients, witness_verifiers=witness_verifiers, quorum=2)
                assert cp2["tree_size"] == 3
                await ledger.claim_action_execution(
                    tenant_id=tenant, action_jti=second["action_jti"], action_digest=second["action_digest"],
                    principal_subject="agent:c", oauth_client_id="agent-client", executor_id=consumer,
                    allowed_audiences=["payments-api"])
                await ledger.complete_action_execution(tenant_id=tenant, action_jti=second["action_jti"],
                                                       status="succeeded", result={"ok": True})
                evidence = await ledger.get_provenance_evidence(tenant_id=tenant, action_jti=second["action_jti"])
                leaves_all = await ledger.get_log_leaf_hashes(tenant_id=tenant)
                return cp1, cp2, evidence, leaves_all, third
            finally:
                await ledger.close()

        cp1, _cp2, evidence, leaves_all, _third = asyncio.run(run())
        kwargs = {"receipt_key": RECEIPT_SIGNER.public_jwk(), "log_verifier": verifier_for(log_signer, "adae-log"),
                  "witness_verifiers": witness_verifiers, "quorum": 2}
        result = verify_provenance_evidence(evidence, **kwargs, trusted_checkpoint=cp1["note"],
                                            consistency_proof=consistency_proof(leaves_all, 1))
        assert result["valid"] and result["leaf_index"] == 1 and result["execution_events"] == 2
        assert result["consistency"] == {"from_tree_size": 1, "to_tree_size": 3}

        # CLI, exactly as a third party would run it.
        (tmp_path / "evidence.json").write_text(json.dumps(evidence))
        (tmp_path / "receipt-key.json").write_text(json.dumps(RECEIPT_SIGNER.public_jwk()))
        argv = [str(tmp_path / "evidence.json"), "--receipt-key", str(tmp_path / "receipt-key.json"),
                "--log-key", verifier_for(log_signer, "adae-log").vkey(), "--quorum", "2"]
        for _p, vkey, _u in procs:
            argv += ["--witness-key", vkey]
        assert main(argv) == 0
        assert main([*argv[:-2], "--quorum", "4"]) == 1  # more than configured witnesses

        def broken(mutate):
            copy = json.loads(json.dumps(evidence))
            mutate(copy)
            with pytest.raises(ProvenanceVerificationError):
                verify_provenance_evidence(copy, **kwargs)

        broken(lambda b: b.__setitem__("receipt_jws", b["receipt_jws"][:-4] + "AAAA"))          # unsigned/forged receipt
        broken(lambda b: b["leaf"].__setitem__("index", 0))                                      # wrong position
        broken(lambda b: b.__setitem__("inclusion_proof", b["inclusion_proof"][::-1]))
        broken(lambda b: b["execution"]["events"][-1]["event_json"].__setitem__("result_digest", "0" * 64))
        broken(lambda b: b.__setitem__("checkpoint", b["checkpoint"].split("\n\n")[0] + "\n\n"
                                       + b["checkpoint"].split("\n\n")[1].split("\n")[0] + "\n"))  # log signature only
        broken(lambda b: b.__setitem__("action_jti", "other"))
        with pytest.raises(ProvenanceVerificationError):
            verify_provenance_evidence(evidence, **{**kwargs, "receipt_key": LocalEd25519Signer("adae-test-receipt-key").public_jwk()})
        with pytest.raises(ProvenanceVerificationError):
            verify_provenance_evidence(evidence, **kwargs, trusted_checkpoint=cp1["note"], consistency_proof=[])
        with pytest.raises((ProvenanceVerificationError, TlogError)):
            verify_provenance_evidence(evidence, **{**kwargs, "witness_verifiers": witness_verifiers + [wv(log_signer, "adae-log-w")]})
    finally:
        for proc, _v, _u in procs:
            proc.terminate()
            proc.wait(timeout=10)


@pg
def test_log_leaf_hashes_are_recomputed_by_postgres_and_checkpoints_only_move_forward():
    import psycopg
    from adae_testkit import new_tenant

    tenant = new_tenant(DSN)
    with psycopg.connect(DSN) as conn:
        with pytest.raises(psycopg.errors.InsufficientPrivilege), conn.transaction():
            conn.execute("SET LOCAL ROLE service_role")
            conn.execute("SELECT public.ada_append_log_leaf_v1(%s,'adae-action-receipt',%s,'{}')", (tenant, "a" * 64))
        leaf = conn.execute("SELECT public.ada_append_log_leaf_v1(%s,'adae-action-receipt',%s,%s)",
                            (tenant, "a" * 64, '{"k":1}')).fetchone()[0]
        assert leaf["leaf_hash"] == __import__("hashlib").sha256(b"\x00" + b'{"k":1}').hexdigest()
        conn.execute("SELECT public.ada_store_log_checkpoint_v1(%s,1,%s,'o','" + "n" * 40 + "',ARRAY['w'])", (tenant, "b" * 64))
        with pytest.raises(psycopg.errors.CheckViolation, match="checkpoint_not_monotonic"), conn.transaction():
            conn.execute("SELECT public.ada_store_log_checkpoint_v1(%s,1,%s,'o','" + "n" * 40 + "',ARRAY['w'])", (tenant, "c" * 64))
        with pytest.raises(psycopg.errors.CheckViolation, match="checkpoint_ahead_of_log"), conn.transaction():
            conn.execute("SELECT public.ada_store_log_checkpoint_v1(%s,5,%s,'o','" + "n" * 40 + "',ARRAY['w'])", (tenant, "c" * 64))


def test_consistency_reference_rejects_forks():
    a = leaves(6)
    fork = a[:2] + [leaf_hash({"evil": 1})] + a[3:]
    assert not verify_consistency_proof(old_size=3, new_size=6, old_root_hash=root_from_leaf_hashes(a[:3]),
                                        new_root_hash=root_from_leaf_hashes(fork), proof=consistency_proof(fork, 3))


@pytest.mark.parametrize(
    ("document", "error"),
    [
        (b"\xff", "valid UTF-8"),
        (b'{"profile": "one", "profile": "two"}', "duplicate JSON property"),
    ],
)
def test_provenance_cli_rejects_invalid_json_as_a_structured_error(tmp_path, capsys, document, error):
    from ada_ledger.provenance_verify import main

    evidence = tmp_path / "evidence.json"
    evidence.write_bytes(document)
    key = tmp_path / "public-key.json"
    signer = LocalEd25519Signer("test")
    key.write_text(json.dumps(signer.public_jwk()))
    assert main([str(evidence), "--receipt-key", str(key), "--log-key", verifier_for(signer, "log").vkey()]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is False
    assert error in result["error"]


def test_provenance_verifier_rejects_non_object_trust_key():
    from ada_ledger.provenance_verify import (
        ProvenanceVerificationError,
        verify_provenance_evidence,
    )

    signer = LocalEd25519Signer("test")
    with pytest.raises(ProvenanceVerificationError, match="receipt_key_not_an_object"):
        verify_provenance_evidence(
            {"profile": "adae-provenance-evidence/1", "receipt_key": signer.public_jwk()},
            receipt_key=[], log_verifier=verifier_for(signer, "log"), witness_verifiers=[], quorum=1,
        )
