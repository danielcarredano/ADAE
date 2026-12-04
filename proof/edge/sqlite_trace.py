"""Executable single-tenant model of the state trace, after signature validation."""

import sqlite3


def run_trace(trace, path):
    db = sqlite3.connect(path)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
            CREATE TABLE receipt(nonce TEXT PRIMARY KEY, amount INTEGER NOT NULL);
            CREATE TABLE usage(hop INTEGER PRIMARY KEY, spend INTEGER NOT NULL);
            CREATE TABLE attempt(nonce TEXT PRIMARY KEY REFERENCES receipt(nonce), status TEXT NOT NULL);
            CREATE TABLE revoked(hop INTEGER PRIMARY KEY);
        """)
        fixture = trace["fixture"]
        with db:
            db.executemany(
                "INSERT INTO usage VALUES (?,0)",
                [(i,) for i in range(fixture["chain_depth"])],
            )
        for step in trace["steps"]:
            with db:
                db.execute("BEGIN IMMEDIATE")
                if step["op"] == "revoke_root_and_ack":
                    db.execute("INSERT INTO revoked VALUES (0)")
                    result = "revoked_root"
                elif step["op"] == "claim":
                    if db.execute("SELECT 1 FROM revoked").fetchone():
                        result = "revoked"
                    else:
                        inserted = db.execute(
                            "INSERT INTO attempt VALUES (?, 'claimed') ON CONFLICT(nonce) DO NOTHING",
                            (step["nonce"],),
                        ).rowcount
                        result = "claimed" if inserted else "replay"
                elif step["op"] == "complete_indeterminate":
                    changed = db.execute(
                        "UPDATE attempt SET status='indeterminate' WHERE nonce=? AND status='claimed'",
                        (step["nonce"],),
                    ).rowcount
                    assert changed == 1
                    result = "indeterminate"
                elif step["op"] != "accept":
                    raise ValueError(step["op"])
                elif db.execute("SELECT 1 FROM revoked").fetchone():
                    result = "revoked"
                elif db.execute(
                    "SELECT 1 FROM receipt WHERE nonce=?", (step["nonce"],)
                ).fetchone():
                    result = "replay"
                elif db.execute(
                    "SELECT 1 FROM usage WHERE spend + ? > ?",
                    (step["amount"], fixture["spend_limit_per_envelope"]),
                ).fetchone():
                    result = "spend_ceiling_exceeded"
                else:
                    db.execute(
                        "INSERT INTO receipt VALUES (?,?)",
                        (step["nonce"], step["amount"]),
                    )
                    db.execute("UPDATE usage SET spend=spend+?", (step["amount"],))
                    result = "accepted"
            if "attempts" in step:
                assert (
                    dict(db.execute("SELECT nonce,status FROM attempt"))
                    == step["attempts"]
                )
            assert result == step["result"], (step, result)
            assert db.execute("SELECT count(*) FROM receipt").fetchone() == (
                step["accepted"],
            )
            assert (
                db.execute("SELECT spend FROM usage").fetchall()
                == [(step["spend_per_hop"],)] * fixture["chain_depth"]
            )
    finally:
        db.close()
