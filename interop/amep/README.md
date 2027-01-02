# AMEP delegation-continuity cross-reading

This folder evaluates the AMEP delegation-continuity vectors with the ADAE verifiers. The vectors are in w3c-cg/agent-identity#8. This run used that pull request at `92cdd29`. ADAE was at `25b2abe`.

ADAE does not read AMEP packets. `amep_to_adae.py` translates each packet into ADAE delegation hops and revocation inputs. It then calls `verify_delegation_chain` and `compute_revocation_cascade` and the ledger freshness check. The translation rules are in the docstring of the script.

## Run

```
git clone --branch delegation-continuity-folder https://github.com/stafordtituss/agent-identity.git
pip install -e .
python interop/amep/amep_to_adae.py agent-identity/test-materials/delegation-continuity
```

## Result at 92cdd29

| Result | Count |
|---|---|
| Agree | 13 |
| Diverge | 8 |
| No ADAE input | 6 |

Per-vector results are in `results-92cdd29.json`.

Four divergences concern structural attenuation. ADAE has no containment rule for wildcard or deny scopes and no effect-class field. Four divergences concern a revocation between the claim and the commit. ADAE judges revocation at receipt and has no commit record. Six vectors depend on approvals or effect records or observer independence. ADAE has no input for them.

## Limits

This is one run by the ADAE author through an adapter the ADAE author wrote. It is not an independent check. Hops are re-signed with fixed ADAE test keys and AMEP signatures are not verified. The outcome mapping reads `preserved` as allow and both `violated` and `unresolved` as deny.

## Adapter v4 at eeeeacf

`amep_to_adae_v4.py` reads the 32 vectors of w3c-cg/agent-identity#8 at `eeeeacf`. It adds commit records and commit ordering against a hop's revocation. Its translation rules T1 to T12 are in the docstring of the script.

v4 needs code from two open draft pull requests. The delegation checks come from #52 on branch `delegation-v2-scope-containment` at `3c30e2d`. The commit record module comes from #53 on branch `commit-record-v1` at `230a544`. Neither is merged.

### Run

Run from a checkout of this branch.

```
git clone --branch delegation-continuity-folder https://github.com/stafordtituss/agent-identity.git
git -C agent-identity checkout eeeeacf
git clone --branch delegation-v2-scope-containment https://github.com/danielcarredano/ADAE.git adae-52
pip install -e adae-52
git clone --branch commit-record-v1 https://github.com/danielcarredano/ADAE.git adae-53
ADAE_COMMIT_RECORD=adae-53/src/ada_ledger/commit_record.py python interop/amep/amep_to_adae_v4.py agent-identity/test-materials/delegation-continuity
```

Add `--strict-null` to read a missing clock_skew as no stated precision for every commit key.

### Result at eeeeacf

| Result | Default | --strict-null |
|---|---|---|
| Agree | 26 | 25 |
| Diverge | 0 | 1 |
| Not expressible | 6 | 6 |

Per-vector results for the default run are in `results-v4-eeeeacf.json`. The five commit-record vectors all agree. With `--strict-null` the vector `revoked-after-the-action` diverges.

### Limits of v4

The log-order vector agrees only by rule T12. The adapter checks AMEP digests and inclusion paths against the checkpoint root. It does not check checkpoint or witness signatures. The two acceptance-only twins agree only by rule T11. No commit record there means unresolved. This is one run by the ADAE author through an adapter the ADAE author wrote. It is not an independent check.
