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
