# Interop vectors for three draft-ezell-01 questions

Status: informative. Created for test only. These files are alpha work. Nobody outside the project has reviewed them.

The draft is [draft-ezell-wimse-delegation-interop-profile-01](https://www.ietf.org/archive/id/draft-ezell-wimse-delegation-interop-profile-01.txt). It is an individual Internet-Draft. The WIMSE working group has not adopted it.

The draft author answered questions about -01 on 2026-12-22. He invited test vectors for three cases. These files hold them.

| File | Case |
|---|---|
| `status-unknown-vs-revocation-stale.json` | (a) Stale status data against malformed or missing or future-dated status data |
| `child-unrecognized-constraint-key.json` | (b) A child token with a constraint key the parent did not authorize or the PEP does not implement |
| `sub-mismatch.json` | (c) A `sub` value that changes between hops |

## What each vector holds

- `wimse_input`: the input in the draft's terms. Tokens are shown as claim sets. Signatures are omitted.
- `draft_01_expected`: the outcome the -01 text gives. Where -01 gives two answers the vector lists both as candidates.
- `author_clarified_02_expected`: the outcome the author stated for -02. `same_as_draft_01` means no change. These values restate correspondence. They are not draft text. The -02 draft is not published.
- `adae`: what ADAE does today. `applicable: false` means ADAE has no matching input. Otherwise the vector gives the nearest ADAE input, the ADAE code path and the result of running it.

## Results in short

- (a) ADAE rejects stale, malformed, missing and future-dated status data with one error class. It has no code that separates `revocation_stale` from `status_unknown`. ADAE accepts status whose age equals the limit. The draft treats that as stale.
- (b) ADAE rejects an unknown delegation payload member as `envelope_malformed`. Its argument-constraint sidecar rejects an unknown constraint type and a child rule the parent did not authorize. None of these results carries a draft reason code. ADAE has no translation mode.
- (c) Not applicable. ADAE carries no per-hop `sub`. This is different by design: the root is pinned with `expected_root_issuer`. No ADAE result is claimed.

## Regenerate and check

```
python scripts/generate_wimse_ezell_author_vectors.py
pytest -q tests/test_wimse_ezell_author_vectors.py
```

The output is deterministic. The test checks that the committed files match the generator. It also runs ADAE again from each recorded input and compares the result.
