# AMEP CoSAI WS4 pattern 4 packets under ADAE

`run.py` reads the JSON packets in `interop/cosai-ws4-pattern4/` of stafordtituss/amep and reports what ADAE can say about each one.
It reads AMEP data only. It runs no AMEP code. The AMEP files are not copied into this repo. `results.json` records the SHA-256 digest of each packet read.

Source of the run in `results.json`: stafordtituss/amep PR #256 at head `f92c0960611c45085359490b7f18f2dfdd2b4f40`.

## What ADAE reads

- Authorization. The mandate is mapped to one `adae-delegation/1` root envelope. ADAE's `verify_delegation_chain` checks it for the invoked action and resource at the invocation time. ADAE does not check AMEP's own signatures. The adapter re-signs the mapped grant with an ephemeral test key. Audience and budget fields that AMEP does not carry get fixed placeholder values.
- Write completion. ADAE makes no claim. ADAE has no record for a call statement signed by another operator. It has no `not_executed` or rollback record and no receipt from the tool's service. The tamper cases change only the service's record. ADAE does not read that record. So ADAE neither accepts nor rejects those tampers.

## Run

```
python tools/amep_pattern4/run.py PATH_TO/interop/cosai-ws4-pattern4 AMEP_SHA tools/amep_pattern4/results.json
```

Alpha. One author run. Not independently reviewed.

## Service outcome reader

`outcome_reader.py` reads the service's signed `not_executed` call statement (AMEP spec 5.14) as ADAE's service outcome record. The plan was agreed on stafordtituss/amep#256. ADAE's expected readings were committed first in stafordtituss/amep `f58692e` (`interop/cosai-ws4-pattern4/adae-expected.json`). This reader was written after them.

ADAE reads no effect only when all five checks hold. The statement is `not_executed` for the call. Its key is an observer key under another operator than the invoking key. `observed_by` is not used. Its Ed25519 signature verifies over the AMEP version-2 signing input. Its `invocation_digest` is the digest of the signed call with its proof. The packet holds no receipt for the call. Otherwise ADAE makes no claim. The statement's `args_digest` is not read.

The reader writes its own RFC 8785 form and signing input. It runs no AMEP code.

`outcome_results.json` records the run. All nine readings match the expected readings: no effect for p4-02 with record s-svc and no claim for the other eight. Each no claim fails at the check the expected readings name.

```
python tools/amep_pattern4/run_outcome.py PATH_TO_AMEP_REPO AMEP_SHA tools/amep_pattern4/outcome_results.json
```
