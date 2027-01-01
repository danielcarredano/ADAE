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
