# ADAE argument-constraint vectors

The signed test corpus is in [conformance/argument-constraints-v1/vectors.json](../../conformance/argument-constraints-v1/vectors.json). It contains a synthetic, two-hop adae-delegation/1 chain, a signed adae-argument-constraints/1 companion chain, its trusted test root public key and permit/deny request cases.

Run it without network access:

~~~bash
python tools/argument_constraints/run.py
python tools/argument_constraints/run.py --json
~~~

The runner independently verifies the base delegation chain at the corpus's fixed test timestamp before evaluating each argument-constraint case. The private test signing keys are not included in the corpus. All identities, resource names and tool calls are synthetic; these vectors must never be used as production trust material.
