# Draft message for SPIFFE community review

**Suggested venue:** SPIFFE Slack, starting in the community or specification discussion area. Ask a maintainer which channel is appropriate before cross-posting.

**Message:**

Hi everyone — I’m sharing an early protocol proposal for review: **Agent Delegation Attestation and Cascading Revocation (ADAE)**.

The problem we are exploring is how a workload identity (for example, a SPIFFE ID authenticated by an X.509-SVID) can be bound to a separate, cryptographically verifiable application authority chain when one agent delegates work to another. The proposal combines:

- multi-hop Ed25519-signed delegation with strict parent binding and monotonic attenuation of actions, resources, audience, validity, hop depth, call count, and spend;
- terminal-delegatee proof of possession bound to the exact request and, when configured, the authenticated transport certificate;
- tenant-scoped, typed cascading revocation with ordered consumer acknowledgements and a fail-closed freshness check;
- signed action receipts and independently verifiable transparency evidence; and
- an optional two-party responsibility statement for cross-organization delegation.

ADAE is intended to consume SPIFFE/SPIRE workload identities, not to replace or change SPIFFE or the Workload API. The current proposal is an independent, early-stage draft; it is **not** an IETF standard, a SPIFFE/SPIRE project, or endorsed by either community.

I would especially value feedback on the workload-identity boundary, trust-domain/tenant mapping, revocation semantics, and whether this belongs in an existing standards effort or should remain an implementation profile. I’m looking for technical criticism and interoperability guidance before proposing any formal adoption path.

Repository and draft source: https://github.com/shshhsdans-alt/ADAE/tree/milestone/0.22-open-conformance/ietf

The IETF-facing document is being prepared as RFCXML v3 for an Informational individual submission. No customer deployment or production rollout is being proposed here.

Thanks for taking a look.
