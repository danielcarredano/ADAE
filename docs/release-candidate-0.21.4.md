# ADAE 0.21.4rc1 review notes

The release candidate integrates the counter ownership branch, freshness profile,
Docker pin and the AMEP outcome example. The AMEP tools remain research examples.
Use the published 0.21.3 release to reproduce the December 30 assessment.

## Compatibility checks

- A multi-audience root needs a declared owner, even when the child narrows
  to a single service. Review the [host settings](production-host-integration-v1.md)
  before updating. No process can prove global ownership from local configuration.
- A cached revocation view is stale at the maximum age. In Go, configure
  MaxCacheAgeSeconds explicitly. Zero now disables reuse. The five-second
  profile adapter sets its value explicitly. Test both languages with the 38
  status and acknowledgement cases. The acknowledgement lifetime is separate.
- Test clean wheel and source installations, the migrated database, the
  two-audience call and spend races, and the signed receipt checks. Before
  promotion, reproduce on Windows and the containerized SPIRE walkthrough.
  Require separate review of the final integrated diff.

## Staged governance policy

The repository templates specify the desired state. The project has not
activated them as part of this candidate. The governance tests validate job
names and role separation. They cannot confirm that GitHub enforces the policy.

1. Export active repository and inherited rules. Confirm the actual CI check
   names and GitHub Actions source on a normal main-targeting PR. Ensure an
   independent reviewer can approve and a squash merge can carry the DCO trailer.
2. Evaluate the [main policy](../.github/rulesets/main-branch.json) with the
   existing protection still in place. Require one independent approval,
   dismissal of stale approvals, last-push review, resolved threads, all 15
   checks, CodeQL scanning and the sign-off pattern. Confirm both positive
   and negative review paths before activating the replacement. Verify the
   effective rule set again after activation.
3. Validate the designated release identity and supported actor types on the
   repository. Keep [creation](../.github/rulesets/release-tag-creation.json)
   separate from [update and deletion protection](../.github/rulesets/release-tags.json).
   The release creator gets no exception for rewriting version tags.
   Retire legacy exceptions only after the replacement protections work.
4. If effective rules differ, stop promotion. Preserve the previous verified
   protections during rollback. Do not test policy changes on real version tags.
