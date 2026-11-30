# ADAE — Agent Delegation Attestation Engine

This repository is the second-account transfer target for the standalone ADAE project.

## Complete project archive

The complete source tree, tests, SQL migrations, schema baseline, documentation, and handoff artifacts are stored as 13 ordered Base64 text segments under `handoff/`.

Reconstruct the original gzip archive from the repository root:

```bash
cat handoff/adae-full-project.tar.gz.b64.part-* | base64 -d > adae-full-project.tar.gz
sha256sum adae-full-project.tar.gz
# Expected SHA-256: e61c8d5fd3ec7ab817d462e326a5ccdb71db70395ce71c7426710763d480003b
mkdir -p adae
tar -xzf adae-full-project.tar.gz -C adae
```

The archive was created from the verified ADAE workspace. Virtual environments and disposable Python/test caches were excluded. No production database was changed.

## CI status

No GitHub Actions workflow is included in this destination repository yet. That avoids immediately triggering the previous account's Actions runner/billing blocker, but it does not prove that this second account has Actions billing or runner capacity. CI can be enabled after verifying the second account's billing and spending settings.

## Project status at transfer

- Source and tests were locally verified before transfer.
- The prior source repository and its history remain unchanged.
- This repository is a transfer destination; no production deployment or database migration has been performed.
