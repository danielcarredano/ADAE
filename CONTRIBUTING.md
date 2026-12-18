# Contributing to ADAE

Thank you for helping. ADAE is security software, so the bar for changes is careful review, tests that try to break things, and documentation that says exactly what is and is not enforced.

By participating you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security issues

Do **not** open a public issue or pull request for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Developer Certificate of Origin (DCO)

ADAE is licensed under [Apache-2.0](LICENSE). We do not use a CLA. Instead, every commit must carry a `Signed-off-by` line certifying the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

Add the line with `git commit -s`. It must match the commit author:

```
Signed-off-by: Your Name <you@example.com>
```

You may use your GitHub no-reply address. To fix commits you already made on your branch: `git rebase --signoff main`, then push to your branch.

Contributions are accepted under Apache-2.0 (section 5 of the license), including its patent grant.

## Development setup

Requirements: Python 3.11+, and Docker (or a local PostgreSQL 17 instance) for the database tests.

```bash
python -m venv .venv && . .venv/bin/activate
make install
make lint
make test
```

For database integration, set `ADA_TEST_DATABASE_URL` to an empty, disposable PostgreSQL 17 database before running `make test`, or pass the URL as `TEST_DB_URL` to `make test-pg`. The quickstart migrates its `adae` database for the demo; use a separate database for tests. The Supabase layout check in [CI](.github/workflows/ci.yml) provisions and tests a separate migrated schema using `ADA_TEST_BASE_DATABASE_URL`.

See the [README quickstart](README.md#quickstart) for the full local environment.

## What a good pull request looks like

- **Small and focused.** One logical change per pull request. Large stacked changes are hard for outsiders to review and trust.
- **Tests that attack.** For every security-relevant behaviour, add a negative test that shows the attack is rejected (escalation, replay, tampering, cross-tenant access, revocation bypass), not only the happy path.
- **Fail closed.** New error paths must reject. Never default to allow when a check cannot be completed.
- **Specs move with code.** A change to a wire format updates `docs/protocol-profile-*.md`, `schemas/*.json` and the tests in the same pull request. An incompatible change needs a new version identifier (for example `adae-delegation/2`). Run `python tools/check_delegation_schema.py`.
- **SQL.** Migrations are append-only (never edit a merged migration). `SECURITY DEFINER` functions must pin `SET search_path = pg_catalog, pg_temp` and schema-qualify every table and function, including pgcrypto calls (`extensions.digest`) or use built-ins such as `pg_catalog.sha256`. Grant `EXECUTE` only to the role that needs it.
- **Honest docs.** If something is a library capability but not enforced on the default request path, say so. Update `docs/threat-model.md` when you change a trust boundary or mitigation.
- **Dependencies.** Avoid new runtime dependencies. If one is needed, explain why in the pull request; CI runs `pip-audit` and dependency review.
- **No secrets or real identifiers** in code, tests, fixtures or docs.

## AI assistance

AI coding and review tools have assisted in developing ADAE, including code, tests and documentation. The maintainer is responsible for every merged change, whatever tools helped write it. Changes must pass CI. Independent review is not yet in place. Contributors may use AI tools under the same rule: you must understand, test and be able to explain everything you submit, and your `Signed-off-by` line certifies it as your contribution. Do not commit tool-specific markers or agent planning files.

## Review and merge

- `main` is protected: changes land through pull requests that pass the `test` check. CODEOWNERS are requested automatically.
- Maintainers squash or rebase-merge; keep the sign-off in the final commit message.
- Signed commits (GPG, SSH or Sigstore gitsign) are encouraged.

## Releases

See [RELEASING.md](RELEASING.md).
