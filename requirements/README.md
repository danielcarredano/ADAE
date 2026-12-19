# Dependency locks

Docker images and GitHub workflows install third-party Python dependencies from hash-checked locks. Library metadata in `pyproject.toml` still declares supported version ranges for users installing ADAE. The checkout is installed without fetching build dependencies; the pinned Hatchling backend builds the local source.

Refresh locks with `bash tools/compile-dependency-locks.sh` using uv. Review version and hash changes, run the affected jobs, and regenerate the locks whenever Python dependency inputs change. The base lock is for wheel smoke tests and the release SBOM; the host lock is for runtime images; the CI lock covers all extras and test tools; the release lock covers build and SBOM tools. The proof lock also takes the original proof constraints as input. The ContextForge example lock in `examples/contextforge_plugin/requirements.txt` pins cpex for the `contextforge-example` CI job.

The Worker workflow uses the npm bundled with the exact Node version in `.node-version` and installs with `npm ci`. Validate the Worker lockfile, dependency audit, tests, and Wrangler dry run when updating Node.

