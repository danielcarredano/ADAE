<!-- coderabbit-ai-generated:v1 -->

# Reproduce the ADAE proof pack

From a clean checkout of PR #20, run `make proof-pack`. This needs Linux containers, Docker, Make, Git, Bash and Python 3. Setup downloads pinned container images and Python dependencies. The measured runners use no external network. The database is disposable. The measured source is the committed tree.

Find `scorecard.json` and `scorecard.md` in `build/proof-pack/`. A nonzero exit means the pack did not pass; use results only from a completed invocation. The scorecard records the revision, installed package versions, stage times and observed latency. Timing varies with hardware, image caches, storage and load.

The soak schedules five concurrent ledger authorizations every 100 ms for two minutes: one tenant races to exhaust a shared spend ceiling, and another has its parent delegation revoked halfway through. It verifies committed rows and spend, and compares client file descriptor counts before opening and after closing the pool. This exercises the database with synthetic identity assertions. It does not exercise that transaction behind a live SPIRE transport. The verifier runs in a separate network-disabled container with synthetic witness keys, without the database socket. The parser campaign uses bounded inputs with known expected outcomes; passing instances do not establish arbitrary-input safety.
