"""ADAE open conformance suite and red-team harness.

* ``conformance.vectors`` — deterministic JSON test vectors (fixed keys, fixed
  clock) for delegation envelopes, attenuation, revocation scope, binding /
  proof of possession, receipts, checkpoints and liability statements.
* ``conformance.adapter`` — the small adapter interface an implementation
  under test provides (in-process or over HTTP).
* ``conformance.runner`` — ``adae-conformance`` CLI with a machine-readable report.
* ``conformance.redteam`` — ``adae-redteam``: scripted attacks against a live
  hardened deployment (PostgreSQL), every one of which must be blocked.
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _distribution_version

try:
    # The suite ships inside the ADAE wheel, so it reports the package version.
    __version__ = _distribution_version("agent-delegation-attestation-ledger")
except PackageNotFoundError:
    __version__ = "0+unknown"
