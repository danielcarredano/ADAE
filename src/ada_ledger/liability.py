"""Deprecated alias module for :mod:`ada_ledger.cross_org_responsibility`.

ADAE 0.21 exposed cross-organization statements under "liability" names. The
statements record which organizations signed which terms for a hop; they do not
by themselves establish legal liability, so the Python API now uses
"responsibility" names. This module keeps the 0.21 import path and names
working. The aliases are the same objects, so ``except LiabilityStatementError``
still catches :class:`ResponsibilityStatementError`. New code should import from
:mod:`ada_ledger.cross_org_responsibility`.

The signed wire profile ``adae-liability-statement/1`` is unchanged.
"""
from __future__ import annotations

from .cross_org_responsibility import (
    CONTENT_TYPE,
    PROFILE,
    ResponsibilityStatementError,
    Tagged,
    VerifiedResponsibilityStatement,
    cbor_decode,
    cbor_encode,
    sign_responsibility_statement,
    statement_payload,
    terms_digest,
    verify_responsibility_statement,
)

LiabilityStatementError = ResponsibilityStatementError
VerifiedLiabilityStatement = VerifiedResponsibilityStatement
sign_liability_statement = sign_responsibility_statement
verify_liability_statement = verify_responsibility_statement

__all__ = [
    "CONTENT_TYPE",
    "PROFILE",
    "LiabilityStatementError",
    "Tagged",
    "VerifiedLiabilityStatement",
    "cbor_decode",
    "cbor_encode",
    "sign_liability_statement",
    "statement_payload",
    "terms_digest",
    "verify_liability_statement",
]
