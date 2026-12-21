"""The package must import on platforms without fcntl, such as Windows."""

from __future__ import annotations

import importlib
import sys

import pytest


def test_x509_crl_imports_without_fcntl(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "fcntl", None)
    monkeypatch.delitem(sys.modules, "ada_ledger.x509_crl", raising=False)
    module = importlib.import_module("ada_ledger.x509_crl")
    assert module.fcntl is None
