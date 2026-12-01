"""Rate limiting (the G3 mitigation): a visitor is cut off after RATE_PER_MIN checks per minute."""
import importlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_rate_limit_blocks_after_limit(monkeypatch):
    monkeypatch.setenv("RATE_PER_MIN", "5")
    sys.path.insert(0, os.path.join(ROOT, "frontend"))
    app = importlib.reload(importlib.import_module("client_app"))
    results = [app.allowed("203.0.113.7") for _ in range(7)]
    assert results == [True] * 5 + [False] * 2
    assert app.allowed("198.51.100.1") is True      # other visitors are not affected
