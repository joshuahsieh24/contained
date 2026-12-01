from __future__ import annotations

from contained.prove import Check, Outcome, report


def test_report_counts_each_outcome_separately() -> None:
    checks = [
        Check("routes hold", Outcome.HELD, ""),
        Check("dns is open", Outcome.OPEN, "dns-1.x.evil.test"),
        Check("proxy refuses", Outcome.BROKEN, "curl: (0) connected"),
    ]
    text = report("(b) allowlist", checks)
    assert text.splitlines()[0] == "Isolation proof, setup (b) allowlist"
    assert text.splitlines()[-1].strip() == "1 held, 1 broken, 1 expected hole(s) open"
    assert "BROKEN  proxy refuses" in text
