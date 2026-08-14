from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from compliance_toolkit.models import Control, Finding, Monitor, MonitorStatus, Person, Severity

NOW = datetime.now(timezone.utc)


class FakeProvider:
    """Deterministic in-memory provider; also documents the interface."""

    name = "fake"

    def monitors(self):
        return iter(
            [
                Monitor("m1", "MFA enforced on identity provider", MonitorStatus.PASSING),
                Monitor(
                    "m2",
                    "Employee laptops encrypted",
                    MonitorStatus.FAILING,
                    category="Device",
                    severity=Severity.HIGH,
                    failing_count=3,
                ),
                Monitor(
                    "m3",
                    "Production DB publicly accessible",
                    MonitorStatus.FAILING,
                    category="Infrastructure",
                    severity=Severity.CRITICAL,
                    failing_count=1,
                ),
                Monitor("m4", "Legacy AV agent installed", MonitorStatus.NOT_APPLICABLE),
                Monitor("m5", "Background checks completed", MonitorStatus.IN_PROGRESS),
            ]
        )

    def people(self):
        return iter(
            [
                Person("p1", "avery@example.com", "Avery Quinn", active=True, groups=("eng",)),
                Person("p2", "morgan@example.com", "Morgan Reyes", active=False, groups=("eng", "admin")),
                Person("p3", "casey@example.com", "Casey Bloom", active=True),
            ]
        )

    def findings(self):
        return iter(
            [
                Finding(
                    "f1",
                    "openssl heap overflow",
                    Severity.CRITICAL,
                    first_seen=NOW - timedelta(days=40),
                    asset="api-gateway",
                    cves=("CVE-2026-0001",),
                    source="fake",
                ),
                Finding(
                    "f2",
                    "outdated base image",
                    Severity.HIGH,
                    first_seen=NOW - timedelta(days=10),
                    asset="worker",
                    source="fake",
                ),
                Finding("f3", "untriaged scanner alert", Severity.MEDIUM, source="fake"),
            ]
        )

    def controls(self):
        return iter(
            [
                Control("c1", "Access is reviewed quarterly", ("SOC 2", "ISO 27001"), "ciso@example.com"),
            ]
        )


@pytest.fixture
def provider() -> FakeProvider:
    return FakeProvider()
