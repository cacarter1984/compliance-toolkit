from __future__ import annotations

from datetime import timedelta

from compliance_toolkit.models import Severity
from compliance_toolkit.reports import posture, sla
from conftest import NOW


def test_posture_counts_and_orders_failing_worst_first(provider):
    report = posture.build(provider.monitors())
    assert report.total == 5
    assert report.by_status["failing"] == 2
    assert report.failing[0].severity is Severity.CRITICAL
    assert report.pass_rate == 1 / 3  # 1 passing of 3 graded (passing+failing)


def test_posture_text_render(provider):
    text = posture.to_text(posture.build(provider.monitors()))
    assert "pass rate 33.3%" in text
    assert "Production DB publicly accessible" in text


def test_sla_flags_only_overdue_findings(provider):
    report = sla.build(provider.findings(), now=NOW)
    assert [b.finding.id for b in report.breaches] == ["f1"]  # 40d critical vs 14d SLA
    assert report.on_track == 1  # 10d high within 30d SLA
    assert report.undated == 1


def test_sla_policy_override(provider):
    lenient = {sev: 365 for sev in Severity}
    report = sla.build(provider.findings(), now=NOW, policy=lenient)
    assert not report.breaches


def test_sla_breach_sorts_most_overdue_first(provider):
    strict = {Severity.CRITICAL: 1, Severity.HIGH: 5, Severity.MEDIUM: 5, Severity.LOW: 5}
    report = sla.build(provider.findings(), now=NOW, policy=strict)
    overdue = [b.overdue_days for b in report.breaches]
    assert overdue == sorted(overdue, reverse=True)


def test_finding_age_uses_days(provider):
    f1 = next(iter(provider.findings()))
    assert f1.age_days(NOW + timedelta(days=2)) == 42
