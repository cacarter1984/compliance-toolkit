"""SLA as code: findings older than policy allows, most overdue first.

Designed to gate a pipeline — ``ctk sla`` exits non-zero when anything is in
breach, so a scheduled CI job doubles as continuous SLA enforcement with an
audit trail of green runs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable

from ..models import DEFAULT_SLA_DAYS, Finding, Severity


@dataclass(frozen=True)
class Breach:
    finding: Finding
    age_days: int
    sla_days: int

    @property
    def overdue_days(self) -> int:
        return self.age_days - self.sla_days


@dataclass(frozen=True)
class SlaReport:
    breaches: tuple[Breach, ...]
    on_track: int
    undated: int


def build(
    findings: Iterable[Finding],
    now: datetime | None = None,
    policy: dict[Severity, int] | None = None,
) -> SlaReport:
    now = now or datetime.now(timezone.utc)
    policy = policy or DEFAULT_SLA_DAYS
    breaches: list[Breach] = []
    on_track = 0
    undated = 0
    for finding in findings:
        age = finding.age_days(now)
        if age is None:
            undated += 1
            continue
        limit = policy.get(finding.severity)
        if limit is not None and age > limit:
            breaches.append(Breach(finding, age, limit))
        else:
            on_track += 1
    breaches.sort(key=lambda b: b.overdue_days, reverse=True)
    return SlaReport(tuple(breaches), on_track, undated)


def to_text(report: SlaReport) -> str:
    header = (
        f"{len(report.breaches)} finding(s) past SLA · "
        f"{report.on_track} on track · {report.undated} with no first-seen date"
    )
    lines = [header]
    for breach in report.breaches:
        f = breach.finding
        asset = f" · {f.asset}" if f.asset else ""
        cves = f" · {', '.join(f.cves)}" if f.cves else ""
        lines.append(
            f"  [{f.severity:>8}] {f.title} — {breach.age_days}d old,"
            f" SLA {breach.sla_days}d ({breach.overdue_days}d overdue){asset}{cves}"
        )
    return "\n".join(lines)
