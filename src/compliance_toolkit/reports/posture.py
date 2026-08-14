"""Point-in-time posture: what is failing right now, worst first."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Iterable

from ..models import SEVERITY_ORDER, Monitor, MonitorStatus


@dataclass(frozen=True)
class PostureReport:
    total: int
    by_status: dict[str, int]
    failing: tuple[Monitor, ...]

    @property
    def pass_rate(self) -> float:
        passing = self.by_status.get(MonitorStatus.PASSING.value, 0)
        graded = passing + self.by_status.get(MonitorStatus.FAILING.value, 0)
        return passing / graded if graded else 1.0


def build(monitors: Iterable[Monitor]) -> PostureReport:
    rows = list(monitors)
    failing = sorted(
        (m for m in rows if m.status is MonitorStatus.FAILING),
        key=lambda m: (SEVERITY_ORDER[m.severity], m.name),
    )
    return PostureReport(
        total=len(rows),
        by_status=dict(Counter(m.status.value for m in rows)),
        failing=tuple(failing),
    )


def to_text(report: PostureReport) -> str:
    lines = [f"{report.total} monitors · pass rate {report.pass_rate:.1%}"]
    for status, count in sorted(report.by_status.items()):
        lines.append(f"  {status:<15} {count}")
    if report.failing:
        lines.append("")
        lines.append("Failing, worst first:")
        for monitor in report.failing:
            suffix = f" · {monitor.failing_count} resources" if monitor.failing_count else ""
            lines.append(f"  [{monitor.severity:>8}] {monitor.name}{suffix}")
    return "\n".join(lines)
