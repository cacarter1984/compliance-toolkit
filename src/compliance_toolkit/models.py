"""Normalized domain model shared by every provider and report.

A provider translates its platform's API responses into these types once;
everything downstream (reports, exports, the MCP server) is platform-agnostic.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class MonitorStatus(StrEnum):
    PASSING = "passing"
    FAILING = "failing"
    IN_PROGRESS = "in_progress"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.UNKNOWN: 4,
}

# Days a finding of each severity may stay open before it breaches SLA.
# Findings with UNKNOWN severity never breach; they surface via `ctk export`.
DEFAULT_SLA_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 14,
    Severity.HIGH: 30,
    Severity.MEDIUM: 90,
    Severity.LOW: 180,
}


@dataclass(frozen=True, slots=True)
class Monitor:
    """An automated platform check (a Vanta "test", a Drata "monitor")."""

    id: str
    name: str
    status: MonitorStatus
    category: str = ""
    severity: Severity = Severity.UNKNOWN
    failing_count: int = 0
    last_checked: datetime | None = None


@dataclass(frozen=True, slots=True)
class Person:
    id: str
    email: str
    name: str
    active: bool = True
    groups: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Finding:
    """A vulnerability or failed-check finding with an SLA clock."""

    id: str
    title: str
    severity: Severity
    first_seen: datetime | None = None
    asset: str = ""
    cves: tuple[str, ...] = ()
    source: str = ""

    def age_days(self, now: datetime) -> int | None:
        if self.first_seen is None:
            return None
        return (now - self.first_seen).days


@dataclass(frozen=True, slots=True)
class Control:
    id: str
    name: str
    frameworks: tuple[str, ...] = ()
    owner: str = ""
