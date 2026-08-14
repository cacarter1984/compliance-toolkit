"""The interface every compliance platform must implement.

Read-only by design: this toolkit reports and exports, it never mutates
platform state. Writes (closing findings, accepting risks, editing controls)
belong behind human review, not in a cron job.
"""

from __future__ import annotations

from typing import Iterable, Protocol, runtime_checkable

from ..models import Control, Finding, Monitor, Person


@runtime_checkable
class ComplianceProvider(Protocol):
    name: str

    def monitors(self) -> Iterable[Monitor]: ...

    def people(self) -> Iterable[Person]: ...

    def findings(self) -> Iterable[Finding]: ...

    def controls(self) -> Iterable[Control]: ...
