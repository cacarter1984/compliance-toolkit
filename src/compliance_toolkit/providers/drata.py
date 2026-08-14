"""Drata provider.

Auth is a bearer API key against public-api.drata.com; pagination is
page/limit. Same convention as the Vanta provider: all field mappings live in
the ``_to_*`` helpers and were written against the public API docs as of
mid-2026 — schema drift is a one-function fix.

Drata's public API exposes no standalone vulnerability feed, so
``findings()`` derives findings from failing monitors. Their SLA clock starts
at the monitor's last check (Drata doesn't report when a monitor started
failing), so ages are conservative lower bounds.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Iterator

import httpx

from ..models import Control, Finding, Monitor, MonitorStatus, Person, Severity

DEFAULT_BASE_URL = "https://public-api.drata.com"
PAGE_LIMIT = 50

_STATUS = {
    "PASSED": MonitorStatus.PASSING,
    "READY": MonitorStatus.PASSING,
    "FAILED": MonitorStatus.FAILING,
    "ISSUES_FOUND": MonitorStatus.FAILING,
    "PREPARING": MonitorStatus.IN_PROGRESS,
    "PENDING": MonitorStatus.IN_PROGRESS,
    "UNUSED": MonitorStatus.NOT_APPLICABLE,
    "DISABLED": MonitorStatus.NOT_APPLICABLE,
}

_ACTIVE_EMPLOYMENT = {"CURRENT_EMPLOYEE", "CURRENT_CONTRACTOR", "ACTIVE"}


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class DrataProvider:
    name = "drata"

    def __init__(self, api_key: str, base_url: str = DEFAULT_BASE_URL):
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")

    @classmethod
    def from_env(cls) -> "DrataProvider":
        try:
            return cls(os.environ["DRATA_API_KEY"])
        except KeyError as missing:
            raise SystemExit(f"Drata provider needs {missing} set in the environment") from None

    def _pages(self, path: str) -> Iterator[dict[str, Any]]:
        page = 1
        while True:
            response = httpx.get(
                f"{self._base_url}{path}",
                params={"page": page, "limit": PAGE_LIMIT},
                headers={"Authorization": f"Bearer {self._api_key}"},
                timeout=60,
            )
            response.raise_for_status()
            rows = response.json().get("data", [])
            yield from rows
            if len(rows) < PAGE_LIMIT:
                return
            page += 1

    def monitors(self) -> Iterator[Monitor]:
        for row in self._pages("/public/monitors"):
            yield _to_monitor(row)

    def people(self) -> Iterator[Person]:
        for row in self._pages("/public/personnel"):
            yield _to_person(row)

    def findings(self) -> Iterator[Finding]:
        for monitor in self.monitors():
            if monitor.status is MonitorStatus.FAILING:
                yield Finding(
                    id=monitor.id,
                    title=monitor.name,
                    severity=monitor.severity,
                    first_seen=monitor.last_checked,
                    asset=monitor.category,
                    source="drata:monitor",
                )

    def controls(self) -> Iterator[Control]:
        for row in self._pages("/public/controls"):
            yield _to_control(row)


def _to_monitor(row: dict[str, Any]) -> Monitor:
    raw_status = str(row.get("checkResultStatus") or row.get("status") or "").upper()
    return Monitor(
        id=str(row.get("id") or ""),
        name=str(row.get("name") or ""),
        status=_STATUS.get(raw_status, MonitorStatus.UNKNOWN),
        category=str(row.get("type") or ""),
        severity=Severity.UNKNOWN,
        last_checked=_parse_dt(row.get("lastCheck") or row.get("updatedAt")),
    )


def _to_person(row: dict[str, Any]) -> Person:
    user = row.get("user") or {}
    name = " ".join(p for p in (user.get("firstName"), user.get("lastName")) if p)
    employment = str(row.get("employmentStatus") or "").upper()
    return Person(
        id=str(row.get("id") or ""),
        email=str(user.get("email") or ""),
        name=name,
        active=employment in _ACTIVE_EMPLOYMENT if employment else True,
        groups=(),
    )


def _to_control(row: dict[str, Any]) -> Control:
    frameworks = row.get("frameworks") or ()
    owners = row.get("owners") or ()
    first_owner = owners[0] if owners else {}
    return Control(
        id=str(row.get("id") or row.get("code") or ""),
        name=str(row.get("name") or ""),
        frameworks=tuple(
            str(f.get("name", "")) if isinstance(f, dict) else str(f) for f in frameworks
        ),
        owner=str(first_owner.get("email", "")) if isinstance(first_owner, dict) else str(first_owner),
    )
