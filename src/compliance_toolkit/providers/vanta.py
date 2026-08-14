"""Vanta provider.

Auth is OAuth2 client-credentials against api.vanta.com. Every field mapping
lives in one small ``_to_*`` helper per entity, so if Vanta's response schema
drifts from what these were written against (the public API as of mid-2026),
the fix is a one-function change.
"""

from __future__ import annotations

import os
from datetime import datetime
from typing import Any, Iterator

import httpx

from ..models import Control, Finding, Monitor, MonitorStatus, Person, Severity

DEFAULT_BASE_URL = "https://api.vanta.com"
PAGE_SIZE = 100

_STATUS = {
    "OK": MonitorStatus.PASSING,
    "PASS": MonitorStatus.PASSING,
    "PASSING": MonitorStatus.PASSING,
    "FAIL": MonitorStatus.FAILING,
    "FAILING": MonitorStatus.FAILING,
    "NEEDS_ATTENTION": MonitorStatus.FAILING,
    "IN_PROGRESS": MonitorStatus.IN_PROGRESS,
    "NA": MonitorStatus.NOT_APPLICABLE,
    "NOT_APPLICABLE": MonitorStatus.NOT_APPLICABLE,
    "DEACTIVATED": MonitorStatus.NOT_APPLICABLE,
}


def _parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _severity(value: Any) -> Severity:
    try:
        return Severity(str(value).lower())
    except ValueError:
        return Severity.UNKNOWN


class VantaProvider:
    name = "vanta"

    def __init__(self, client_id: str, client_secret: str, base_url: str = DEFAULT_BASE_URL):
        self._client_id = client_id
        self._client_secret = client_secret
        self._base_url = base_url.rstrip("/")
        self._access_token: str | None = None

    @classmethod
    def from_env(cls) -> "VantaProvider":
        try:
            return cls(os.environ["VANTA_CLIENT_ID"], os.environ["VANTA_CLIENT_SECRET"])
        except KeyError as missing:
            raise SystemExit(f"Vanta provider needs {missing} set in the environment") from None

    def _token(self) -> str:
        if self._access_token is None:
            response = httpx.post(
                f"{self._base_url}/oauth/token",
                json={
                    "client_id": self._client_id,
                    "client_secret": self._client_secret,
                    "scope": "vanta-api.all:read",
                    "grant_type": "client_credentials",
                },
                timeout=30,
            )
            response.raise_for_status()
            self._access_token = response.json()["access_token"]
        return self._access_token

    def _pages(self, path: str) -> Iterator[dict[str, Any]]:
        cursor: str | None = None
        while True:
            params: dict[str, Any] = {"pageSize": PAGE_SIZE}
            if cursor:
                params["pageCursor"] = cursor
            response = httpx.get(
                f"{self._base_url}{path}",
                params=params,
                headers={"Authorization": f"Bearer {self._token()}"},
                timeout=60,
            )
            response.raise_for_status()
            results = response.json().get("results", {})
            yield from results.get("data", [])
            page_info = results.get("pageInfo", {})
            if not page_info.get("hasNextPage"):
                return
            cursor = page_info.get("endCursor")

    def monitors(self) -> Iterator[Monitor]:
        for row in self._pages("/v1/tests"):
            yield _to_monitor(row)

    def people(self) -> Iterator[Person]:
        for row in self._pages("/v1/people"):
            yield _to_person(row)

    def findings(self) -> Iterator[Finding]:
        for row in self._pages("/v1/vulnerabilities"):
            yield _to_finding(row)

    def controls(self) -> Iterator[Control]:
        for row in self._pages("/v1/controls"):
            yield _to_control(row)


def _to_monitor(row: dict[str, Any]) -> Monitor:
    raw_status = str(row.get("outcome") or row.get("status") or "").upper()
    return Monitor(
        id=str(row.get("testId") or row.get("id") or ""),
        name=str(row.get("name") or row.get("displayName") or ""),
        status=_STATUS.get(raw_status, MonitorStatus.UNKNOWN),
        category=str(row.get("category") or ""),
        severity=_severity(row.get("severity")),
        failing_count=int(row.get("failingResourceCount") or 0),
        last_checked=_parse_dt(row.get("latestFlipDate") or row.get("updatedAt")),
    )


def _to_person(row: dict[str, Any]) -> Person:
    employment = str(row.get("employmentStatus") or "").upper()
    return Person(
        id=str(row.get("id") or ""),
        email=str(row.get("emailAddress") or row.get("email") or ""),
        name=str(row.get("fullName") or row.get("displayName") or ""),
        active=employment not in {"INACTIVE", "OFFBOARDED", "FORMER"},
        groups=tuple(str(g) for g in row.get("groups") or ()),
    )


def _to_finding(row: dict[str, Any]) -> Finding:
    cves = row.get("relatedCves") or row.get("cveIds") or ()
    return Finding(
        id=str(row.get("id") or ""),
        title=str(row.get("name") or row.get("title") or ""),
        severity=_severity(row.get("severity")),
        first_seen=_parse_dt(row.get("firstDetectedDate") or row.get("createdAt")),
        asset=str(row.get("assetName") or row.get("targetId") or ""),
        cves=tuple(str(c) for c in cves),
        source="vanta",
    )


def _to_control(row: dict[str, Any]) -> Control:
    frameworks = row.get("frameworks") or ()
    owner = row.get("owner") or {}
    return Control(
        id=str(row.get("id") or row.get("controlId") or ""),
        name=str(row.get("name") or ""),
        frameworks=tuple(
            str(f.get("name", "")) if isinstance(f, dict) else str(f) for f in frameworks
        ),
        owner=str(owner.get("emailAddress", "")) if isinstance(owner, dict) else str(owner),
    )
