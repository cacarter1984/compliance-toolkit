"""Scaffold a quarterly access-review worksheet from the platform's people.

Produces a CSV with one row per person and blank reviewer columns, ready to
drop into Sheets/Excel and attach as audit evidence once filled in. Rows for
inactive people who still appear in the system are the review's highest-value
rows, so they sort to the top.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable, Iterator

from ..models import Person

COLUMNS = [
    "system",
    "email",
    "name",
    "employment",
    "groups",
    "access_still_required",
    "decision",
    "reviewer",
    "reviewed_on",
    "notes",
]


def rows(people: Iterable[Person], system: str) -> Iterator[dict[str, str]]:
    for person in sorted(people, key=lambda p: (p.active, p.email)):
        yield {
            "system": system,
            "email": person.email,
            "name": person.name,
            "employment": "active" if person.active else "INACTIVE — verify removal",
            "groups": "; ".join(person.groups),
            "access_still_required": "",
            "decision": "",
            "reviewer": "",
            "reviewed_on": "",
            "notes": "",
        }


def write_csv(path: Path, people: Iterable[Person], system: str) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        for row in rows(people, system):
            writer.writerow(row)
            count += 1
    return count
