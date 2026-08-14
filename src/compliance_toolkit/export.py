"""Date-partitioned JSONL snapshots of everything the provider exposes.

Output lands in ``<out>/snapshot_date=YYYY-MM-DD/<entity>.jsonl`` — hive-style
partitioning that loads directly into DuckDB, BigQuery, or Athena. Run it
daily and posture history becomes a SQL query.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .providers.base import ComplianceProvider


def _json_default(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def snapshot(
    provider: ComplianceProvider,
    out_dir: Path,
    now: datetime | None = None,
) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    day = f"{now:%Y-%m-%d}"
    target = out_dir / f"snapshot_date={day}"
    target.mkdir(parents=True, exist_ok=True)

    entities = {
        "monitors": provider.monitors(),
        "people": provider.people(),
        "findings": provider.findings(),
        "controls": provider.controls(),
    }
    counts: dict[str, int] = {}
    for entity, rows in entities.items():
        path = target / f"{entity}.jsonl"
        count = 0
        with path.open("w", encoding="utf-8") as handle:
            for row in rows:
                record = {"snapshot_date": day, "provider": provider.name, **asdict(row)}
                handle.write(json.dumps(record, default=_json_default) + "\n")
                count += 1
        counts[entity] = count
    return counts
