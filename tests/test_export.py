from __future__ import annotations

import json

from compliance_toolkit.export import snapshot
from conftest import NOW


def test_snapshot_writes_partitioned_jsonl(tmp_path, provider):
    counts = snapshot(provider, tmp_path, now=NOW)
    assert counts == {"monitors": 5, "people": 3, "findings": 3, "controls": 1}

    day_dir = tmp_path / f"snapshot_date={NOW:%Y-%m-%d}"
    lines = (day_dir / "findings.jsonl").read_text().splitlines()
    assert len(lines) == 3
    record = json.loads(lines[0])
    assert record["provider"] == "fake"
    assert record["snapshot_date"] == f"{NOW:%Y-%m-%d}"
    assert record["severity"] == "critical"
