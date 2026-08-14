from __future__ import annotations

import csv

from compliance_toolkit.reports import access_review


def test_scaffold_puts_inactive_people_first(provider):
    rows = list(access_review.rows(provider.people(), system="github"))
    assert rows[0]["email"] == "morgan@example.com"
    assert rows[0]["employment"] == "INACTIVE — verify removal"
    assert all(row["system"] == "github" for row in rows)


def test_write_csv_round_trips(tmp_path, provider):
    out = tmp_path / "review.csv"
    count = access_review.write_csv(out, provider.people(), system="aws")
    assert count == 3
    with out.open() as handle:
        parsed = list(csv.DictReader(handle))
    assert parsed[0]["groups"] == "eng; admin"
    assert set(parsed[0]) == set(access_review.COLUMNS)
