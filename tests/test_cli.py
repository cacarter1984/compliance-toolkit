from __future__ import annotations

import json

import pytest

from compliance_toolkit import cli
from conftest import FakeProvider


@pytest.fixture(autouse=True)
def fake_provider(monkeypatch):
    monkeypatch.setattr(cli, "get_provider", lambda name=None: FakeProvider())


def test_posture_text(capsys):
    assert cli.main(["posture"]) == 0
    out = capsys.readouterr().out
    assert "5 monitors" in out


def test_posture_json(capsys):
    cli.main(["posture", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 5


def test_sla_exit_code_signals_breaches(capsys):
    assert cli.main(["sla"]) == 1
    assert "past SLA" in capsys.readouterr().out


def test_sla_override_clears_breaches(capsys):
    args = ["sla", "--sla", "critical=365,high=365,medium=365,low=365"]
    assert cli.main(args) == 0


def test_access_review_writes_file(tmp_path, capsys):
    out = tmp_path / "review.csv"
    assert cli.main(["access-review", "--system", "okta", "--out", str(out)]) == 0
    assert out.exists()


def test_export_writes_snapshot(tmp_path, capsys):
    assert cli.main(["export", "--out", str(tmp_path)]) == 0
    assert "monitors" in capsys.readouterr().out
