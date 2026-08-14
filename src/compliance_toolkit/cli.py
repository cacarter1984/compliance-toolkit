from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from . import export as export_mod
from .models import DEFAULT_SLA_DAYS, Severity
from .providers import get_provider
from .reports import access_review, posture, sla


def _json_default(value: object) -> str:
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _print(payload: object, text: str, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, default=_json_default))
    else:
        print(text)


def _parse_sla(spec: str | None) -> dict[Severity, int]:
    policy = dict(DEFAULT_SLA_DAYS)
    if spec:
        for part in spec.split(","):
            severity, _, days = part.partition("=")
            policy[Severity(severity.strip().lower())] = int(days)
    return policy


def cmd_posture(args: argparse.Namespace) -> int:
    report = posture.build(get_provider(args.provider).monitors())
    _print(asdict(report), posture.to_text(report), args.json)
    return 0


def cmd_sla(args: argparse.Namespace) -> int:
    report = sla.build(
        get_provider(args.provider).findings(),
        policy=_parse_sla(args.sla),
    )
    _print(asdict(report), sla.to_text(report), args.json)
    return 1 if report.breaches else 0


def cmd_access_review(args: argparse.Namespace) -> int:
    out = Path(args.out or f"access-review-{datetime.now(timezone.utc):%Y-%m-%d}.csv")
    count = access_review.write_csv(out, get_provider(args.provider).people(), args.system)
    print(f"Wrote {count} rows to {out}")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    counts = export_mod.snapshot(get_provider(args.provider), Path(args.out))
    for entity, count in counts.items():
        print(f"  {entity:<10} {count}")
    print(f"Snapshot written under {args.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    default_sla = ",".join(f"{s}={d}" for s, d in DEFAULT_SLA_DAYS.items())
    parser = argparse.ArgumentParser(
        prog="ctk",
        description="Platform-agnostic compliance reporting (Vanta, Drata).",
    )
    parser.add_argument(
        "--provider",
        choices=["vanta", "drata"],
        help="compliance platform (default: $CTK_PROVIDER)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("posture", help="monitor pass/fail summary, worst failures first")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_posture)

    s = sub.add_parser("sla", help="findings past remediation SLA (exit 1 if any)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--sla", metavar="SEV=DAYS,...", help=f"override policy (default {default_sla})")
    s.set_defaults(func=cmd_sla)

    a = sub.add_parser("access-review", help="scaffold an access-review CSV from platform people")
    a.add_argument("--system", default="identity-provider", help="system label for the worksheet")
    a.add_argument("--out", help="output CSV path (default access-review-<date>.csv)")
    a.set_defaults(func=cmd_access_review)

    e = sub.add_parser("export", help="date-partitioned JSONL snapshot of all entities")
    e.add_argument("--out", default="snapshots", help="output directory (default ./snapshots)")
    e.set_defaults(func=cmd_export)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
