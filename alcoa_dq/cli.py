"""Minimal stdlib-only CLI for gxp-alcoa-data-quality-kit (audit | clean | verify)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .engine import (
    PlatformLockUnsupportedError,
    RecoveryRequiredError,
    audit_inventory,
    clean_inventory,
    verify_audit_trail,
)


def _print_json(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m alcoa_dq",
        description="GxP ALCOA+ operational data quality triage & local hash-chained audit trail kit (reference implementation).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", help="Audit an inventory JSON file without modifying it.")
    p_audit.add_argument("inventory", type=Path, help="Path to inventory JSON file.")
    p_audit.add_argument("--audit-root", type=Path, default=None, help="Optional audit trail directory.")
    p_audit.add_argument("--stale-days", type=int, default=90, help="Periodic review window in days (default: 90).")
    p_audit.add_argument("--as-of", type=str, default=None, help="Deterministic ISO-8601 UTC date or timestamp.")
    p_audit.add_argument("--allow-legacy", action="store_true", help="Allow legacy v1.0 unhashed trail lines.")

    p_clean = sub.add_parser("clean", help="Preview (default dry-run) or apply deterministic mechanical fixes.")
    p_clean.add_argument("inventory", type=Path, help="Path to inventory JSON file.")
    p_clean.add_argument("--audit-root", type=Path, required=True, help="Directory for write-ahead audit trail & backups.")
    p_clean.add_argument("--actor", type=str, default=None, help="Unauthenticated caller label (actor_verified=false).")
    p_clean.add_argument("--stale-days", type=int, default=90, help="Periodic review window in days (default: 90).")
    p_clean.add_argument("--as-of", type=str, default=None, help="Deterministic ISO-8601 UTC date or timestamp.")
    p_clean.add_argument("--apply", action="store_true", help="Apply mechanical fixes atomically with WAL + backup.")

    p_verify = sub.add_parser("verify", help="Verify write-ahead hash-chained trails and backup SHA-256 digests.")
    p_verify.add_argument("audit_root", type=Path, help="Directory containing alcoa-clean-*.jsonl and backup folders.")
    p_verify.add_argument("--inventory", type=Path, default=None, help="Optional inventory file to verify against latest committed tip.")
    p_verify.add_argument("--allow-legacy", action="store_true", help="Allow legacy v1.0 unhashed trail lines.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    try:
        if args.command == "audit":
            rep = audit_inventory(
                args.inventory,
                audit_root=args.audit_root,
                stale_days=args.stale_days,
                as_of=args.as_of,
                strict_chain=not args.allow_legacy,
            )
            _print_json(rep.to_dict())
            if rep.status == "not_scorable":
                return 2
            if rep.status == "ok" and not rep.fails:
                return 0
            return 1

        if args.command == "clean":
            res = clean_inventory(
                args.inventory,
                audit_root=args.audit_root,
                actor=args.actor,
                apply=args.apply,
                stale_days=args.stale_days,
                as_of=args.as_of,
            )
            _print_json(res)
            if res["quality_status"] == "ok" and not res["after_fails"]:
                return 0
            return 1

        if args.command == "verify":
            if not args.audit_root.exists():
                sys.stderr.write(f"error: audit_root does not exist: {args.audit_root}\n")
                return 2
            if args.inventory is not None and not args.inventory.exists():
                raise FileNotFoundError(f"inventory does not exist: {args.inventory}")
            res = verify_audit_trail(
                args.audit_root,
                strict_chain=not args.allow_legacy,
                inventory_path=args.inventory,
            )
            _print_json(res)
            return 0 if res["evidence_status"] == "VERIFIED" else 1

    except (
        FileNotFoundError,
        IsADirectoryError,
        PermissionError,
        OSError,
        ValueError,
        json.JSONDecodeError,
        RecoveryRequiredError,
        PlatformLockUnsupportedError,
    ) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
