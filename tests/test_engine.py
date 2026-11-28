"""Unit tests for alcoa_dq.engine."""

from __future__ import annotations

import json
from pathlib import Path

from alcoa_dq.engine import audit_inventory, clean_inventory


def _write_dirty_inventory(path: Path) -> None:
    payload = {
        "meta": {"site_id": "PLANT-DEMO-01", "total_systems": 1},
        "systems": [
            {
                "system_id": "EMS-001",
                "asset_number": "1001",
                "name": "Cleanroom EMS",
                "gxp_impact": "Direct",
                "owner": "QA Lead",
                "status": "Validated",
                "last_reviewed": "2026-11-20",
            },
            {
                "system_id": "HIST-002",
                "asset_number": 1002,
                "name": "Process Historian",
                "gxp_impact": "indirect",
                "owner": "Automation Lead",
                "status": "validated",
                "last_reviewed": "2026-11-20",
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_dry_run_never_mutates(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    _write_dirty_inventory(inv)
    orig = inv.read_text(encoding="utf-8")
    res = clean_inventory(inv, audit_root=tmp_path / "audit", apply=False)
    assert res["mode"] == "dry-run"
    assert res["changes_count"] == 4
    assert res["backup_dir"] is None
    assert inv.read_text(encoding="utf-8") == orig


def test_apply_writes_backup_sha256_and_jsonl_trail(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    res = clean_inventory(inv, audit_root=audit_root, actor="qa-engineer", apply=True)
    assert res["mode"] == "apply"
    assert res["changes_count"] == 4
    assert res["after_score"] == 100.0
    assert Path(res["backup_dir"]).is_dir()
    assert (Path(res["backup_dir"]) / "inventory.json.sha256").exists()
    lines = Path(res["trail_path"]).read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4
    rec = json.loads(lines[0])
    assert rec["actor"] == "qa-engineer"
    assert {"ts", "file", "record_id", "field", "old", "new", "reason"}.issubset(rec.keys())


def test_hard_cap_enforced_when_direct_gxp_owner_missing(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps({
            "meta": {"site_id": "PLANT-01", "total_systems": 1},
            "systems": [
                {
                    "system_id": "MES-001",
                    "asset_number": 2001,
                    "name": "Electronic Batch Record",
                    "gxp_impact": "direct",
                    "owner": "",
                    "status": "validated",
                    "last_reviewed": "2026-11-20",
                }
            ],
        }),
        encoding="utf-8",
    )
    rep = audit_inventory(inv)
    assert rep.hard_cap_applied is True
    assert rep.overall_score <= 70.0
