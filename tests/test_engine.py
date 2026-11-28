"""Unit tests for alcoa_dq.engine (v1.1.0 write-ahead + hash-chain + concurrency)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from alcoa_dq.engine import audit_inventory, clean_inventory, verify_audit_trail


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
    assert res["tx_id"] is None
    assert res["changes_count"] == 4
    assert res["backup_dir"] is None
    assert inv.read_text(encoding="utf-8") == orig


def test_apply_writes_wal_before_mutation_and_valid_hash_chain(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    res = clean_inventory(inv, audit_root=audit_root, actor="qa-engineer", apply=True)
    assert res["mode"] == "apply"
    assert res["tx_id"] is not None
    assert res["changes_count"] == 4
    assert res["pre_sha256"] and res["post_sha256"] and res["pre_sha256"] != res["post_sha256"]
    assert res["after_score"] == 100.0
    assert Path(res["backup_dir"]).is_dir()
    assert (Path(res["backup_dir"]) / "inventory.json.sha256").exists()

    lines = Path(res["trail_path"]).read_text(encoding="utf-8").splitlines()
    # tx_begin + 4 mutations + tx_commit = 6 chained records
    assert len(lines) == 6
    events = [json.loads(line)["event"] for line in lines]
    assert events == ["tx_begin", "mutation", "mutation", "mutation", "mutation", "tx_commit"]
    first_mut = json.loads(lines[1])
    assert first_mut["actor"] == "qa-engineer"
    assert first_mut["actor_verified"] is False
    assert first_mut["entry_hash"] and first_mut["prev_hash"]

    ver = verify_audit_trail(audit_root)
    assert ver["invalid_records"] == 0
    assert ver["broken_chains"] == 0
    assert ver["uncommitted_txs"] == 0
    assert ver["valid_records"] == 6


def test_crash_mid_write_is_detected_as_uncommitted_tx(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    with mock.patch("alcoa_dq.engine.atomic_write_json", side_effect=OSError("simulated power loss")):
        with pytest.raises(OSError, match="simulated power loss"):
            clean_inventory(inv, audit_root=audit_root, actor="qa-engineer", apply=True)

    ver = verify_audit_trail(audit_root)
    assert ver["trail_files"] == 1
    assert ver["uncommitted_txs"] == 1
    assert ver["broken_chains"] == 0

    rep = audit_inventory(inv, audit_root=audit_root)
    assert rep.hard_cap_applied is True
    assert rep.overall_score <= 70.0
    assert any("uncommitted write-ahead transactions" in f for f in rep.fails)


def test_tampered_audit_trail_breaks_hash_chain(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa-engineer", apply=True)

    trail = Path(res["trail_path"])
    raw = trail.read_text(encoding="utf-8")
    trail.write_text(raw.replace("qa-engineer", "tampered-user", 1), encoding="utf-8")

    ver = verify_audit_trail(audit_root)
    assert ver["broken_chains"] == 1
    assert ver["invalid_records"] >= 1

    rep = audit_inventory(inv, audit_root=audit_root)
    assert rep.hard_cap_applied is True
    assert rep.overall_score <= 70.0


def test_same_second_runs_produce_distinct_tx_ids(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    r1 = clean_inventory(inv, audit_root=audit_root, actor="qa-1", apply=True)

    # Re-dirty and run immediately within the same second
    _write_dirty_inventory(inv)
    r2 = clean_inventory(inv, audit_root=audit_root, actor="qa-2", apply=True)

    assert r1["tx_id"] != r2["tx_id"]
    assert r1["trail_path"] != r2["trail_path"]
    assert r1["backup_dir"] != r2["backup_dir"]
    ver = verify_audit_trail(audit_root)
    assert ver["trail_files"] == 2
    assert ver["backup_dirs"] == 2
    assert ver["broken_chains"] == 0
    assert ver["uncommitted_txs"] == 0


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
    assert "not a regulatory GMP compliance score" in rep.scoring_disclaimer
