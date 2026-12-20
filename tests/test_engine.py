"""Comprehensive test suite for alcoa_dq v1.2.0 (determinism, tamper detection, QA scoring, concurrency, CLI)."""

from __future__ import annotations

import json
import multiprocessing
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

from alcoa_dq.engine import (
    PlatformLockUnsupportedError,
    RecoveryRequiredError,
    audit_inventory,
    clean_inventory,
    verify_audit_trail,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXED_AS_OF = "2030-01-01T00:00:00Z"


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
                "last_reviewed": "2029-11-20",
            },
            {
                "system_id": "HIST-002",
                "asset_number": 1002,
                "name": "Process Historian",
                "gxp_impact": "indirect",
                "owner": "Automation Lead",
                "status": "validated",
                "last_reviewed": "2029-11-20",
            },
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_clean_inventory(path: Path, last_reviewed: str = "2029-11-20") -> None:
    payload = {
        "meta": {"site_id": "PLANT-CLEAN-01", "total_systems": 1},
        "systems": [
            {
                "system_id": "EMS-001",
                "asset_number": 1001,
                "name": "Cleanroom EMS",
                "gxp_impact": "direct",
                "owner": "QA Lead",
                "status": "validated",
                "last_reviewed": last_reviewed,
            }
        ],
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _worker_apply(inv_str: str, audit_str: str, actor: str, q: multiprocessing.Queue) -> None:
    try:
        res = clean_inventory(Path(inv_str), audit_root=Path(audit_str), actor=actor, apply=True, as_of=FIXED_AS_OF)
        q.put(("ok", res["write_status"], res["changes_count"]))
    except Exception as exc:  # pragma: no cover
        q.put(("err", type(exc).__name__, str(exc)))


# ── 1. Core WAL, dry-run, idempotency, and clean-file fairness ──

def test_dry_run_creates_zero_files_or_dirs(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    orig = inv.read_text(encoding="utf-8")

    res = clean_inventory(inv, audit_root=audit_root, apply=False, as_of=FIXED_AS_OF)
    assert res["mode"] == "dry-run"
    assert res["write_status"] == "dry_run"
    assert res["tx_id"] is None
    assert res["changes_count"] == 4
    assert res["backup_dir"] is None
    assert not audit_root.exists()
    assert inv.read_text(encoding="utf-8") == orig


def test_clean_inventory_without_clean_history_scores_100(tmp_path: Path) -> None:
    inv = tmp_path / "clean.json"
    _write_clean_inventory(inv, last_reviewed="2029-12-15")
    rep = audit_inventory(inv, audit_root=tmp_path / "empty_audit", as_of=FIXED_AS_OF)
    assert rep.status == "ok"
    assert rep.overall_score == 100.0
    assert rep.evidence_status == "NO_CLEAN_HISTORY"
    assert rep.hard_cap_applied is False


def test_apply_writes_wal_backup_and_verifies_tip(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    res = clean_inventory(inv, audit_root=audit_root, actor="qa-engineer", apply=True, as_of=FIXED_AS_OF)
    assert res["mode"] == "apply"
    assert res["write_status"] == "committed"
    assert res["quality_status"] == "ok"
    assert res["evidence_status"] == "VERIFIED"
    assert res["changes_count"] == 4
    assert res["after_score"] == 100.0
    assert res["pre_sha256"] != res["post_sha256"]

    ver = verify_audit_trail(audit_root, inventory_path=inv)
    assert ver["evidence_status"] == "VERIFIED"
    assert ver["inventory_checked"] is True
    assert ver["inventory_matches_tip"] is True
    assert ver["backup_errors"] == 0
    assert ver["orphan_backup_dirs"] == 0

    # Without inventory_path, verify must explicitly mark inventory_checked=False
    ver_no_inv = verify_audit_trail(audit_root)
    assert ver_no_inv["inventory_checked"] is False
    assert ver_no_inv["inventory_matches_tip"] is None


def test_second_apply_is_idempotent(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    r1 = clean_inventory(inv, audit_root=audit_root, actor="qa-1", apply=True, as_of=FIXED_AS_OF)
    assert r1["write_status"] == "committed"

    r2 = clean_inventory(inv, audit_root=audit_root, actor="qa-2", apply=True, as_of=FIXED_AS_OF)
    assert r2["write_status"] == "no_changes"
    assert r2["changes_count"] == 0
    assert r2["tx_id"] is None
    assert len(list(audit_root.glob("alcoa-clean-*.jsonl"))) == 1


def test_same_second_runs_produce_distinct_tx_ids(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    r1 = clean_inventory(inv, audit_root=audit_root, actor="qa-1", apply=True, as_of=FIXED_AS_OF)

    _write_dirty_inventory(inv)
    r2 = clean_inventory(inv, audit_root=audit_root, actor="qa-2", apply=True, as_of=FIXED_AS_OF)
    assert r1["tx_id"] != r2["tx_id"]
    ver = verify_audit_trail(audit_root, inventory_path=inv)
    assert ver["evidence_status"] == "VERIFIED"
    assert ver["trail_files"] == 2
    assert ver["backup_dirs"] == 2


# ── 2. Date / Timezone / Calendar / Stale-Day Boundaries ──

@pytest.mark.parametrize(
    "review_date,expect_stale",
    [
        ("2029-10-04", False),  # 89 days before 2030-01-01
        ("2029-10-03", False),  # 90 days (boundary passes for age <= 90)
        ("2029-10-02", True),   # 91 days (stale)
        ("2029-10-02T22:00:00-05:00", False),  # offset shifts to 2029-10-03 UTC -> 90 days!
        ("2029-10-03T01:00:00+05:00", True),   # offset shifts to 2029-10-02 UTC -> 91 days!
    ],
)
def test_stale_day_and_timezone_offset_boundaries(tmp_path: Path, review_date: str, expect_stale: bool) -> None:
    inv = tmp_path / "inv.json"
    _write_clean_inventory(inv, last_reviewed=review_date)
    rep = audit_inventory(inv, stale_days=90, as_of=FIXED_AS_OF)
    has_stale = any("exceeding 90-day" in f for f in rep.fails)
    assert has_stale is expect_stale


def test_leap_year_valid_and_impossible_calendar_date_blocked(tmp_path: Path) -> None:
    inv_leap = tmp_path / "leap.json"
    _write_clean_inventory(inv_leap, last_reviewed="2028-02-29")
    rep_leap = audit_inventory(inv_leap, stale_days=90, as_of="2028-04-01T00:00:00Z")
    assert rep_leap.status == "ok" and rep_leap.overall_score == 100.0

    inv_bad = tmp_path / "bad_date.json"
    _write_clean_inventory(inv_bad, last_reviewed="2029-02-31")
    rep_bad = audit_inventory(inv_bad, stale_days=90, as_of=FIXED_AS_OF)
    assert rep_bad.hard_cap_applied is True
    assert rep_bad.overall_score is not None and rep_bad.overall_score <= 70.0
    assert any("invalid calendar last_reviewed" in b for b in rep_bad.remaining_blockers)


def test_future_review_date_triggers_hard_cap(tmp_path: Path) -> None:
    inv = tmp_path / "future.json"
    _write_clean_inventory(inv, last_reviewed="2030-01-02")
    rep = audit_inventory(inv, as_of=FIXED_AS_OF)
    assert rep.hard_cap_applied is True
    assert any("future last_reviewed" in b for b in rep.remaining_blockers)


# ── 3. Strict JSON Parsing, Bool Trap, Empty Systems, Casing Parity ──

def test_bool_rejected_in_asset_number_and_total_systems(tmp_path: Path) -> None:
    inv = tmp_path / "bools.json"
    inv.write_text(
        json.dumps({
            "meta": {"site_id": "PLANT-01", "total_systems": True},
            "systems": [
                {
                    "system_id": "EMS-001",
                    "asset_number": True,
                    "name": "EMS",
                    "gxp_impact": "direct",
                    "owner": "QA",
                    "status": "validated",
                    "last_reviewed": "2029-12-01",
                }
            ],
        }),
        encoding="utf-8",
    )
    rep = audit_inventory(inv, as_of=FIXED_AS_OF)
    assert any("meta.total_systems=True" in f for f in rep.fails)
    assert any("asset_number non-int/bool" in f for f in rep.fails)


def test_duplicate_json_keys_and_nonfinite_rejected(tmp_path: Path) -> None:
    dup = tmp_path / "dup.json"
    dup.write_text('{"meta": {"site_id": "A", "site_id": "B"}, "systems": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON key"):
        audit_inventory(dup, as_of=FIXED_AS_OF)

    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"meta": {"site_id": "A", "total_systems": NaN}, "systems": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="non-finite"):
        audit_inventory(nan_file, as_of=FIXED_AS_OF)


def test_empty_systems_and_non_dict_record_are_not_scorable(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"meta": {"site_id": "PLANT-01", "total_systems": 0}, "systems": []}), encoding="utf-8")
    rep_empty = audit_inventory(empty, as_of=FIXED_AS_OF)
    assert rep_empty.status == "not_scorable"
    assert rep_empty.overall_score is None

    bad_rec = tmp_path / "badrec.json"
    bad_rec.write_text(json.dumps({"meta": {"site_id": "PLANT-01", "total_systems": 1}, "systems": ["not-a-dict"]}), encoding="utf-8")
    rep_bad = audit_inventory(bad_rec, as_of=FIXED_AS_OF)
    assert rep_bad.status == "not_scorable"
    assert rep_bad.overall_score is None


def test_whitespace_direct_cannot_evade_owner_hard_cap_and_leading_zeros_preserved(tmp_path: Path) -> None:
    inv = tmp_path / "ws.json"
    inv.write_text(
        json.dumps({
            "meta": {"site_id": "PLANT-01", "total_systems": 1},
            "systems": [
                {
                    "system_id": "MES-001",
                    "asset_number": "0042",
                    "name": "eBR",
                    "gxp_impact": " Direct ",
                    "owner": "   ",
                    "status": "VALIDATED",
                    "last_reviewed": "2029-12-01",
                }
            ],
        }),
        encoding="utf-8",
    )
    rep = audit_inventory(inv, as_of=FIXED_AS_OF)
    assert rep.hard_cap_applied is True
    assert any("missing accountable owner" in b for b in rep.remaining_blockers)
    assert any("non-canonical gxp_impact" in f for f in rep.fails)

    res = clean_inventory(inv, audit_root=tmp_path / "audit", actor="qa", apply=True, as_of=FIXED_AS_OF)
    assert res["changes_count"] == 2  # only gxp_impact + status normalized
    cleaned = json.loads(inv.read_text(encoding="utf-8"))
    assert cleaned["systems"][0]["asset_number"] == "0042"  # leading zero preserved!


# ── 4. Adversarial Tamper, Crash Recovery & Concurrency Tests ──

def test_hash_strip_bypass_is_blocked_in_strict_mode(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)

    trail = Path(res["trail_path"])
    lines = [json.loads(ln) for ln in trail.read_text(encoding="utf-8").splitlines()]
    lines[1].pop("entry_hash", None)
    lines[1].pop("prev_hash", None)
    trail.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    ver_strict = verify_audit_trail(audit_root, strict_chain=True)
    assert ver_strict["evidence_status"] == "BLOCK"
    assert ver_strict["broken_chains"] == 1

    # Even in legacy mode, downstream hash chain breaks and unhashed count is reported
    ver_legacy = verify_audit_trail(audit_root, strict_chain=False)
    assert ver_legacy["legacy_unhashed_records"] == 1


def test_backup_tamper_orphan_backup_empty_trail_and_inventory_drift_detected(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)

    # 1. Tamper backup file bytes
    bfile = Path(res["backup_dir"]) / "inventory.json"
    orig_backup = bfile.read_bytes()
    bfile.write_bytes(orig_backup + b" ")
    ver_b = verify_audit_trail(audit_root)
    assert ver_b["evidence_status"] == "BLOCK"
    assert ver_b["backup_errors"] >= 1
    bfile.write_bytes(orig_backup)

    # 2. Orphan backup directory
    orphan = audit_root / "alcoa-clean-20300101-000000-deadbeef"
    orphan.mkdir()
    ver_o = verify_audit_trail(audit_root)
    assert ver_o["evidence_status"] == "HOLD"
    assert ver_o["orphan_backup_dirs"] == 1
    orphan.rmdir()

    # 3. Empty JSONL trail file
    empty_t = audit_root / "alcoa-clean-20300101-000001-cafebabe.jsonl"
    empty_t.write_text("   \n", encoding="utf-8")
    ver_e = verify_audit_trail(audit_root)
    assert ver_e["evidence_status"] == "BLOCK"
    assert ver_e["empty_trail_files"] == 1
    empty_t.unlink()

    # 4. Out-of-band inventory modification detected by tip verification
    inv.write_text(inv.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    ver_tip = verify_audit_trail(audit_root, inventory_path=inv)
    assert ver_tip["evidence_status"] == "BLOCK"
    assert ver_tip["inventory_matches_tip"] is False


def test_crash_mid_write_blocks_subsequent_apply_until_recovery(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)

    with mock.patch("alcoa_dq.engine.atomic_write_json", side_effect=OSError("simulated power loss")):
        with pytest.raises(OSError, match="simulated power loss"):
            clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)

    ver = verify_audit_trail(audit_root)
    assert ver["uncommitted_txs"] == 1
    assert ver["evidence_status"] == "HOLD"

    rep = audit_inventory(inv, audit_root=audit_root, as_of=FIXED_AS_OF)
    assert rep.hard_cap_applied is True
    assert rep.overall_score is not None and rep.overall_score <= 70.0

    with pytest.raises(RecoveryRequiredError, match="RECOVERY_REQUIRED"):
        clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)


def test_apply_refused_without_platform_lock_by_default(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    _write_dirty_inventory(inv)
    with mock.patch("alcoa_dq.engine.fcntl", None):
        with pytest.raises(PlatformLockUnsupportedError):
            clean_inventory(inv, audit_root=tmp_path / "audit", actor="qa", apply=True, as_of=FIXED_AS_OF)


def test_two_processes_racing_different_audit_roots_serialize_cleanly(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    _write_dirty_inventory(inv)
    q: multiprocessing.Queue = multiprocessing.Queue()
    p1 = multiprocessing.Process(target=_worker_apply, args=(str(inv), str(tmp_path / "audit1"), "w1", q))
    p2 = multiprocessing.Process(target=_worker_apply, args=(str(inv), str(tmp_path / "audit2"), "w2", q))
    p1.start()
    p2.start()
    p1.join(timeout=15)
    p2.join(timeout=15)
    results = [q.get(timeout=5), q.get(timeout=5)]
    statuses = sorted(r[1] for r in results)
    assert statuses == ["committed", "no_changes"]


# ── 5. CLI Subprocess Exit Codes (0 / 1 / 2) & 5-Minute Repro Script ──

def test_cli_exit_codes_0_1_2(tmp_path: Path) -> None:
    clean_inv = tmp_path / "clean.json"
    _write_clean_inventory(clean_inv, last_reviewed="2029-12-01")

    # RC 0: clean audit
    r0 = subprocess.run(
        [sys.executable, "-m", "alcoa_dq", "audit", str(clean_inv), "--as-of", FIXED_AS_OF],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    assert r0.returncode == 0
    assert json.loads(r0.stdout)["status"] == "ok"

    # RC 1: dirty audit
    dirty_inv = tmp_path / "dirty.json"
    _write_dirty_inventory(dirty_inv)
    r1 = subprocess.run(
        [sys.executable, "-m", "alcoa_dq", "audit", str(dirty_inv), "--as-of", FIXED_AS_OF],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    assert r1.returncode == 1

    # RC 2: bad --as-of & missing file & missing audit_root on verify
    r2_date = subprocess.run(
        [sys.executable, "-m", "alcoa_dq", "audit", str(clean_inv), "--as-of", "2029-02-31"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    assert r2_date.returncode == 2

    r2_verify = subprocess.run(
        [sys.executable, "-m", "alcoa_dq", "verify", str(tmp_path / "does-not-exist")],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    assert r2_verify.returncode == 2


def test_five_minute_repro_script_passes_end_to_end() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "examples" / "repro.py")],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["repro_verdict"] == "PASS"
    assert out["sequence_rcs"] == [1, 1, 0]
    assert out["hash_strip_tamper_detected"] is True


def test_trailing_record_after_commit_and_duplicate_tx_id_rejected(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)
    trail = Path(res["trail_path"])
    orig_text = trail.read_text(encoding="utf-8")

    # Duplicate tx_id across two files
    dup_trail = audit_root / "alcoa-clean-99991231-235959-ffffffff.jsonl"
    dup_trail.write_text(orig_text, encoding="utf-8")
    ver_dup = verify_audit_trail(audit_root)
    assert ver_dup["evidence_status"] == "BLOCK"
    assert any("duplicate tx_id" in e for e in ver_dup["errors"])
    dup_trail.unlink()

    # Trailing record after tx_commit (even if properly chained!)
    lines = [json.loads(ln) for ln in orig_text.splitlines() if ln.strip()]
    last = lines[-1]
    from alcoa_dq.engine import _chain_entry
    extra = _chain_entry(
        {
            "ts": "2030-01-01T00:00:01Z",
            "tx_id": last["tx_id"],
            "event": "tx_commit",
            "actor": "attacker",
            "actor_verified": False,
            "file": "inventory.json",
            "pre_sha256": last["pre_sha256"],
            "post_sha256": last["post_sha256"],
            "committed_changes": last["committed_changes"],
        },
        last["entry_hash"],
        last["seq"] + 1,
    )
    trail.write_text(orig_text + json.dumps(extra) + "\n", encoding="utf-8")
    ver_extra = verify_audit_trail(audit_root)
    assert ver_extra["evidence_status"] == "BLOCK"
    assert any("orphan or duplicate tx_commit" in e for e in ver_extra["errors"])


def test_symlink_inventory_and_symlink_audit_root_rejected(tmp_path: Path) -> None:
    real_inv = tmp_path / "real.json"
    _write_clean_inventory(real_inv)
    sym_inv = tmp_path / "sym.json"
    sym_inv.symlink_to(real_inv)
    with pytest.raises(ValueError, match="symlink"):
        audit_inventory(sym_inv, as_of=FIXED_AS_OF)

    real_dir = tmp_path / "real_audit"
    real_dir.mkdir()
    sym_dir = tmp_path / "sym_audit"
    sym_dir.symlink_to(real_dir)
    ver = verify_audit_trail(sym_dir)
    assert ver["evidence_status"] == "BLOCK"


def test_frozen_expected_reports_match_byte_for_byte(tmp_path: Path) -> None:
    work_inv = tmp_path / "inventory.json"
    work_trail = tmp_path / "trail"
    work_inv.write_bytes((REPO_ROOT / "examples" / "repro-dirty-inventory.json").read_bytes())

    before = audit_inventory(work_inv, as_of=FIXED_AS_OF).to_dict()
    expected_before = json.loads((REPO_ROOT / "examples" / "expected-audit-before.json").read_text(encoding="utf-8"))
    assert before == expected_before

    clean_inventory(work_inv, audit_root=work_trail, actor="repro-demo", apply=True, as_of=FIXED_AS_OF)
    after = audit_inventory(work_inv, audit_root=work_trail, as_of=FIXED_AS_OF).to_dict()
    expected_after = json.loads((REPO_ROOT / "examples" / "expected-audit-after.json").read_text(encoding="utf-8"))
    assert after == expected_after


def test_p0_symlink_backup_is_blocked_and_sha256_filename_verified(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)

    # 1. Symlink backup dir inside audit_root MUST trigger BLOCK (not HOLD)
    ext_dir = tmp_path / "outside"
    ext_dir.mkdir()
    sym_bdir = audit_root / "alcoa-clean-20300101-000000-11223344"
    sym_bdir.symlink_to(ext_dir)
    ver_sym = verify_audit_trail(audit_root)
    assert ver_sym["evidence_status"] == "BLOCK"
    assert ver_sym["backup_errors"] >= 1
    sym_bdir.unlink()

    # 2. Tampered filename inside .sha256 file MUST trigger BLOCK
    sfile = Path(res["backup_dir"]) / "inventory.json.sha256"
    orig_sha = sfile.read_text(encoding="utf-8")
    digest = orig_sha.split()[0]
    sfile.write_text(f"{digest}  wrong-file.json\n", encoding="utf-8")
    ver_sha = verify_audit_trail(audit_root)
    assert ver_sha["evidence_status"] == "BLOCK"
    assert ver_sha["backup_errors"] >= 1
    sfile.write_text(orig_sha, encoding="utf-8")


def test_p0_tx_begin_missing_pre_sha256_blocked_and_crash_after_replace_blocks_apply(tmp_path: Path) -> None:
    inv = tmp_path / "inventory.json"
    audit_root = tmp_path / "audit"
    _write_dirty_inventory(inv)
    res = clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)
    trail = Path(res["trail_path"])

    # Simulate crash AFTER atomic_write_json succeeded but BEFORE tx_commit was appended
    lines = [ln for ln in trail.read_text(encoding="utf-8").splitlines() if ln.strip()]
    trail.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    ver_crash = verify_audit_trail(audit_root, inventory_path=inv)
    assert ver_crash["uncommitted_txs"] == 1
    assert ver_crash["evidence_status"] == "BLOCK"  # inventory_checked + no committed tip -> BLOCK
    with pytest.raises(RecoveryRequiredError, match="RECOVERY_REQUIRED"):
        clean_inventory(inv, audit_root=audit_root, actor="qa", apply=True, as_of=FIXED_AS_OF)

    # Strict mode rejects tx_begin missing pre_sha256 even if hash-chained
    from alcoa_dq.engine import GENESIS_HASH, _chain_entry
    bad_root = tmp_path / "bad_pre"
    bad_root.mkdir()
    bad_tx = "20300101-000000-abcdef01"
    rec = _chain_entry(
        {"ts": "2030-01-01T00:00:00Z", "tx_id": bad_tx, "event": "tx_begin", "actor": "a", "actor_verified": False, "file": "inventory.json"},
        GENESIS_HASH, 0,
    )
    (bad_root / f"alcoa-clean-{bad_tx}.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8")
    ver_bad = verify_audit_trail(bad_root, strict_chain=True)
    assert ver_bad["evidence_status"] == "BLOCK"
    assert any("missing or invalid pre_sha256" in e for e in ver_bad["errors"])
