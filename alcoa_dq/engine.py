"""Core 6-dimension Data Quality evaluator and ALCOA+ reference cleaner (stdlib-only).

IMPORTANT SCOPE NOTICE:
  This module is an open-source reference implementation for GxP computerized system
  inventory data quality assessment, with SHA-256 pre-write backups and write-ahead,
  hash-chained structured change logging. It is NOT a validated GxP production system
  and does NOT replace 21 CFR Part 11 / EU GMP Annex 11 electronic signatures,
  identity authentication, or WORM/tamper-proof archival storage.

Scoring Heuristic Notice:
  The 0–100 score, <= 70 hard-cap, and >= 85 "ok" threshold are internal triage
  heuristics defined by this kit — NOT regulatory compliance criteria issued by
  FDA, EMA, PIC/S, or ISPE.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import tempfile
import uuid
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

ISO_DATE_RE = re.compile(
    r"^20\d{2}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)?$"
)
REQUIRED_RECORD_FIELDS = ("system_id", "name", "gxp_impact", "owner", "status")
VALID_GXP_IMPACT = {"direct", "indirect", "none"}
VALID_STATUS = {"validated", "in_qualification", "retired", "planned"}
SCORING_DISCLAIMER = (
    "Internal operational triage heuristic only; not a regulatory GMP compliance "
    "score from FDA, EU GMP, PIC/S, or ISPE."
)
GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class AuditTrailRecord:
    ts: str
    tx_id: str
    event: str
    actor: str
    actor_verified: bool
    file: str
    record_id: str
    field: str
    old: Any
    new: Any
    reason: str


@dataclass(frozen=True)
class DataQualityReport:
    audited_at: str
    overall_score: float
    raw_score: float
    hard_cap_applied: bool
    status: str
    records_total: int
    dimensions: dict[str, float]
    fails: list[str]
    scoring_disclaimer: str = SCORING_DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _chain_entry(payload: dict[str, Any], prev_hash: str) -> dict[str, Any]:
    body = dict(payload)
    body["prev_hash"] = prev_hash
    digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    body["entry_hash"] = digest
    return body


def _fsync_dir(directory: Path) -> None:
    try:
        dir_fd = os.open(str(directory), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


@contextlib.contextmanager
def _exclusive_audit_lock(audit_root: Path) -> Iterator[None]:
    audit_root.mkdir(parents=True, exist_ok=True)
    lock_path = audit_root / ".alcoa-clean.lock"
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically via temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
        _fsync_dir(path.parent)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def verify_audit_trail(audit_root: Path) -> dict[str, int]:
    """Verify hash-chained write-ahead JSONL trails and pre-write backup folders."""
    if not audit_root.exists():
        return {
            "trail_files": 0,
            "valid_records": 0,
            "invalid_records": 0,
            "uncommitted_txs": 0,
            "broken_chains": 0,
            "backup_dirs": 0,
        }
    trails = sorted(audit_root.glob("alcoa-clean-*.jsonl"))
    backups = sorted(p for p in audit_root.glob("alcoa-clean-*") if p.is_dir())
    required_mutation = {"ts", "tx_id", "event", "actor", "file", "record_id", "field", "old", "new", "reason"}
    valid = 0
    invalid = 0
    uncommitted = 0
    broken_chains = 0

    for trail in trails:
        prev_hash = GENESIS_HASH
        saw_begin = False
        saw_commit = False
        file_chain_broken = False
        for line in trail.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                invalid += 1
                file_chain_broken = True
                continue

            # Verify hash chain when present (v1.1+); legacy v1.0 records without chain still checked for fields
            if "entry_hash" in obj or "prev_hash" in obj:
                expected_prev = obj.get("prev_hash")
                claimed_hash = obj.get("entry_hash")
                check_copy = {k: v for k, v in obj.items() if k != "entry_hash"}
                recomputed = hashlib.sha256(_canonical_json(check_copy).encode("utf-8")).hexdigest()
                if expected_prev != prev_hash or claimed_hash != recomputed:
                    invalid += 1
                    file_chain_broken = True
                    continue
                prev_hash = claimed_hash

            ev = obj.get("event", "mutation")
            if ev == "tx_begin":
                saw_begin = True
                valid += 1
            elif ev == "tx_commit":
                saw_commit = True
                valid += 1
            elif ev == "mutation":
                if required_mutation.issubset(obj.keys()):
                    valid += 1
                else:
                    invalid += 1
            else:
                invalid += 1

        if saw_begin and not saw_commit:
            uncommitted += 1
        if file_chain_broken:
            broken_chains += 1

    return {
        "trail_files": len(trails),
        "valid_records": valid,
        "invalid_records": invalid,
        "uncommitted_txs": uncommitted,
        "broken_chains": broken_chains,
        "backup_dirs": len(backups),
    }


def audit_inventory(
    inventory_path: Path,
    *,
    audit_root: Path | None = None,
    stale_days: int = 90,
) -> DataQualityReport:
    """Evaluate 6 operational Data Quality dimensions on a JSON GxP system inventory."""
    data = json.loads(inventory_path.read_text(encoding="utf-8"))
    meta = data.get("meta") or {}
    records: list[dict[str, Any]] = data.get("systems") or []
    total = max(1, len(records))
    fails: list[str] = []

    # 1. Referential Completeness
    meta_total_mismatch = meta.get("total_systems") != len(records)
    missing_req = sum(
        1 for r in records if any(r.get(k) in (None, "") for k in REQUIRED_RECORD_FIELDS)
    )
    missing_review_date = sum(1 for r in records if not str(r.get("last_reviewed") or "").strip())
    s_ref = 100.0
    if meta_total_mismatch:
        s_ref -= 15.0
        fails.append(f"meta.total_systems={meta.get('total_systems')} != actual={len(records)}")
    if missing_req:
        s_ref -= (missing_req / total) * 50.0
        fails.append(f"records missing required fields: {missing_req}")
    if missing_review_date:
        s_ref -= (missing_review_date / total) * 20.0
        fails.append(f"records missing last_reviewed (flagged only): {missing_review_date}")
    s_ref = max(0.0, round(s_ref, 1))

    # 2. Type & Domain Consistency
    non_int_asset_tag = sum(
        1 for r in records
        if r.get("asset_number") not in (None, "") and not isinstance(r.get("asset_number"), int)
    )
    bad_impact = sum(1 for r in records if str(r.get("gxp_impact") or "").lower() not in VALID_GXP_IMPACT)
    bad_status = sum(1 for r in records if str(r.get("status") or "").lower() not in VALID_STATUS)
    bad_dates = sum(
        1 for r in records
        if str(r.get("last_reviewed") or "").strip()
        and not ISO_DATE_RE.match(str(r.get("last_reviewed")).strip())
    )
    s_type = 100.0
    s_type -= (non_int_asset_tag / total) * 40.0
    s_type -= (bad_impact + bad_status) * 10.0
    s_type -= bad_dates * 5.0
    if non_int_asset_tag:
        fails.append(f"asset_number non-int type mismatch: {non_int_asset_tag}")
    if bad_impact:
        fails.append(f"invalid gxp_impact enum: {bad_impact}")
    if bad_status:
        fails.append(f"invalid status enum: {bad_status}")
    if bad_dates:
        fails.append(f"non-ISO last_reviewed dates: {bad_dates}")
    s_type = max(0.0, round(s_type, 1))

    # 3. Ownership & Entity Parity (hard-cap if owner missing on Direct GxP systems)
    direct_missing_owner = [
        str(r.get("system_id") or "?")
        for r in records
        if str(r.get("gxp_impact") or "").lower() == "direct" and not str(r.get("owner") or "").strip()
    ]
    missing_site_id = not str(meta.get("site_id") or "").strip()
    s_entity = 100.0
    if missing_site_id:
        s_entity -= 30.0
        fails.append("meta.site_id is missing")
    if direct_missing_owner:
        s_entity -= min(70.0, len(direct_missing_owner) * 25.0)
        fails.append(f"Direct GxP systems missing accountable owner: {', '.join(direct_missing_owner)}")
    s_entity = max(0.0, round(s_entity, 1))
    entity_hard_fail = bool(missing_site_id or direct_missing_owner)

    # 4. Uniqueness & Single SSoT
    id_counts = Counter(str(r.get("system_id") or "").strip() for r in records if str(r.get("system_id") or "").strip())
    dup_ids = sorted(k for k, c in id_counts.items() if c > 1)
    s_uniq = max(0.0, round(100.0 - len(dup_ids) * 25.0, 1))
    if dup_ids:
        fails.append(f"duplicate system_id: {', '.join(dup_ids)}")
    ssot_hard_fail = bool(dup_ids)

    # 5. Freshness (flag stale periodic reviews — never fabricate dates)
    now = datetime.now(timezone.utc)
    stale_count = 0
    for r in records:
        lr = str(r.get("last_reviewed") or "").strip()
        if lr and ISO_DATE_RE.match(lr):
            dt = datetime.strptime(lr[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if (now - dt).days > stale_days:
                stale_count += 1
    s_fresh = max(0.0, round(100.0 - (stale_count / total) * 40.0 - (missing_review_date / total) * 25.0, 1))
    if stale_count:
        fails.append(f"records exceeding {stale_days}-day periodic review window: {stale_count}")

    # 6. Structured Change Traceability
    trails = verify_audit_trail(audit_root) if audit_root is not None else {
        "trail_files": 0,
        "valid_records": 0,
        "invalid_records": 0,
        "uncommitted_txs": 0,
        "broken_chains": 0,
        "backup_dirs": 0,
    }
    trail_hard_fail = trails["broken_chains"] > 0 or trails["uncommitted_txs"] > 0
    if trails["invalid_records"] > 0 or trail_hard_fail:
        penalty = trails["invalid_records"] * 20.0 + trails["broken_chains"] * 40.0 + trails["uncommitted_txs"] * 30.0
        s_alcoa = max(0.0, round(100.0 - penalty, 1))
        if trails["invalid_records"] > 0:
            fails.append(f"corrupted audit trail records: {trails['invalid_records']}")
        if trails["broken_chains"] > 0:
            fails.append(f"broken hash-chain audit trail files: {trails['broken_chains']}")
        if trails["uncommitted_txs"] > 0:
            fails.append(f"uncommitted write-ahead transactions (possible interrupted write): {trails['uncommitted_txs']}")
    elif trails["trail_files"] > 0 and trails["valid_records"] > 0 and trails["backup_dirs"] > 0:
        s_alcoa = 100.0
    else:
        s_alcoa = 80.0

    raw = round((s_ref + s_type + s_entity + s_uniq + s_fresh + s_alcoa) / 6.0, 1)
    hard_cap = entity_hard_fail or ssot_hard_fail or trail_hard_fail
    overall = min(70.0, raw) if hard_cap else raw
    status = "ok" if not hard_cap and overall >= 85.0 else "warn"

    return DataQualityReport(
        audited_at=utc_now_iso(),
        overall_score=overall,
        raw_score=raw,
        hard_cap_applied=hard_cap,
        status=status,
        records_total=len(records),
        dimensions={
            "referential_completeness": s_ref,
            "type_consistency": s_type,
            "ownership_parity": s_entity,
            "uniqueness_ssot": s_uniq,
            "freshness": s_fresh,
            "alcoa_traceability": s_alcoa,
        },
        fails=fails,
    )


def clean_inventory(
    inventory_path: Path,
    *,
    audit_root: Path,
    actor: str | None = None,
    apply: bool = False,
) -> dict[str, Any]:
    """Perform mechanical, deterministic cleaning with write-ahead hash-chained logging.

    Only normalizes provable mechanical issues (count header, numeric string IDs,
    canonical lowercase enum casing). Never fabricates owners, review dates, or GxP impact.

    Note on `actor`: caller-supplied identifier (`actor_verified=False`). This library
    does not authenticate users or replace 21 CFR Part 11 / Annex 11 electronic signatures.
    """
    actor_label = (actor or "").strip() or os.environ.get("USER") or "unauthenticated-cli"
    before = audit_inventory(inventory_path, audit_root=audit_root)
    data = json.loads(inventory_path.read_text(encoding="utf-8"))
    meta = data.setdefault("meta", {})
    records: list[dict[str, Any]] = data.get("systems") or []
    now_iso = utc_now_iso()
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    tx_id = f"{ts}-{uuid.uuid4().hex[:8]}"
    changes: list[AuditTrailRecord] = []

    if meta.get("total_systems") != len(records):
        changes.append(AuditTrailRecord(
            ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
            file=inventory_path.name, record_id="_meta",
            field="meta.total_systems", old=meta.get("total_systems"),
            new=len(records), reason="sync_total_systems_to_actual_count",
        ))
        meta["total_systems"] = len(records)

    for rec in records:
        sid = str(rec.get("system_id") or "?")
        tag = rec.get("asset_number")
        if isinstance(tag, str) and tag.strip().isdigit():
            changes.append(AuditTrailRecord(
                ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
                file=inventory_path.name, record_id=sid,
                field="asset_number", old=tag, new=int(tag.strip()),
                reason="normalize_numeric_string_asset_number_to_int",
            ))
            rec["asset_number"] = int(tag.strip())

        for enum_field, valid_set in (("gxp_impact", VALID_GXP_IMPACT), ("status", VALID_STATUS)):
            raw_val = rec.get(enum_field)
            if isinstance(raw_val, str) and raw_val.strip().lower() in valid_set and raw_val != raw_val.strip().lower():
                clean_val = raw_val.strip().lower()
                changes.append(AuditTrailRecord(
                    ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
                    file=inventory_path.name, record_id=sid,
                    field=enum_field, old=raw_val, new=clean_val,
                    reason=f"normalize_{enum_field}_canonical_lowercase",
                ))
                rec[enum_field] = clean_val

    backup_dir: Path | None = None
    trail_path: Path | None = None
    pre_sha: str | None = None
    post_sha: str | None = None

    if apply and changes:
        with _exclusive_audit_lock(audit_root):
            # 1. Pre-write backup with exclusive directory creation (collision-proof)
            backup_dir = audit_root / f"alcoa-clean-{tx_id}"
            backup_dir.mkdir(parents=True, exist_ok=False)
            backup_file = backup_dir / inventory_path.name
            shutil.copy2(inventory_path, backup_file)
            pre_sha = _sha256_file(backup_file)
            sha_file = backup_dir / f"{inventory_path.name}.sha256"
            sha_file.write_text(f"{pre_sha}  {inventory_path.name}\n", encoding="utf-8")
            _fsync_dir(backup_dir)

            # 2. Write-Ahead Audit Log BEFORE modifying target inventory (exclusive "x" create)
            trail_path = audit_root / f"alcoa-clean-{tx_id}.jsonl"
            prev_hash = GENESIS_HASH
            begin_rec = _chain_entry(
                {
                    "ts": now_iso,
                    "tx_id": tx_id,
                    "event": "tx_begin",
                    "actor": actor_label,
                    "actor_verified": False,
                    "file": inventory_path.name,
                    "pre_sha256": pre_sha,
                    "planned_changes": len(changes),
                },
                prev_hash,
            )
            prev_hash = begin_rec["entry_hash"]

            with trail_path.open("x", encoding="utf-8") as fh:
                fh.write(json.dumps(begin_rec, ensure_ascii=False) + "\n")
                for item in changes:
                    chained = _chain_entry(asdict(item), prev_hash)
                    prev_hash = chained["entry_hash"]
                    fh.write(json.dumps(chained, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            _fsync_dir(audit_root)

            # 3. Atomic target mutation
            atomic_write_json(inventory_path, data)
            post_sha = _sha256_file(inventory_path)

            # 4. Append commit marker with post-write SHA-256
            commit_rec = _chain_entry(
                {
                    "ts": utc_now_iso(),
                    "tx_id": tx_id,
                    "event": "tx_commit",
                    "actor": actor_label,
                    "actor_verified": False,
                    "file": inventory_path.name,
                    "pre_sha256": pre_sha,
                    "post_sha256": post_sha,
                    "committed_changes": len(changes),
                },
                prev_hash,
            )
            with trail_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(commit_rec, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())

    after = audit_inventory(inventory_path, audit_root=audit_root)
    return {
        "mode": "apply" if apply else "dry-run",
        "tx_id": tx_id if (apply and changes) else None,
        "changes_count": len(changes),
        "pre_sha256": pre_sha,
        "post_sha256": post_sha,
        "backup_dir": str(backup_dir) if backup_dir else None,
        "trail_path": str(trail_path) if trail_path else None,
        "before_score": before.overall_score,
        "after_score": after.overall_score,
        "scoring_disclaimer": SCORING_DISCLAIMER,
    }
