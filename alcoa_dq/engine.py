"""Core operational Data Quality evaluator and ALCOA+ reference cleaner (stdlib-only, v1.2.0).

IMPORTANT SCOPE NOTICE:
  Reference implementation for operational triage of supplied computerized-system
  inventories and recorded mechanical changes. Not GxP-validated and not a regulatory
  compliance determination. Does not provide authenticated electronic signatures or
  WORM archival storage.

Scoring Heuristic Notice:
  The 0-100 triage score, <= 70 hard-cap, and >= 85 "ok" threshold are internal
  engineering heuristics defined by this kit — NOT regulatory criteria from EU GMP
  Annex 11, FDA 21 CFR Part 11, PIC/S PI 041-1, or ISPE GAMP 5 (2nd Edition).
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import tempfile
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Iterator

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]

RESULT_VERSION = "1.2.0"
POLICY_VERSION = "alcoa-triage-1.2"
LEDGER_SCHEMA_VERSION = 2

ISO_DATE_PREFIX_RE = re.compile(
    r"^(?P<y>\d{4})-(?P<m>\d{2})-(?P<d>\d{2})"
    r"(?:T(?P<H>\d{2}):(?P<M>\d{2}):(?P<S>\d{2})(?:\.(?P<frac>[0-9]+))?(?P<tz>Z|[+-][0-9]{2}:[0-5][0-9]))?$"
)
SAFE_TX_ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{8}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ASCII_INT_NO_LEADING_ZERO_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")

REQUIRED_RECORD_FIELDS = ("system_id", "name", "gxp_impact", "owner", "status")
VALID_GXP_IMPACT = frozenset({"direct", "indirect", "none"})
VALID_STATUS = frozenset({"validated", "in_qualification", "retired", "planned"})
SCORING_DISCLAIMER = (
    "Reference implementation for operational triage of supplied inventory and recorded "
    "changes. Not GxP-validated and not a compliance determination. Does not provide "
    "authenticated electronic signatures or WORM storage."
)
GENESIS_HASH = "0" * 64


class RecoveryRequiredError(RuntimeError):
    """Raised when an uncommitted write-ahead transaction blocks further mutations."""


class PlatformLockUnsupportedError(RuntimeError):
    """Raised when apply=True is requested on a platform without advisory file locking."""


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
    record_index: int | None = None


@dataclass(frozen=True)
class DataQualityReport:
    audited_at: str
    overall_score: float | None
    raw_score: float | None
    hard_cap_applied: bool
    status: str
    records_total: int
    dimensions: dict[str, float]
    fails: list[str]
    scoring_disclaimer: str = SCORING_DISCLAIMER
    result_version: str = RESULT_VERSION
    policy_version: str = POLICY_VERSION
    as_of: str = ""
    evidence_status: str = "NOT_ASSESSED"
    remaining_blockers: list[str] = field(default_factory=list)
    dimension_details: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def utc_now_iso(*, microseconds: bool = False) -> str:
    spec = "microseconds" if microseconds else "seconds"
    return datetime.now(timezone.utc).isoformat(timespec=spec).replace("+00:00", "Z")


def _utc_timestamp(raw: str) -> datetime:
    match = ISO_DATE_PREFIX_RE.fullmatch(raw)
    if not match or not match["tz"]:
        raise ValueError(f"expected timezone-aware ISO timestamp: {raw!r}")
    # Python 3.10 accepts only three or six fractional digits.
    if match["frac"]:
        digits = match["frac"][:6].ljust(6, "0")
        raw = raw[:match.start("frac")] + digits + match["tz"]
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"timestamp outside UTC range: {raw!r}") from exc


def _parse_as_of(as_of: datetime | str | None) -> datetime:
    if as_of is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(as_of, datetime):
        if as_of.tzinfo is None:
            raise ValueError("as_of datetime must be timezone-aware (e.g. UTC)")
        return as_of.astimezone(timezone.utc).replace(microsecond=0)
    if isinstance(as_of, str):
        raw = as_of.strip()
        if not raw:
            raise ValueError("as_of string must not be empty")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            try:
                d = date.fromisoformat(raw)
            except ValueError as exc:
                raise ValueError(f"invalid calendar date for as_of: {raw!r}") from exc
            return datetime(d.year, d.month, d.day, 0, 0, 0, tzinfo=timezone.utc)
        return _utc_timestamp(raw).replace(microsecond=0)
    raise ValueError(f"unsupported as_of type: {type(as_of).__name__}")


def _parse_calendar_review_date(raw_val: Any) -> tuple[date | None, str | None]:
    """Parse a calendar ISO date or timezone-aware ISO timestamp into a UTC date.

    Returns (utc_date, error_code) where error_code is None on success, 'missing',
    or 'invalid'.
    """
    if raw_val is None:
        return None, "missing"
    if not isinstance(raw_val, str):
        return None, "invalid"
    raw = raw_val.strip()
    if not raw:
        return None, "missing"
    m = ISO_DATE_PREFIX_RE.match(raw)
    if not m:
        return None, "invalid"
    if m.group("H") is None:
        try:
            return date.fromisoformat(raw), None
        except ValueError:
            return None, "invalid"
    try:
        return _utc_timestamp(raw).date(), None
    except ValueError:
        return None, "invalid"


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {token!r}")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        _reject_nonfinite(token)
    return value


def _lossless_float(token: str) -> float:
    value = _finite_float(token)
    try:
        if Decimal(token) == Decimal(str(value)):
            return value
    except InvalidOperation:
        pass
    raise ValueError(f"JSON number would lose precision on rewrite: {token!r}")


def _load_json_strict(path: Path, *, lossless: bool = False) -> dict[str, Any]:
    if path.is_symlink():
        raise ValueError(f"symlink path is not allowed: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"JSON file not found: {path}")
    text = path.read_text(encoding="utf-8")
    obj = json.loads(
        text,
        parse_float=_lossless_float if lossless else _finite_float,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )
    if not isinstance(obj, dict):
        raise ValueError("inventory root JSON must be an object")
    return obj


def _parse_json_line_strict(line: str) -> dict[str, Any]:
    obj = json.loads(
        line,
        parse_float=_lossless_float,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_nonfinite,
    )
    if not isinstance(obj, dict):
        raise ValueError("JSONL record must be a JSON object")
    return obj


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _chain_entry(payload: dict[str, Any], prev_hash: str, seq: int) -> dict[str, Any]:
    body = dict(payload)
    body["schema_version"] = LEDGER_SCHEMA_VERSION
    body["seq"] = seq
    body["prev_hash"] = prev_hash
    digest = hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()
    body["entry_hash"] = digest
    return body


def _fsync_dir(directory: Path) -> None:
    dir_fd = os.open(str(directory), os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def _exclusive_file_lock(lock_path: Path, *, allow_unlocked: bool = False) -> Iterator[None]:
    if fcntl is None and not allow_unlocked:
        raise PlatformLockUnsupportedError(
            "Advisory file locking (fcntl) is unavailable on this platform; apply mode refused."
        )
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    if lock_path.is_symlink():
        raise ValueError(f"symlink lock rejected: {lock_path}")
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        if fcntl is not None:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def _inventory_and_audit_locks(
    inventory_path: Path,
    audit_root: Path,
    *,
    allow_unlocked: bool = False,
) -> Iterator[None]:
    """Acquire locks in deterministic path order across both inventory and audit_root."""
    inv_resolved = inventory_path.resolve()
    inv_key = hashlib.sha256(str(inv_resolved).encode("utf-8")).hexdigest()[:12]
    inv_lock = inv_resolved.parent / f".alcoa-inv-{inv_key}.lock"
    audit_lock = audit_root.resolve() / ".alcoa-clean.lock"
    locks = sorted({inv_lock, audit_lock}, key=lambda p: str(p))
    with contextlib.ExitStack() as stack:
        for lp in locks:
            stack.enter_context(_exclusive_file_lock(lp, allow_unlocked=allow_unlocked))
        yield


@contextlib.contextmanager
def _shared_read_lock_if_exists(audit_root: Path) -> Iterator[None]:
    """Acquire a non-mutating shared lock when an audit lockfile already exists."""
    lock_path = audit_root / ".alcoa-clean.lock"
    if fcntl is None or lock_path.is_symlink() or not lock_path.is_file():
        yield
        return
    with lock_path.open("r", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_SH)
        try:
            yield
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _select_latest_committed_tip(tips: list[tuple[str, str, str, str | None, str]]) -> tuple[str, str, str, str | None, str] | None:
    """Order committed tips causally via pre_sha256 -> post_sha256, then UTC timestamp.

    Returns None if multiple terminal tips share an identical timestamp with conflicting post_sha256.
    Tuple shape: (commit_ts, file_name, post_sha256, pre_sha256, tx_id).
    """
    if len(tips) == 1:
        return tips[0]
    pre_set = {t[3] for t in tips if t[3]}
    terminal = [t for t in tips if t[2] not in pre_set]
    candidates = terminal if terminal else tips
    ordered = sorted(candidates, key=lambda x: (x[0], x[4]))
    best = ordered[-1]
    tied_conflict = [c for c in ordered[:-1] if c[0] == best[0] and c[2] != best[2]]
    if tied_conflict:
        return None
    return best


def _inventory_bytes(payload: dict[str, Any]) -> bytes:
    return (json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically via temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    content = _inventory_bytes(payload)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content)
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


def _verify_backup_dir(
    audit_root: Path,
    tx_id: str,
    expected_file: str,
    expected_pre_sha: str | None,
) -> list[str]:
    errors: list[str] = []
    if not SAFE_TX_ID_RE.fullmatch(tx_id):
        return [f"unsafe tx_id format: {tx_id!r}"]
    safe_name = Path(expected_file).name
    if safe_name != expected_file or not safe_name or safe_name in (".", ".."):
        return [f"unsafe target filename in ledger: {expected_file!r}"]

    bdir = audit_root / f"alcoa-clean-{tx_id}"
    if bdir.is_symlink() or not bdir.is_dir():
        return [f"missing or unsafe backup directory for tx_id={tx_id}"]

    bfile = bdir / safe_name
    sfile = bdir / f"{safe_name}.sha256"
    if bfile.is_symlink() or not bfile.is_file():
        errors.append(f"missing backup file for tx_id={tx_id}")
        return errors
    if sfile.is_symlink() or not sfile.is_file():
        errors.append(f"missing .sha256 checksum file for tx_id={tx_id}")
        return errors

    # macOS Finder drops .DS_Store into any folder it opens; it is not evidence.
    if any(child not in (bfile, sfile) and child.name != ".DS_Store" for child in bdir.iterdir()):
        errors.append(f"unexpected backup entry for tx_id={tx_id}")
    actual_sha = _sha256_file(bfile)
    checksum = sfile.read_text(encoding="utf-8").removesuffix("\n")
    recorded_sha, separator, recorded_name = checksum.partition("  ")
    if (
        "\n" in checksum or not separator
        or not SHA256_HEX_RE.fullmatch(recorded_sha) or recorded_name != safe_name
    ):
        errors.append(f"malformed .sha256 digest or filename mismatch for tx_id={tx_id}")
        return errors
    if recorded_sha != actual_sha:
        errors.append(f"backup file SHA-256 mismatch for tx_id={tx_id}")
    if expected_pre_sha and actual_sha != expected_pre_sha:
        errors.append(f"backup SHA-256 does not match tx_begin.pre_sha256 for tx_id={tx_id}")
    return errors


def _check_replay(backup: Path, begin: dict, mutations: list[dict], post_sha: str) -> None:
    """Check the recorded plan and output against the exact pre-write data."""
    data = _load_json_strict(backup, lossless=True)
    plan = _plan_mechanical_changes(data, backup.name, begin["actor"], begin["ts"], begin["tx_id"])
    if len(plan) != len(mutations):
        raise ValueError("mutation count disagrees with backup")
    for expected, actual in zip(plan, mutations):
        fields = asdict(expected)
        # JSON equality must distinguish true, 1 and 1.0.
        recorded = {key: actual[key] for key in fields if key in actual}
        # Trails written before this fix logged "?" for falsy identifiers such as 0.
        if recorded.get("record_id") == "?" and expected.record_index is not None:
            if not data["systems"][expected.record_index].get("system_id"):
                fields["record_id"] = "?"
        if _canonical_json(fields) != _canonical_json(recorded):
            raise ValueError("mutation disagrees with backup")
    if hashlib.sha256(_inventory_bytes(data)).hexdigest() != post_sha:
        raise ValueError("post_sha256 disagrees with replayed changes")


def verify_audit_trail(
    audit_root: Path,
    *,
    strict_chain: bool = True,
    inventory_path: Path | None = None,
    _acquire_shared_lock: bool = True,
) -> dict[str, Any]:
    """Verify hash-chained write-ahead JSONL trails, backups, and optional tip inventory.

    Local hash-chain verification proves internal consistency inside the audit directory
    only; it does NOT replace external WORM storage or cryptographic signing.
    """
    if _acquire_shared_lock and not audit_root.is_symlink() and audit_root.is_dir():
        with _shared_read_lock_if_exists(audit_root):
            return verify_audit_trail(
                audit_root,
                strict_chain=strict_chain,
                inventory_path=inventory_path,
                _acquire_shared_lock=False,
            )

    base_result: dict[str, Any] = {
        "result_version": RESULT_VERSION,
        "evidence_status": "NO_EVIDENCE",
        "strict_chain": strict_chain,
        "trail_files": 0,
        "valid_records": 0,
        "invalid_records": 0,
        "uncommitted_txs": 0,
        "broken_chains": 0,
        "empty_trail_files": 0,
        "legacy_unhashed_records": 0,
        "backup_dirs": 0,
        "backup_errors": 0,
        "orphan_backup_dirs": 0,
        "inventory_checked": False,
        "inventory_matches_tip": None,
        "errors": [],
    }
    if audit_root.is_symlink():
        base_result["evidence_status"] = "BLOCK"
        base_result["errors"].append("audit_root must not be a symlink")
        return base_result
    if (audit_root / ".alcoa-clean.lock").is_symlink():
        base_result["evidence_status"] = "BLOCK"
        base_result["errors"].append("symlink audit lock rejected")
        return base_result
    if not audit_root.exists():
        return base_result
    if not audit_root.is_dir():
        base_result["evidence_status"] = "BLOCK"
        base_result["errors"].append("audit_root is not a directory")
        return base_result

    trails = sorted(p for p in audit_root.glob("alcoa-clean-*.jsonl") if p.is_file() or p.is_symlink())
    backups = sorted(p for p in audit_root.glob("alcoa-clean-*") if p.is_dir() or (p.is_symlink() and not p.name.endswith(".jsonl")))
    base_result["trail_files"] = len(trails)
    base_result["backup_dirs"] = len(backups)

    if not trails and not backups:
        return base_result

    required_mutation = {"ts", "tx_id", "event", "actor", "file", "record_id", "field", "old", "new", "reason"}
    valid = 0
    invalid = 0
    uncommitted = 0
    broken_chains = 0
    empty_trails = 0
    legacy_unhashed = 0
    backup_errors = 0
    errors: list[str] = []
    seen_tx_ids: set[str] = set()
    committed_tips: list[tuple[str, str, str, str | None, str]] = []  # (commit_ts, file_name, post_sha256, pre_sha256, tx_id)

    for trail in trails:
        if trail.is_symlink():
            broken_chains += 1
            invalid += 1
            errors.append(f"symlink trail file rejected: {trail.name}")
            continue

        raw_lines = [ln for ln in trail.read_text(encoding="utf-8").split("\n") if ln.strip()]
        if not raw_lines:
            empty_trails += 1
            broken_chains += 1
            invalid += 1
            errors.append(f"empty trail file: {trail.name}")
            continue

        prev_hash = GENESIS_HASH
        expected_seq = 0
        file_broken = False
        tx_state = "init"  # init -> open -> committed
        tx_id_cur: str | None = None
        tx_file_cur: str | None = None
        tx_pre_sha: str | None = None
        tx_planned: int | None = None
        begin = {}
        mutations = []
        v11_format: bool | None = None  # v1.1.0 trails carry neither seq nor schema_version
        commit_ts = ""
        commit_post_sha = ""

        for line_no, line in enumerate(raw_lines, start=1):
            try:
                obj = _parse_json_line_strict(line)
                if strict_chain or "entry_hash" in obj:
                    unversioned = "seq" not in obj and "schema_version" not in obj
                    if v11_format is None:
                        v11_format = unversioned
                    if unversioned != v11_format:
                        raise ValueError("mixed ledger formats")
                    if not v11_format:
                        if "seq" not in obj:
                            raise ValueError("missing seq")
                        version = obj.get("schema_version")
                        if not _is_strict_int(version) or version != LEDGER_SCHEMA_VERSION:
                            raise ValueError("unsupported schema_version")
                    if obj.get("actor_verified") is not False or not isinstance(obj.get("actor"), str):
                        raise ValueError("invalid actor metadata")
                    if not isinstance(obj.get("ts"), str):
                        raise ValueError("missing timestamp")
                    stamp = _utc_timestamp(obj["ts"])
                    if obj.get("event") == "tx_commit":
                        commit_ts = stamp.isoformat(timespec="microseconds")
            except (json.JSONDecodeError, ValueError) as exc:
                invalid += 1
                file_broken = True
                errors.append(f"{trail.name}:{line_no}: invalid JSON record ({exc})")
                continue

            has_hash_fields = ("entry_hash" in obj) or ("prev_hash" in obj)
            if strict_chain:
                if "entry_hash" not in obj or "prev_hash" not in obj:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: missing required hash-chain fields")
                    continue
            elif not has_hash_fields:
                legacy_unhashed += 1

            if has_hash_fields:
                expected_prev = obj.get("prev_hash")
                claimed_hash = obj.get("entry_hash")
                check_copy = {k: v for k, v in obj.items() if k != "entry_hash"}
                try:
                    recomputed = hashlib.sha256(_canonical_json(check_copy).encode("utf-8")).hexdigest()
                except UnicodeEncodeError:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: invalid Unicode")
                    continue
                if expected_prev != prev_hash or claimed_hash != recomputed:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: hash-chain mismatch")
                    continue
                prev_hash = claimed_hash

            if "seq" in obj:
                if not _is_strict_int(obj.get("seq")) or obj["seq"] != expected_seq:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: non-contiguous seq (expected {expected_seq})")
                    continue
            expected_seq += 1

            ev = obj.get("event")
            rec_tx = obj.get("tx_id")
            rec_file = obj.get("file")

            if ev == "tx_begin":
                if tx_state != "init":
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: unexpected tx_begin in state {tx_state}")
                    continue
                if not isinstance(rec_tx, str) or not SAFE_TX_ID_RE.fullmatch(rec_tx):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: invalid tx_id {rec_tx!r}")
                    continue
                if rec_tx in seen_tx_ids:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: duplicate tx_id {rec_tx!r}")
                    continue
                if not isinstance(rec_file, str) or not rec_file.strip():
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: missing file in tx_begin")
                    continue
                raw_pre_sha = obj.get("pre_sha256")
                if (strict_chain or has_hash_fields) and (not isinstance(raw_pre_sha, str) or not SHA256_HEX_RE.fullmatch(raw_pre_sha)):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: missing or invalid pre_sha256 in tx_begin")
                    continue
                if has_hash_fields and not _is_strict_int(obj.get("planned_changes")):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: invalid planned_changes")
                    continue
                begin = obj
                seen_tx_ids.add(rec_tx)
                tx_id_cur = rec_tx
                tx_file_cur = rec_file
                tx_pre_sha = raw_pre_sha if isinstance(raw_pre_sha, str) and SHA256_HEX_RE.fullmatch(raw_pre_sha) else None
                tx_planned = obj.get("planned_changes") if _is_strict_int(obj.get("planned_changes")) else None
                tx_state = "open"
                valid += 1
            elif ev == "mutation":
                if tx_state != "open":
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: mutation outside open transaction")
                    continue
                if not required_mutation.issubset(obj.keys()):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: mutation missing required fields")
                    continue
                if rec_tx != tx_id_cur or rec_file != tx_file_cur:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: mutation tx_id/file mismatch")
                    continue
                mutations.append(obj)
                valid += 1
            elif ev == "tx_commit":
                if tx_state != "open":
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: orphan or duplicate tx_commit")
                    continue
                if rec_tx != tx_id_cur or rec_file != tx_file_cur:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: tx_commit tx_id/file mismatch")
                    continue
                if has_hash_fields and obj.get("actor") != begin.get("actor"):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: commit actor mismatch")
                    continue
                if (strict_chain or tx_pre_sha is not None) and obj.get("pre_sha256") != tx_pre_sha:
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: tx_commit pre_sha256 mismatch")
                    continue
                committed_count = obj.get("committed_changes")
                if not _is_strict_int(committed_count) or committed_count != len(mutations):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: committed_changes != mutation count")
                    continue
                if tx_planned is not None and tx_planned != len(mutations):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: planned_changes != committed mutation count")
                    continue
                post_val = obj.get("post_sha256")
                if not isinstance(post_val, str) or not SHA256_HEX_RE.fullmatch(post_val):
                    invalid += 1
                    file_broken = True
                    errors.append(f"{trail.name}:{line_no}: missing/invalid post_sha256 in tx_commit")
                    continue
                if not has_hash_fields:
                    commit_ts = str(obj.get("ts") or "")
                commit_post_sha = post_val
                tx_state = "committed"
                valid += 1
            else:
                invalid += 1
                file_broken = True
                errors.append(f"{trail.name}:{line_no}: unknown event {ev!r}")

        if tx_state == "open":
            uncommitted += 1
            errors.append(f"{trail.name}: uncommitted write-ahead transaction (tx_id={tx_id_cur})")
        elif tx_state == "init":
            file_broken = True
            errors.append(f"{trail.name}: trail file lacks tx_begin")

        if tx_id_cur and tx_file_cur:
            if "entry_hash" in begin and trail.name != f"alcoa-clean-{tx_id_cur}.jsonl":
                invalid += 1
                file_broken = True
                errors.append(f"{trail.name}: transaction id does not match trail filename")
            b_errs = _verify_backup_dir(audit_root, tx_id_cur, tx_file_cur, tx_pre_sha)
            # v1.1.0 used different cleaning rules, so its trails cannot be replayed here.
            if not b_errs and not file_broken and tx_state == "committed" and "entry_hash" in begin and not v11_format:
                backup = audit_root / f"alcoa-clean-{tx_id_cur}" / tx_file_cur
                try:
                    _check_replay(backup, begin, mutations, commit_post_sha)
                except ValueError as exc:
                    file_broken = True
                    invalid += 1
                    errors.append(f"{trail.name}: {exc}")
            if b_errs:
                backup_errors += len(b_errs)
                errors.extend(b_errs)

        if tx_state == "committed" and not file_broken and tx_file_cur and tx_id_cur:
            committed_tips.append((commit_ts, tx_file_cur, commit_post_sha, tx_pre_sha, tx_id_cur))

        if file_broken:
            broken_chains += 1

    # Detect symlinked backup entries (BLOCK) vs orphan backup dirs (HOLD)
    orphan_backups = 0
    for bdir in backups:
        b_tx = bdir.name.removeprefix("alcoa-clean-")
        if bdir.is_symlink():
            backup_errors += 1
            errors.append(f"symlink backup entry rejected: {bdir.name}")
        elif b_tx not in seen_tx_ids:
            orphan_backups += 1
            errors.append(f"orphan backup directory: {bdir.name}")

    # Optional end-to-end check against current target inventory bytes
    inventory_checked = False
    inventory_matches_tip: bool | None = None
    if inventory_path is not None:
        inventory_checked = True
        if inventory_path.is_symlink() or not inventory_path.is_file():
            inventory_matches_tip = False
            errors.append(f"inventory_path not readable or symlink: {inventory_path}")
        else:
            matching_tips = [t for t in committed_tips if t[1] == inventory_path.name]
            if matching_tips:
                latest_tip = _select_latest_committed_tip(matching_tips)
                if latest_tip is None:
                    inventory_matches_tip = False
                    errors.append(f"ambiguous conflicting committed tips with identical timestamp for {inventory_path.name}")
                else:
                    actual_inv_sha = _sha256_file(inventory_path)
                    inventory_matches_tip = actual_inv_sha == latest_tip[2]
                    if not inventory_matches_tip:
                        errors.append(
                            f"current inventory SHA-256 ({actual_inv_sha[:12]}...) != latest committed post_sha256 ({latest_tip[2][:12]}...)"
                        )
            else:
                inventory_matches_tip = False
                errors.append(f"no committed transaction found for inventory {inventory_path.name}")

    if broken_chains > 0 or invalid > 0 or backup_errors > 0 or (inventory_checked and inventory_matches_tip is False):
        ev_status = "BLOCK"
    elif uncommitted > 0 or orphan_backups > 0:
        ev_status = "HOLD"
    elif legacy_unhashed > 0:
        ev_status = "LEGACY_UNVERIFIED"
    elif trails:
        ev_status = "VERIFIED"
    else:
        ev_status = "HOLD"

    return {
        "result_version": RESULT_VERSION,
        "evidence_status": ev_status,
        "strict_chain": strict_chain,
        "trail_files": len(trails),
        "valid_records": valid,
        "invalid_records": invalid,
        "uncommitted_txs": uncommitted,
        "broken_chains": broken_chains,
        "empty_trail_files": empty_trails,
        "legacy_unhashed_records": legacy_unhashed,
        "backup_dirs": len(backups),
        "backup_errors": backup_errors,
        "orphan_backup_dirs": orphan_backups,
        "inventory_checked": inventory_checked,
        "inventory_matches_tip": inventory_matches_tip,
        "errors": errors,
    }


def _not_scorable_report(as_of_iso: str, reason: str, evidence_status: str = "NOT_ASSESSED") -> DataQualityReport:
    return DataQualityReport(
        audited_at=as_of_iso,
        overall_score=None,
        raw_score=None,
        hard_cap_applied=True,
        status="not_scorable",
        records_total=0,
        dimensions={},
        fails=[reason],
        scoring_disclaimer=SCORING_DISCLAIMER,
        result_version=RESULT_VERSION,
        policy_version=POLICY_VERSION,
        as_of=as_of_iso,
        evidence_status=evidence_status,
        remaining_blockers=[reason],
    )


def _record_id(record: dict[str, Any]) -> str:
    value = record.get("system_id")
    if value is None:
        return "?"
    return str(value).strip() or "?"


def audit_inventory(
    inventory_path: Path,
    *,
    audit_root: Path | None = None,
    stale_days: int = 90,
    as_of: datetime | str | None = None,
    strict_chain: bool = True,
    _acquire_shared_lock: bool = True,
) -> DataQualityReport:
    """Evaluate 5 operational inventory quality dimensions + independent evidence status."""
    if not _is_strict_int(stale_days) or stale_days < 0:
        raise ValueError(f"stale_days must be a non-negative integer: {stale_days!r}")
    as_of_dt = _parse_as_of(as_of)
    as_of_iso = as_of_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
    as_of_date = as_of_dt.date()

    data = _load_json_strict(inventory_path)
    trails = None
    evidence_status = "NOT_ASSESSED"
    if audit_root is not None:
        trails = verify_audit_trail(
            audit_root, strict_chain=strict_chain, _acquire_shared_lock=_acquire_shared_lock,
        )
        evidence_status = trails["evidence_status"]
        if evidence_status == "NO_EVIDENCE":
            evidence_status = "NO_CLEAN_HISTORY"

    meta = data.get("meta")
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        return _not_scorable_report(as_of_iso, "meta must be a JSON object", evidence_status)

    raw_systems = data.get("systems")
    if not isinstance(raw_systems, list) or len(raw_systems) == 0:
        return _not_scorable_report(as_of_iso, "systems must be a non-empty JSON array", evidence_status)
    for idx, rec in enumerate(raw_systems):
        if not isinstance(rec, dict):
            return _not_scorable_report(as_of_iso, f"systems[{idx}] must be a JSON object", evidence_status)

    records: list[dict[str, Any]] = raw_systems
    total = len(records)
    fails: list[str] = []
    blockers: list[str] = []

    # 1. Referential Completeness
    raw_meta_total = meta.get("total_systems")
    meta_total_mismatch = (not _is_strict_int(raw_meta_total)) or (raw_meta_total != total)
    missing_req = sum(
        1 for r in records if any(
            r.get(k) in (None, [], {}) or (isinstance(r[k], str) and not r[k].strip())
            for k in REQUIRED_RECORD_FIELDS
        )
    )
    s_ref = 100.0
    if meta_total_mismatch:
        s_ref -= 15.0
        fails.append(f"meta.total_systems={raw_meta_total!r} != actual={total}")
    if missing_req:
        s_ref -= (missing_req / total) * 55.0
        fails.append(f"records missing required fields: {missing_req}")
    s_ref = max(0.0, s_ref)

    # 2. Type & Canonical Domain Consistency (shared rules with clean_inventory)
    non_int_asset_tag = 0
    bad_impact = 0
    non_canonical_impact = 0
    bad_status = 0
    non_canonical_status = 0
    bad_dates = 0
    future_dates = 0
    missing_review_date = 0
    stale_count = 0

    for idx, r in enumerate(records):
        tag = r.get("asset_number")
        if tag not in (None, "") and not _is_strict_int(tag):
            non_int_asset_tag += 1

        imp = r.get("gxp_impact")
        if not isinstance(imp, str) or imp.strip().lower() not in VALID_GXP_IMPACT:
            bad_impact += 1
        elif imp != imp.strip().lower():
            non_canonical_impact += 1

        st = r.get("status")
        if not isinstance(st, str) or st.strip().lower() not in VALID_STATUS:
            bad_status += 1
        elif st != st.strip().lower():
            non_canonical_status += 1

        review_date, date_err = _parse_calendar_review_date(r.get("last_reviewed"))
        if date_err == "missing":
            missing_review_date += 1
        elif date_err == "invalid":
            bad_dates += 1
        elif review_date is not None:
            age_days = (as_of_date - review_date).days
            if age_days < 0:
                future_dates += 1
            elif age_days > stale_days:
                stale_count += 1

    s_type = 100.0
    s_type -= (non_int_asset_tag / total) * 35.0
    s_type -= ((bad_impact + bad_status) / total) * 30.0
    s_type -= ((non_canonical_impact + non_canonical_status) / total) * 15.0
    s_type -= (bad_dates / total) * 20.0
    if non_int_asset_tag:
        fails.append(f"asset_number non-int/bool type mismatch: {non_int_asset_tag}")
    if bad_impact:
        fails.append(f"invalid gxp_impact enum: {bad_impact}")
    if non_canonical_impact:
        fails.append(f"non-canonical gxp_impact casing/whitespace: {non_canonical_impact}")
    if bad_status:
        fails.append(f"invalid status enum: {bad_status}")
    if non_canonical_status:
        fails.append(f"non-canonical status casing/whitespace: {non_canonical_status}")
    if bad_dates:
        msg = f"invalid calendar last_reviewed dates: {bad_dates}"
        fails.append(msg)
        blockers.append(msg)
    s_type = max(0.0, s_type)

    # 3. Ownership & Entity Parity (normalized gxp_impact so ' Direct ' cannot evade check)
    direct_missing_owner = [
        f"{_record_id(r)} (systems[{idx}])"
        for idx, r in enumerate(records)
        if isinstance(r.get("gxp_impact"), str)
        and r["gxp_impact"].strip().lower() == "direct"
        and (not isinstance(r.get("owner"), str) or not r["owner"].strip())
    ]
    missing_site_id = not (isinstance(meta.get("site_id"), str) and meta["site_id"].strip())
    s_entity = 100.0
    if missing_site_id:
        s_entity -= 30.0
        msg = "meta.site_id is missing"
        fails.append(msg)
        blockers.append(msg)
    if direct_missing_owner:
        s_entity -= min(70.0, len(direct_missing_owner) * 25.0)
        msg = f"Direct GxP systems missing accountable owner: {', '.join(direct_missing_owner)}"
        fails.append(msg)
        blockers.append(msg)
    s_entity = max(0.0, s_entity)

    # 4. Uniqueness & Single SSoT
    id_counts = Counter()
    for record in records:
        value = record.get("system_id")
        if isinstance(value, str):
            value = value.strip()
        if value is not None and value != "":
            # Keep numeric identifiers distinct from strings with the same spelling.
            key = (str, value) if isinstance(value, str) else (type(value), json.dumps(value, sort_keys=True))
            id_counts[key] += 1
    dup_ids = sorted(key[1] for key, count in id_counts.items() if count > 1)
    s_uniq = max(0.0, 100.0 - len(dup_ids) * 25.0)
    if dup_ids:
        msg = f"duplicate system_id: {', '.join(dup_ids)}"
        fails.append(msg)
        blockers.append(msg)

    # 5. Freshness (missing/invalid/future/stale dates accounted once here)
    unverifiable_dates = missing_review_date + bad_dates + future_dates
    s_fresh = max(
        0.0,
        100.0 - (stale_count / total) * 40.0 - (unverifiable_dates / total) * 35.0,
    )
    if missing_review_date:
        fails.append(f"records missing last_reviewed (flagged only): {missing_review_date}")
    if future_dates:
        msg = f"future last_reviewed dates relative to as_of ({as_of_date.isoformat()}): {future_dates}"
        fails.append(msg)
        blockers.append(msg)
    if stale_count:
        fails.append(f"records exceeding {stale_days}-day periodic review window: {stale_count}")

    # Independent Evidence Status (does not penalize clean inventories with no clean history)
    if trails is not None:
        if evidence_status in ("BLOCK", "HOLD"):
            if not trails["trail_files"] and not trails["backup_dirs"]:
                fails.extend(trails["errors"])
                blockers.extend(trails["errors"])
            if trails["invalid_records"] > 0:
                msg = f"corrupted audit trail records: {trails['invalid_records']}"
                fails.append(msg)
                blockers.append(msg)
            if trails["broken_chains"] > 0:
                msg = f"broken hash-chain audit trail files: {trails['broken_chains']}"
                fails.append(msg)
                blockers.append(msg)
            if trails["uncommitted_txs"] > 0:
                msg = f"uncommitted write-ahead transactions (possible interrupted write): {trails['uncommitted_txs']}"
                fails.append(msg)
                blockers.append(msg)
            if trails["backup_errors"] > 0:
                msg = f"backup checksum/file errors: {trails['backup_errors']}"
                fails.append(msg)
                blockers.append(msg)
            if trails["orphan_backup_dirs"] > 0:
                msg = f"orphan backup directories: {trails['orphan_backup_dirs']}"
                fails.append(msg)
                blockers.append(msg)
        elif evidence_status == "LEGACY_UNVERIFIED":
            msg = f"legacy unhashed audit trail records present: {trails['legacy_unhashed_records']}"
            fails.append(msg)

    raw_exact = (s_ref + s_type + s_entity + s_uniq + s_fresh) / 5.0
    hard_cap = bool(blockers)
    overall_exact = min(70.0, raw_exact) if hard_cap else raw_exact
    status = "ok" if (not hard_cap and overall_exact >= 85.0) else "warn"

    return DataQualityReport(
        audited_at=as_of_iso,
        overall_score=round(overall_exact, 1),
        raw_score=round(raw_exact, 1),
        hard_cap_applied=hard_cap,
        status=status,
        records_total=total,
        dimensions={
            "referential_completeness": round(s_ref, 1),
            "type_consistency": round(s_type, 1),
            "ownership_parity": round(s_entity, 1),
            "uniqueness_ssot": round(s_uniq, 1),
            "freshness": round(s_fresh, 1),
        },
        fails=fails,
        scoring_disclaimer=SCORING_DISCLAIMER,
        result_version=RESULT_VERSION,
        policy_version=POLICY_VERSION,
        as_of=as_of_iso,
        evidence_status=evidence_status,
        remaining_blockers=blockers,
        dimension_details={
            "referential_completeness": {
                "weight": 0.2,
                "score": round(s_ref, 1),
                "meta_total_mismatch": meta_total_mismatch,
                "missing_required_records": missing_req,
                "records_total": total,
            },
            "type_consistency": {
                "weight": 0.2,
                "score": round(s_type, 1),
                "non_int_asset_number": non_int_asset_tag,
                "invalid_enums": bad_impact + bad_status,
                "non_canonical_enums": non_canonical_impact + non_canonical_status,
                "invalid_calendar_dates": bad_dates,
                "records_total": total,
            },
            "ownership_parity": {
                "weight": 0.2,
                "score": round(s_entity, 1),
                "missing_site_id": missing_site_id,
                "direct_missing_owner_count": len(direct_missing_owner),
                "records_total": total,
            },
            "uniqueness_ssot": {
                "weight": 0.2,
                "score": round(s_uniq, 1),
                "duplicate_id_groups": len(dup_ids),
                "records_total": total,
            },
            "freshness": {
                "weight": 0.2,
                "score": round(s_fresh, 1),
                "stale_days_window": stale_days,
                "stale_records": stale_count,
                "missing_review_date": missing_review_date,
                "invalid_calendar_dates": bad_dates,
                "future_dates": future_dates,
                "records_total": total,
            },
        },
    )


def _plan_mechanical_changes(
    data: dict[str, Any],
    inventory_name: str,
    actor_label: str,
    now_iso: str,
    tx_id: str,
) -> list[AuditTrailRecord]:
    meta = data.get("meta")
    if not isinstance(meta, dict):
        raise ValueError("meta must be a JSON object")
    records = data.get("systems")
    if not isinstance(records, list) or len(records) == 0:
        raise ValueError("systems must be a non-empty JSON array")
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise ValueError(f"systems[{idx}] must be a JSON object")

    changes: list[AuditTrailRecord] = []
    raw_total = meta.get("total_systems")
    if (not _is_strict_int(raw_total)) or (raw_total != len(records)):
        changes.append(AuditTrailRecord(
            ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
            file=inventory_name, record_id="_meta", record_index=None,
            field="meta.total_systems", old=raw_total,
            new=len(records), reason="sync_total_systems_to_actual_count",
        ))
        meta["total_systems"] = len(records)

    for idx, rec in enumerate(records):
        sid = _record_id(rec)
        tag = rec.get("asset_number")
        if isinstance(tag, str):
            stripped = tag.strip()
            if ASCII_INT_NO_LEADING_ZERO_RE.match(stripped):
                new_int = int(stripped)
                changes.append(AuditTrailRecord(
                    ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
                    file=inventory_name, record_id=sid, record_index=idx,
                    field="asset_number", old=tag, new=new_int,
                    reason="normalize_ascii_int_asset_number",
                ))
                rec["asset_number"] = new_int

        for enum_field, valid_set in (("gxp_impact", VALID_GXP_IMPACT), ("status", VALID_STATUS)):
            raw_val = rec.get(enum_field)
            if isinstance(raw_val, str):
                clean_val = raw_val.strip().lower()
                if clean_val in valid_set and raw_val != clean_val:
                    changes.append(AuditTrailRecord(
                        ts=now_iso, tx_id=tx_id, event="mutation", actor=actor_label, actor_verified=False,
                        file=inventory_name, record_id=sid, record_index=idx,
                        field=enum_field, old=raw_val, new=clean_val,
                        reason=f"normalize_{enum_field}_canonical_lowercase",
                    ))
                    rec[enum_field] = clean_val
    return changes


def clean_inventory(
    inventory_path: Path,
    *,
    audit_root: Path,
    actor: str | None = None,
    apply: bool = False,
    stale_days: int = 90,
    as_of: datetime | str | None = None,
    allow_unlocked_apply: bool = False,
) -> dict[str, Any]:
    """Perform mechanical, deterministic cleaning with write-ahead hash-chained logging.

    Dry-run (apply=False) creates ZERO files and ZERO directories.
    Apply (apply=True) holds locks on both inventory_path and audit_root from before read
    through commit, refuses to proceed if an uncommitted transaction exists
    (RecoveryRequiredError), and never fabricates owners, review dates, or GxP impact.
    """
    actor_label = (actor or "").strip() or os.environ.get("USER") or "unauthenticated-cli"
    as_of_dt = _parse_as_of(as_of)

    def _run_unlocked() -> dict[str, Any]:
        if apply and audit_root.exists():
            pre_ver = verify_audit_trail(audit_root, strict_chain=True, _acquire_shared_lock=False)
            if pre_ver["evidence_status"] in ("BLOCK", "HOLD"):
                raise RecoveryRequiredError(
                    f"RECOVERY_REQUIRED: audit_root has unresolved integrity errors ({pre_ver['evidence_status']}); apply blocked."
                )

        before = audit_inventory(
            inventory_path,
            audit_root=audit_root,
            stale_days=stale_days,
            as_of=as_of_dt,
            _acquire_shared_lock=not apply,
        )
        if before.status == "not_scorable":
            raise ValueError(f"inventory is not scorable: {'; '.join(before.fails)}")

        source_sha = _sha256_file(inventory_path) if apply else None
        data = _load_json_strict(inventory_path, lossless=apply)
        now_iso = utc_now_iso(microseconds=True)
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        tx_id = f"{ts}-{uuid.uuid4().hex[:8]}"
        changes = _plan_mechanical_changes(data, inventory_path.name, actor_label, now_iso, tx_id)

        backup_dir: Path | None = None
        trail_path: Path | None = None
        pre_sha: str | None = None
        post_sha: str | None = None
        write_status = "dry_run"

        if apply and changes:
            expected_post = hashlib.sha256(_inventory_bytes(data)).hexdigest()
            if any(c in inventory_path.name for c in "\r\n") or not inventory_path.name.strip():
                raise ValueError("unrepresentable backup filename")
            actor_label.encode("utf-8")
            audit_root.mkdir(parents=True, exist_ok=True)
            # 1. Pre-write backup with exclusive directory creation
            backup_dir = audit_root / f"alcoa-clean-{tx_id}"
            backup_dir.mkdir(parents=True, exist_ok=False)
            backup_file = backup_dir / inventory_path.name
            shutil.copy2(inventory_path, backup_file)
            with backup_file.open("rb") as fh:
                os.fsync(fh.fileno())
            pre_sha = _sha256_file(backup_file)
            if pre_sha != source_sha:
                raise RecoveryRequiredError("inventory changed before backup")
            sha_file = backup_dir / f"{inventory_path.name}.sha256"
            with sha_file.open("x", encoding="utf-8") as fh:
                fh.write(f"{pre_sha}  {inventory_path.name}\n")
                fh.flush()
                os.fsync(fh.fileno())
            _fsync_dir(backup_dir)

            # 2. Write-Ahead Audit Log BEFORE modifying target inventory
            trail_path = audit_root / f"alcoa-clean-{tx_id}.jsonl"
            prev_hash = GENESIS_HASH
            seq = 0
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
                seq,
            )
            prev_hash = begin_rec["entry_hash"]
            seq += 1

            with trail_path.open("x", encoding="utf-8") as fh:
                fh.write(json.dumps(begin_rec, ensure_ascii=False) + "\n")
                for item in changes:
                    chained = _chain_entry(asdict(item), prev_hash, seq)
                    prev_hash = chained["entry_hash"]
                    seq += 1
                    fh.write(json.dumps(chained, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            _fsync_dir(audit_root)

            # 3. Precondition check + Atomic target mutation
            if _sha256_file(inventory_path) != pre_sha:
                raise RecoveryRequiredError("inventory file changed concurrently before atomic replace")
            atomic_write_json(inventory_path, data)
            post_sha = _sha256_file(inventory_path)
            if post_sha != expected_post:
                raise RecoveryRequiredError("inventory changed after atomic replace")

            # 4. Append commit marker with post-write SHA-256
            commit_rec = _chain_entry(
                {
                    "ts": utc_now_iso(microseconds=True),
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
                seq,
            )
            with trail_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(commit_rec, ensure_ascii=False) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            write_status = "committed"
        elif apply and not changes:
            write_status = "no_changes"

        after = audit_inventory(
            inventory_path,
            audit_root=audit_root,
            stale_days=stale_days,
            as_of=as_of_dt,
            _acquire_shared_lock=not apply,
        )
        return {
            "result_version": RESULT_VERSION,
            "mode": "apply" if apply else "dry-run",
            "write_status": write_status,
            "quality_status": after.status,
            "evidence_status": after.evidence_status,
            "as_of": after.as_of,
            "tx_id": tx_id if (apply and changes) else None,
            "changes_count": len(changes),
            "pre_sha256": pre_sha,
            "post_sha256": post_sha,
            "backup_dir": str(backup_dir) if backup_dir else None,
            "trail_path": str(trail_path) if trail_path else None,
            "before_score": before.overall_score,
            "after_score": after.overall_score,
            "after_fails": after.fails,
            "remaining_blockers": after.remaining_blockers,
            "scoring_disclaimer": SCORING_DISCLAIMER,
        }

    if apply:
        if audit_root.is_symlink() or inventory_path.is_symlink():
            raise ValueError("symlink inventory or audit_root rejected")
        with _inventory_and_audit_locks(inventory_path, audit_root, allow_unlocked=allow_unlocked_apply):
            return _run_unlocked()
    return _run_unlocked()
