"""Wrong-answer regressions against 702a9f5."""

import hashlib
import json
from pathlib import Path

import pytest

from alcoa_dq import engine
from alcoa_dq.cli import main

DAY = "2030-01-01"


@pytest.fixture
def inv(tmp_path):
    path = tmp_path / "i.json"
    record = dict(system_id="A", name="EMS", owner="QA", gxp_impact="direct",
                  status="validated", asset_number=1, last_reviewed=DAY)
    path.write_text(json.dumps(dict(meta=dict(total_systems=1, site_id="S"), systems=[record])))
    return path


@pytest.fixture
def root(tmp_path):
    return tmp_path / "trail"


def dirty(inv):
    inv.write_text(inv.read_text().replace("validated", "Validated"))


@pytest.fixture
def committed(inv, root):
    dirty(inv)
    return engine.clean_inventory(inv, audit_root=root, apply=True, as_of=DAY)


@pytest.mark.parametrize("field", ["seq", "schema_version", "planned_changes", "actor_verified", "old", "new",
                                   "record_index", "post_sha256", "ts"])
def test_inconsistent_transaction(committed, root, field):
    trail = Path(committed["trail_path"])
    begin, mutation, commit = map(json.loads, trail.read_text().splitlines())
    if field == "seq":
        del commit[field]
    elif field == "schema_version":
        mutation[field] = 3
    elif field == "planned_changes":
        begin[field] = True
    elif field == "actor_verified":
        mutation[field] = True
    elif field == "post_sha256":
        commit[field] = "0" * 64
    elif field == "ts":
        commit[field] = "invalid"
    else:
        mutation[field] = 7
    prev = engine.GENESIS_HASH
    with trail.open("w") as fh:
        for row in (begin, mutation, commit):
            del row["entry_hash"]
            row["prev_hash"] = prev
            prev = hashlib.sha256(engine._canonical_json(row).encode()).hexdigest()
            row["entry_hash"] = prev
            print(json.dumps(row), file=fh)
    assert engine.verify_audit_trail(root)["evidence_status"] == "BLOCK"


def test_extra_backup(committed, root):
    (Path(committed["backup_dir"]) / "other.json").write_text("{}")
    assert engine.verify_audit_trail(root)["evidence_status"] == "BLOCK"


def test_unicode_lines(inv, root):
    dirty(inv)
    result = engine.clean_inventory(inv, audit_root=root, apply=True, actor="QA\u2028Team")
    assert result["evidence_status"] == "VERIFIED"


def test_filename_spaces(inv, root):
    dirty(inv)
    path = inv.rename(inv.with_name(" i.json "))
    assert engine.clean_inventory(path, audit_root=root, apply=True)["evidence_status"] == "VERIFIED"


def test_blocked_audit_exit(inv, root):
    root.touch()
    assert main(["audit", str(inv), "--audit-root", str(root), "--as-of", DAY]) == 1


def test_broken_evidence_keeps_cap(committed, inv, root):
    Path(committed["trail_path"]).write_text("")
    rep = engine.audit_inventory(inv, audit_root=root, as_of=DAY)
    assert rep.evidence_status == "BLOCK"
    assert rep.overall_score == 70 and rep.status == "warn"


def test_finder_metadata_is_not_evidence(committed, root):
    (Path(committed["backup_dir"]) / ".DS_Store").write_bytes(b"x")
    assert engine.verify_audit_trail(root)["evidence_status"] == "VERIFIED"


def test_linked_parent_directory(inv):
    # macOS /tmp is a symlink, and README.md runs the demo there.
    dirty(inv)
    alias = inv.parent.parent / (inv.parent.name + "-alias")
    alias.symlink_to(inv.parent)
    path = alias / inv.name
    assert main(["clean", str(path), "--audit-root", str(alias / "trail"), "--as-of", DAY, "--apply"]) == 0
    assert main(["verify", str(alias / "trail"), "--inventory", str(path)]) == 0


@pytest.mark.parametrize("forged", [False, True])
def test_old_question_mark_id(inv, root, monkeypatch, forged):
    dirty(inv)
    if not forged:
        inv.write_text(inv.read_text().replace('"A"', "0"))
    with monkeypatch.context() as m:
        m.setattr(engine, "_record_id", lambda record: "?")
        m.setattr(engine, "_check_replay", lambda *args: None)
        engine.clean_inventory(inv, audit_root=root, apply=True)
    expected = "BLOCK" if forged else "VERIFIED"
    assert engine.verify_audit_trail(root)["evidence_status"] == expected


def test_empty_evidence(committed, inv, root):
    inv.write_text('{"systems":[]}')
    rep = engine.audit_inventory(inv, audit_root=root)
    assert rep.status == "not_scorable" and rep.evidence_status == "VERIFIED"


@pytest.mark.parametrize("link", ["root", "lock"])
def test_link_apply(inv, root, link):
    dirty(inv)
    target = inv.parent / "outside"
    if link == "root":
        target.mkdir()
        root.symlink_to(target)
    else:
        root.mkdir()
        (root / ".alcoa-clean.lock").symlink_to(target)
    original = inv.read_bytes()
    assert main(["clean", str(inv), "--audit-root", str(root), "--apply"]) == 2
    assert inv.read_bytes() == original
    assert not target.exists() or not list(target.iterdir())


def test_interrupted_backup(inv, root, monkeypatch):
    dirty(inv)
    with monkeypatch.context() as m:
        def interrupt(*args):
            raise OSError("interrupted")
        m.setattr(engine.shutil, "copy2", interrupt)
        with pytest.raises(OSError):
            engine.clean_inventory(inv, audit_root=root, apply=True)
    with pytest.raises(engine.RecoveryRequiredError):
        engine.clean_inventory(inv, audit_root=root, apply=True)


def test_edit_before_copy(inv, root, monkeypatch):
    dirty(inv)
    copy = engine.shutil.copy2

    def edited(src, dst):
        src.write_text(src.read_text().replace("QA", "QC"))
        return copy(src, dst)

    monkeypatch.setattr(engine.shutil, "copy2", edited)
    with pytest.raises(engine.RecoveryRequiredError):
        engine.clean_inventory(inv, audit_root=root, apply=True)
    assert "QC" in inv.read_text()


def test_edit_after_replace(inv, root, monkeypatch):
    dirty(inv)
    write = engine.atomic_write_json

    def edited(path, payload):
        write(path, payload)
        path.write_text(path.read_text().replace("QA", "QC"))

    monkeypatch.setattr(engine, "atomic_write_json", edited)
    with pytest.raises(engine.RecoveryRequiredError):
        engine.clean_inventory(inv, audit_root=root, apply=True)
    assert engine.verify_audit_trail(root)["uncommitted_txs"] == 1


@pytest.mark.parametrize("token", ["1e-400", "0.1234567890123456789"])
def test_no_rounding(inv, root, token):
    dirty(inv)
    inv.write_text('{"measurement":' + token + ',' + inv.read_text()[1:])
    assert main(["clean", str(inv), "--audit-root", str(root), "--apply"]) == 2
    assert token in inv.read_text() and not list(root.glob("alcoa-clean-*"))


def test_overflow(inv):
    inv.write_text('{"measurement":1e400,' + inv.read_text()[1:])
    assert main(["audit", str(inv), "--as-of", DAY]) == 2


@pytest.mark.parametrize("stamp", ["2030-01-01T10:00:00+01:60", "0001-01-01T00:00:00+01:00"])
def test_review_offset(inv, stamp):
    inv.write_text(inv.read_text().replace(DAY, stamp))
    assert engine.audit_inventory(inv, as_of=DAY).hard_cap_applied


@pytest.mark.parametrize("stamp", ["2030-01-01T10:00:00+01:60", "9999-12-31T23:00:00-02:00"])
def test_as_of_offset(inv, stamp):
    assert main(["audit", str(inv), "--as-of", stamp]) == 2


def test_duplicate_numeric(inv):
    data = json.loads(inv.read_text())
    data["systems"][0]["system_id"] = 42
    data["systems"] *= 2
    data["meta"]["total_systems"] = 2
    inv.write_text(json.dumps(data))
    rep = engine.audit_inventory(inv, as_of=DAY)
    assert rep.dimension_details["uniqueness_ssot"]["duplicate_id_groups"] == 1


def test_empty_container(inv):
    inv.write_text(inv.read_text().replace('"EMS"', '[]'))
    assert engine.audit_inventory(inv, as_of=DAY).fails


def test_fraction(inv):
    stamp = DAY + "T00:00:00.1Z"
    inv.write_text(inv.read_text().replace(DAY, stamp))
    assert main(["audit", str(inv), "--as-of", stamp]) == 0


def test_directory_sync(inv, root, monkeypatch):
    import os
    import stat

    dirty(inv)
    original = inv.read_bytes()
    sync = os.fsync

    def fail_dir(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError("directory sync failed")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_dir)
    assert main(["clean", str(inv), "--audit-root", str(root), "--apply"]) == 2
    assert inv.read_bytes() == original


@pytest.mark.parametrize("suffix", ["", ".sha256"])
def test_backup_sync(inv, root, monkeypatch, suffix):
    import os

    dirty(inv)
    original = inv.read_bytes()
    sync = os.fsync

    def fail_backup(fd):
        for backup in root.glob("alcoa-clean-*/i.json" + suffix):
            if os.path.samestat(os.fstat(fd), backup.stat()):
                raise OSError("backup sync failed")
        sync(fd)

    monkeypatch.setattr(os, "fsync", fail_backup)
    assert main(["clean", str(inv), "--audit-root", str(root), "--apply"]) == 2
    assert inv.read_bytes() == original


def test_surrogate(inv, root):
    dirty(inv)
    inv.write_text(inv.read_text().replace("EMS", r"\ud800"))
    assert main(["clean", str(inv), "--audit-root", str(root), "--apply"]) == 2
    assert not list(root.glob("alcoa-clean-*"))


def test_lock_verify(committed, root, inv):
    lock = root / ".alcoa-clean.lock"
    lock.unlink()
    lock.symlink_to(inv)
    assert engine.verify_audit_trail(root)["evidence_status"] == "BLOCK"


def test_missing_tip(committed, root, inv):
    inv.unlink()
    assert main(["verify", str(root), "--inventory", str(inv)]) == 2


def test_dry_run_history(inv, root):
    result = engine.clean_inventory(inv, audit_root=root, as_of=DAY)
    assert result["evidence_status"] == "NO_CLEAN_HISTORY"
    assert not root.exists()


def test_swapped_logs(committed, inv, root):
    first = Path(committed["trail_path"])
    dirty(inv)
    second = Path(engine.clean_inventory(inv, audit_root=root, apply=True)["trail_path"])
    one, two = first.read_bytes(), second.read_bytes()
    first.write_bytes(two)
    second.write_bytes(one)
    assert engine.verify_audit_trail(root)["evidence_status"] == "BLOCK"


def test_zero_record_id(inv, root):
    dirty(inv)
    inv.write_text(inv.read_text().replace('"A"', '0'))
    result = engine.clean_inventory(inv, audit_root=root, apply=True)
    mutation = Path(result["trail_path"]).read_text().splitlines()[1]
    assert json.loads(mutation)["record_id"] == "0"


def test_v110_trail_still_verifies(committed, root):
    # v1.1.0 wrote hash-chained records without seq, schema_version or record_index.
    trail = Path(committed["trail_path"])
    prev = engine.GENESIS_HASH
    rows = list(map(json.loads, trail.read_text().splitlines()))
    with trail.open("w") as fh:
        for row in rows:
            for key in ("entry_hash", "seq", "schema_version", "record_index"):
                row.pop(key, None)
            row["prev_hash"] = prev
            prev = hashlib.sha256(engine._canonical_json(row).encode()).hexdigest()
            row["entry_hash"] = prev
            print(json.dumps(row), file=fh)
    assert engine.verify_audit_trail(root)["evidence_status"] == "VERIFIED"
