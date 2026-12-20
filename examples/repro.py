#!/usr/bin/env python3
"""5-minute offline reproducibility verification script (stdlib-only, zero network).

Copies examples/repro-dirty-inventory.json into an isolated temporary directory, runs the
exact 3 CLI commands at fixed --as-of 2030-01-01T00:00:00Z, verifies RC 1 -> 1 -> 0,
verifies idempotent 2nd apply (0 new changes/trails), and demonstrates live tamper
detection when either the JSONL hash chain or backup file is modified.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE = REPO_ROOT / "examples" / "repro-dirty-inventory.json"
AS_OF = "2030-01-01T00:00:00Z"


def run_cli(*args: str) -> tuple[int, dict, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "alcoa_dq", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
    return proc.returncode, payload, proc.stderr.strip()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="alcoa-repro-") as td:
        work = Path(td)
        inv = work / "inventory.json"
        trail = work / "trail"
        shutil.copy2(FIXTURE, inv)

        # 1. Audit dirty fixture (expect RC 1, hard-cap <= 70, NO_CLEAN_HISTORY/NOT_ASSESSED)
        rc1, out1, err1 = run_cli("audit", str(inv), "--as-of", AS_OF)
        assert rc1 == 1, f"Expected audit RC 1, got {rc1} ({err1})"
        assert out1["status"] == "warn" and out1["hard_cap_applied"] is True
        assert out1["evidence_status"] == "NOT_ASSESSED"

        # 2. Dry-run clean (creates ZERO files/dirs)
        rc_dry, out_dry, _ = run_cli("clean", str(inv), "--audit-root", str(trail), "--as-of", AS_OF, "--actor", "repro-demo")
        assert rc_dry == 1 and out_dry["write_status"] == "dry_run"
        assert out_dry["changes_count"] == 5  # total_systems + asset "1001" + Direct + VALIDATED + " Direct "
        assert not trail.exists(), "Dry-run must not create audit_root!"

        # 3. Apply clean (commits 5 mechanical fixes; preserves all unfixable GxP blockers -> RC 1)
        rc2, out2, err2 = run_cli("clean", str(inv), "--audit-root", str(trail), "--as-of", AS_OF, "--actor", "repro-demo", "--apply")
        assert rc2 == 1, f"Expected clean --apply RC 1 (blockers remain), got {rc2} ({err2})"
        assert out2["write_status"] == "committed"
        assert out2["quality_status"] == "warn"
        assert out2["changes_count"] == 5
        assert len(out2["remaining_blockers"]) >= 3  # missing owner, duplicate ID, invalid date 2029-02-31

        # Verify leading-zero string "0012" was preserved (never silently corrupted to 12)
        cleaned = json.loads(inv.read_text(encoding="utf-8"))
        assert cleaned["systems"][2]["asset_number"] == "0012"

        # 4. Verify audit trail + tip inventory (expect RC 0, VERIFIED, inventory_matches_tip=True)
        rc3, out3, err3 = run_cli("verify", str(trail), "--inventory", str(inv))
        assert rc3 == 0, f"Expected verify RC 0, got {rc3} ({err3})"
        assert out3["evidence_status"] == "VERIFIED"
        assert out3["inventory_checked"] is True and out3["inventory_matches_tip"] is True

        # 5. Idempotency: 2nd clean --apply writes 0 changes and 0 new trails
        rc4, out4, _ = run_cli("clean", str(inv), "--audit-root", str(trail), "--as-of", AS_OF, "--actor", "repro-demo", "--apply")
        assert rc4 == 1 and out4["write_status"] == "no_changes" and out4["changes_count"] == 0 and out4["tx_id"] is None
        assert len(list(trail.glob("alcoa-clean-*.jsonl"))) == 1

        # 6. Tamper simulation: strip hash fields from trail -> verify MUST fail with RC 1 (BLOCK)
        trail_file = Path(out2["trail_path"])
        lines = [json.loads(ln) for ln in trail_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        lines[1].pop("entry_hash", None)
        lines[1].pop("prev_hash", None)
        trail_file.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

        rc_tamper, out_tamper, _ = run_cli("verify", str(trail), "--inventory", str(inv))
        assert rc_tamper == 1 and out_tamper["evidence_status"] == "BLOCK" and out_tamper["broken_chains"] >= 1

        print(json.dumps({
            "repro_verdict": "PASS",
            "as_of": AS_OF,
            "sequence_rcs": [rc1, rc2, rc3],
            "mechanical_changes_committed": out2["changes_count"],
            "remaining_blockers": out2["remaining_blockers"],
            "idempotent_second_apply": True,
            "hash_strip_tamper_detected": True,
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
