# GxP ALCOA+ Data Quality & Local Audit-Trail Kit (`v1.2.0`)

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24615253.svg)](https://doi.org/10.5281/zenodo.24615253)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Scope & Compliance Boundary:** Reference implementation for operational triage of supplied computerized-system inventories and recorded mechanical changes. **Not GxP-validated and not a compliance determination.** Does not provide authenticated electronic signatures or WORM archival storage. See [Technical Limitations](#technical-limitations--compliance-boundary).

## 5-Minute Offline Reproducibility (Zero Dependencies · Python ≥ 3.10)

Copy the synthetic dirty fixture to a scratch directory and run the exact 3 CLI commands at a fixed UTC timestamp (`--as-of 2030-01-01T00:00:00Z`):

```bash
mkdir -p /tmp/alcoa-demo && cp examples/repro-dirty-inventory.json /tmp/alcoa-demo/inventory.json

# 1. Audit dirty inventory (expected RC 1: 5 mechanical findings + 3 unfixable GxP blockers, hard-capped <= 70)
python3 -m alcoa_dq audit /tmp/alcoa-demo/inventory.json --as-of 2030-01-01T00:00:00Z

# 2. Apply deterministic mechanical fixes ONLY (expected RC 1: write_status=committed, 5 changes written, 3 GxP blockers preserved)
python3 -m alcoa_dq clean /tmp/alcoa-demo/inventory.json --audit-root /tmp/alcoa-demo/trail --as-of 2030-01-01T00:00:00Z --actor demo --apply

# 3. Verify hash-chained WAL + SHA-256 backup + end-to-end tip inventory (expected RC 0: evidence_status=VERIFIED)
python3 -m alcoa_dq verify /tmp/alcoa-demo/trail --inventory /tmp/alcoa-demo/inventory.json
```

Or run the self-contained offline verifier (also tests idempotent 2nd apply and live hash-strip tamper detection):

```bash
python3 examples/repro.py
python3 -m pytest -v
```

### CLI Exit Codes

| RC | Meaning |
|---:|---|
| `0` | Passed: clean `audit` (0 findings), `clean` resulting in 0 findings, or `verify` returning `evidence_status: "VERIFIED"` (and tip match when `--inventory` is passed). |
| `1` | Completed normally, but findings / `HOLD` blockers remain, or audit evidence is missing/invalid (`BLOCK`/`HOLD`/`NO_EVIDENCE`/`LEGACY_UNVERIFIED`). Note: `clean --apply` separates `write_status` (`committed`) from `quality_status` (`warn`) in stdout JSON. |
| `2` | Cannot evaluate: invalid CLI args or `--as-of`, malformed/duplicate-key/non-finite JSON, `not_scorable` inventory (`systems: []`), I/O error, `RECOVERY_REQUIRED` (uncommitted prior WAL), or unsupported platform locking. |

## What This Kit Measures (5 Operational Dimensions + Independent Evidence Status)

In `v1.2.0`, inventory quality is scored across **5 operational dimensions** while **`evidence_status`** is tracked independently (so a clean inventory with no prior `clean` history can score `100.0` while transparently reporting `evidence_status: "NO_CLEAN_HISTORY"`):

1. **Referential Completeness** — `meta.total_systems` (strict integer, rejecting `bool`) matches `len(systems)`; required fields populated.
2. **Type & Canonical Domain Consistency** — strict integer `asset_number` (rejects `bool` `True`/`False`; preserves leading-zero strings such as `"0012"` as identifiers), canonical lowercase enums (`direct`, `indirect`, `none`; `validated`, `in_qualification`, `retired`, `planned`), real calendar ISO-8601 dates (rejects `2029-02-31`).
3. **Ownership & Entity Parity** — every Direct GxP system (checked after canonical normalization so `" Direct "` cannot evade the gate) must have an accountable `owner`, and `meta.site_id` must be populated.
4. **Uniqueness & Single SSoT** — zero duplicate `system_id` values.
5. **Freshness** — deterministic UTC `as_of` comparison against `stale_days` (`age_days <= stale_days` passes; `age_days > stale_days` is stale); future dates relative to `as_of` trigger a hard blocker; missing dates are **flagged, never fabricated**.
6. **Independent Evidence Status (`verify_audit_trail`)** — strict SHA-256 hash-chain verification (`strict_chain=True` by default; stripping `entry_hash`/`prev_hash` is rejected as `BLOCK`), contiguous `seq`, strict `tx_begin → mutation* → tx_commit` state machine, two-way backup directory & SHA-256 verification, orphan backup / empty trail detection, `RECOVERY_REQUIRED` guard against piling writes onto an interrupted WAL, and optional `--inventory` tip verification.

## Technical Limitations & Compliance Boundary

1. **Not a validated GxP system:** Reference pattern only. Production use in GMP environments requires formal Computer System Validation (CSV), OS/filesystem access controls, and procedural QMS governance.
2. **Local tamper-evident log ≠ WORM immutability:** The SHA-256 hash chain and backup digest checks prove internal consistency within the local audit directory only. True immutability requires external WORM storage, object locks, or external cryptographic checkpointing/signing.
3. **Caller-supplied `actor` metadata:** Recorded as `actor_verified: false`. Not an authenticated identity or electronic signature under 21 CFR Part 11 / EU GMP Annex 11 §14.
4. **Operational triage heuristic, not a regulatory score:** The `0–100` score, `<= 70` hard-cap, and `>= 85` `"ok"` status (`policy_version: "alcoa-triage-1.2"`) are internal engineering heuristics — **not** criteria from EU GMP Annex 11, FDA 21 CFR Part 11, PIC/S PI 041-1, or ISPE GAMP 5 (2nd Edition).

## Included Assets

- [`alcoa_dq/engine.py`](alcoa_dq/engine.py) — stdlib-only evaluator, crash-safe WAL/hash-chained cleaner, and strict verifier (`v1.2.0`).
- [`alcoa_dq/cli.py`](alcoa_dq/cli.py) & [`alcoa_dq/__main__.py`](alcoa_dq/__main__.py) — stdlib CLI (`audit`, `clean`, `verify`).
- [`examples/repro-dirty-inventory.json`](examples/repro-dirty-inventory.json) & [`examples/repro.py`](examples/repro.py) — frozen 5-minute offline reproduction fixture and verifier.
- [`examples/expected-audit-before.json`](examples/expected-audit-before.json) & [`examples/expected-audit-after.json`](examples/expected-audit-after.json) — deterministic reference reports at `--as-of 2030-01-01T00:00:00Z`.
- [`templates/gxp-config-audit-checklist.md`](templates/gxp-config-audit-checklist.md) & [`templates/inventory-schema.example.json`](templates/inventory-schema.example.json) — periodic review checklist and clean baseline schema.
- [`tests/test_engine.py`](tests/test_engine.py) — deterministic, adversarial tamper, crash-recovery, concurrency, and CLI test suite.
- [`tests/test_regressions.py`](tests/test_regressions.py) — regression tests for trail forgery, concurrent edits, exact numbers, and `v1.1.0` trails.

## Changelog

- **`v1.2.0` (pre-release on `main` · Zenodo archive pending external user verification):** Deterministic UTC `as_of` & real calendar/timezone parsing; strict hash-chain verification (`strict_chain=True` blocks hash-strip bypass); two-way backup SHA-256 & orphan/empty-trail checks; `--inventory` tip verification; `RECOVERY_REQUIRED` guard on uncommitted WALs; dual inventory+audit file locking; strict JSON parser (rejects duplicate keys, `NaN`/`Infinity`, `bool`-as-`int`, symlinks); separated 5-dimension QA score + `evidence_status` + `dimension_details`; stdlib CLI (`python3 -m alcoa_dq`) and 5-minute offline repro pack. `verify` now also replays each recorded change against its backup, so entries that do not match the backup are rejected even when their hashes were recomputed (a consistent rewrite of the whole trail and its backups still needs external WORM storage to detect); `clean` detects an inventory edited while it runs instead of overwriting it and rejects numbers it cannot store exactly. Trails written by `v1.1.0` keep their previous level of checks (no replay).
- **`v1.1.0` (2026-11-28 · `DOI: 10.5281/zenodo.24617406`):** Write-ahead JSONL logging, SHA-256 hash chaining, unique UUID `tx_id`, `actor_verified: false`, heuristic disclaimer.
- **`v1.0.0` (2026-11-28 · `DOI: 10.5281/zenodo.24615254`):** Initial public release.

## Author & Related Technical Notes

- **Author:** Nam Pham (Pham Duc Phuong Nam) — Industrial Automation & OT Data Integrity Engineer · Sales Manager, ESTC (ESEC Group)
- **ORCID:** [0009-0007-7436-2214](https://orcid.org/0009-0007-7436-2214)
- **Related Technical Note (Zenodo Concept DOI):** *System Impact Assessment (SIA) Under GAMP 5 (2nd Edition)* — [doi.org/10.5281/zenodo.24389285](https://doi.org/10.5281/zenodo.24389285)
- **Technical Portal:** [nampham.net](https://nampham.net)

## License

MIT License — see [`LICENSE`](LICENSE).
