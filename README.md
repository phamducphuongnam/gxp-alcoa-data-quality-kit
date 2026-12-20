# GxP ALCOA+ 6-Dimension Data Quality Kit

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24615253.svg)](https://doi.org/10.5281/zenodo.24615253)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Scope & Compliance Boundary:** An open-source **reference implementation** for GxP computerized system inventory data quality assessment, with SHA-256 pre-write backups and write-ahead, hash-chained structured change logging. **Not a validated GxP production system.** See [Technical Limitations](#technical-limitations--compliance-boundary) below.

## Why This Exists

In regulated pharmaceutical manufacturing (EU GMP Annex 11, FDA 21 CFR Part 11, GAMP 5 2nd Edition), system inventories, interface maps, and configuration baselines silently drift over time: summary counts diverge from actual rows, numeric IDs mix strings and integers, controlled impact classifications drift in casing, and ad-hoc scripts overwrite files without a traceable change log.

This kit demonstrates a zero-dependency Python pattern combining **six operational data quality dimensions** with **ALCOA+-inspired engineering safeguards**:

1. **Referential Completeness** — summary metadata matches actual record counts; required fields are populated.
2. **Type & Domain Consistency** — uniform numeric identifiers, controlled enums (`direct`, `indirect`, `none`), ISO-8601 dates.
3. **Ownership & Entity Parity** — every Direct GxP system has an accountable System Owner (internal **hard score cap ≤ 70** if violated, preventing score inflation).
4. **Uniqueness & Single SSoT** — zero duplicate system identifiers.
5. **Freshness** — periodic review timestamps exceeding the SOP window are **flagged, never fabricated**.
6. **Structured Change Traceability (v1.1.0)** — every `apply=True` cleanup acquires an exclusive lock, generates a collision-proof transaction ID (`YYYYMMDD-HHMMSS-<uuid8>`), creates an exclusive pre-write backup + `.sha256`, writes a **Write-Ahead, SHA-256 hash-chained JSONL log** (`tx_begin` + planned mutations, fsynced **before** touching the target file), performs an atomic temp-fsync-`os.replace` write, and appends a `tx_commit` record with `post_sha256`.

## Technical Limitations & Compliance Boundary

To avoid any overstatement in regulated environments:

1. **Not a validated GxP system:** This kit is a developer/QA reference pattern. Production use in a GMP environment requires formal Computer System Validation (CSV), OS/filesystem access controls, and procedural governance under your Quality Management System (QMS).
2. **Tamper-evident local log ≠ WORM immutability:** The SHA-256 hash chain and exclusive file creation (`"x"`) make accidental overwrite or casual local edits detectable by `verify_audit_trail()`, and write-ahead ordering exposes interrupted writes (`tx_begin` without `tx_commit`). True immutability requires external WORM storage, write-once object locks, or cryptographic signing outside the host filesystem.
3. **Caller-supplied `actor` metadata:** The `actor` string recorded in JSONL logs is explicitly tagged `actor_verified: false`. It is **not** an authenticated user identity or electronic signature under 21 CFR Part 11 / EU GMP Annex 11 §14.
4. **Operational triage heuristic, not a regulatory score:** The `0–100` score, `<= 70` hard-cap, and `>= 85` `"ok"` status are internal engineering triage thresholds defined by this kit — **not** compliance thresholds from FDA, EMA, PIC/S, or ISPE.

## Quick Start

```bash
python3 -m pytest -q
```

```python
from pathlib import Path
from alcoa_dq import audit_inventory, clean_inventory, verify_audit_trail

inv = Path("templates/inventory-schema.example.json")
report = audit_inventory(inv)
print(report.overall_score, report.dimensions, report.fails)

# Preview deterministic mechanical fixes (default apply=False, zero writes)
preview = clean_inventory(inv, audit_root=Path("./audit-trails"), apply=False)

# Apply mechanical fixes with write-ahead hash-chained JSONL + SHA-256 backup
result = clean_inventory(inv, audit_root=Path("./audit-trails"), actor="qa-engineer", apply=True)
print(verify_audit_trail(Path("./audit-trails")))
```

## Included Assets

- [`alcoa_dq/engine.py`](alcoa_dq/engine.py) — stdlib-only 6-dimension evaluator, write-ahead hash-chained cleaner, and trail verifier (`v1.1.0`).
- [`templates/gxp-config-audit-checklist.md`](templates/gxp-config-audit-checklist.md) — periodic review checklist mapped to ALCOA+.
- [`templates/inventory-schema.example.json`](templates/inventory-schema.example.json) — example GxP system inventory.
- [`tests/test_engine.py`](tests/test_engine.py) — unit tests covering dry-run safety, write-ahead ordering, simulated mid-write crash detection, hash-chain tamper detection, same-second transaction uniqueness, and hard-cap enforcement.

## Changelog

- **`v1.1.0` (2026-11-28 · `DOI: 10.5281/zenodo.24617406`):** Hardened audit logging with Write-Ahead Log ordering (`tx_begin` → atomic write → `tx_commit`), SHA-256 hash chaining, unique UUID `tx_id` + exclusive creation (`"x"`/`exist_ok=False`) + file lock, explicit `actor_verified: false` flag, scoring heuristic disclaimer, and crash/tamper/concurrency tests.
- **`v1.0.0` (2026-11-28):** Initial public release (`DOI: 10.5281/zenodo.24615254`).

## Author & Related Technical Notes

- **Author:** Nam Pham (Pham Duc Phuong Nam) — GMP Pharmaceutical Automation Engineer · Sales Manager, ESTC (ESEC Group)
- **ORCID:** [0009-0007-7436-2214](https://orcid.org/0009-0007-7436-2214)
- **Related Technical Note (Zenodo Concept DOI):** *System Impact Assessment (SIA) Under GAMP 5 (2nd Edition)* — [doi.org/10.5281/zenodo.24389285](https://doi.org/10.5281/zenodo.24389285)
- **Technical Portal:** [nampham.net](https://nampham.net)

## License

MIT License — see [`LICENSE`](LICENSE).
