# GxP ALCOA+ 6-Dimension Data Quality Kit

A lightweight, zero-dependency Python pattern and audit checklist for keeping **GxP computerized system inventories and configuration registries** clean, verifiable, and inspection-ready.

## Why This Exists

In regulated pharmaceutical manufacturing (EU GMP Annex 11, FDA 21 CFR Part 11, GAMP 5 2nd Edition), system inventories, interface maps, and configuration baselines silently drift over time: summary counts diverge from actual rows, numeric IDs mix strings and integers, controlled impact classifications drift in casing, and ad-hoc fixes overwrite files without a defensible audit trail.

This kit combines **six operational data quality dimensions** with **ALCOA+ technical controls**:

1. **Referential Completeness** — summary metadata matches actual record counts; required fields are populated.
2. **Type & Domain Consistency** — uniform numeric identifiers, controlled enums (`direct`, `indirect`, `none`), ISO-8601 dates.
3. **Ownership & Entity Parity** — every Direct GxP system has an accountable System Owner (**hard score cap ≤ 70** if violated, preventing score inflation).
4. **Uniqueness & Single SSoT** — zero duplicate system identifiers.
5. **Freshness** — periodic review timestamps exceeding the SOP window are **flagged, never fabricated**.
6. **ALCOA+ Traceability** — every `--apply` cleanup produces a pre-write copy with `.sha256` digest, an append-only JSONL audit trail (`ts`, `actor`, `file`, `record_id`, `field`, `old`, `new`, `reason`), and an atomic write (`temp → fsync → os.replace`).

## Quick Start

```bash
python3 -m pytest -q
```

```python
from pathlib import Path
from alcoa_dq import audit_inventory, clean_inventory

inv = Path("templates/inventory-schema.example.json")
report = audit_inventory(inv)
print(report.overall_score, report.dimensions, report.fails)

# Preview deterministic mechanical fixes (default dry-run, zero writes)
preview = clean_inventory(inv, audit_root=Path("./audit-trails"), apply=False)
```

## Included Assets

- [`alcoa_dq/engine.py`](alcoa_dq/engine.py) — stdlib-only 6-dimension evaluator and ALCOA+ cleaner.
- [`templates/gxp-config-audit-checklist.md`](templates/gxp-config-audit-checklist.md) — periodic review checklist mapped to ALCOA+.
- [`templates/inventory-schema.example.json`](templates/inventory-schema.example.json) — example GxP system inventory.
- [`tests/test_engine.py`](tests/test_engine.py) — unit tests covering dry-run safety, SHA-256 backup + JSONL trail, and hard-cap enforcement.

## Author & Related Technical Notes

- **Author:** Nam Pham (Pham Duc Phuong Nam) — GMP Pharmaceutical Automation Engineer · Sales Manager, ESTC (ESEC Group)
- **ORCID:** [0009-0007-7436-2214](https://orcid.org/0009-0007-7436-2214)
- **Related Technical Note (Zenodo DOI):** *System Impact Assessment (SIA) Under GAMP 5 (2nd Edition)* — [doi.org/10.5281/zenodo.24389285](https://doi.org/10.5281/zenodo.24389285)
- **Technical Portal:** [nampham.net](https://nampham.net)

## License

MIT License — see [`LICENSE`](LICENSE).
