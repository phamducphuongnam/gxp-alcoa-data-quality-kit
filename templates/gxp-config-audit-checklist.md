# GxP System Inventory & Configuration Audit Checklist (6-Dimension × ALCOA+)

Use this checklist during periodic reviews (EU GMP Annex 11 Clause 11) and pre-audit readiness checks for computerized system inventories and configuration baselines.

| Dimension | ALCOA+ Link | Verification Question | Pass Criterion |
|---|---|---|---|
| **1. Referential Completeness** | Complete | Do summary counts match actual inventory entries, and are all required metadata fields populated? | 0 count drift; 0 missing required fields |
| **2. Type & Domain Consistency** | Consistent, Accurate | Are numeric identifiers uniformly typed and controlled enums (`direct`/`indirect`/`none`) normalized? | 0 mixed string/integer IDs; 0 invalid enums |
| **3. Ownership & Entity Parity** | Attributable | Does every Direct GxP system have an accountable System Owner and unambiguous site/system identifier? | 100% Direct GxP systems assigned (Hard Cap if violated) |
| **4. Uniqueness & Single SSoT** | Original, Enduring | Is there exactly one canonical inventory source with zero duplicate `system_id` records? | 0 duplicates; 0 parallel unmaintained copies |
| **5. Freshness** | Contemporaneous | Are periodic review timestamps within the SOP review window, with overdue items flagged rather than silently overwritten? | 0 unflagged overdue reviews; 0 fabricated timestamps |
| **6. ALCOA+ Traceability** | Original, Attributable, Enduring | Does every automated cleanup produce a pre-write SHA-256 backup, an append-only `old -> new` JSONL trail, and an atomic file replacement? | 100% valid JSONL records + matching SHA-256 backup |
