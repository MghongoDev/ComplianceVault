# Implementation Plan: ComplianceVault

A PII-aware data pipeline with automated detection, boundary masking/encryption,
role-based access, full audit logging, and a right-to-be-forgotten deletion
cascade. All data is synthetic (Faker). Built from
`compliancevault-implementation-guide.md` in the repository root.

## Architecture Decisions

- Masking and encryption happen at the bronze→silver boundary. Silver holds no
  plaintext direct identifiers. Gold views read only governed silver data.
- Python builds `silver.stg_customers_governed` (the only masked materialized
  table). dbt owns the contract model `customers_governed` (view) and the three
  gold role views, plus the PII-leakage tests. One materialization point;
  views propagate deletions for free.
- Deletion cascades by enumerating materialized tables that carry
  `customer_id`, not by hardcoding table names. The deletion log stores a
  hashed ID, never a raw one.
- All reads go through `query_as_role` (role allowlist + audit write).
  Unmasked lookups and ciphertext decryption are separate functions that
  demand a role and a written justification, and log a sensitive-access event.
- Presidio runs on `en_core_web_sm` (fast, CI-friendly). The model name is an
  env var. Custom recognizers cover the synthetic SSN and payment formats.

## Task List

### Phase 1: Foundation
- [ ] Task 1: Scaffold the venv, requirements.txt, .gitignore, package layout, and git init.
      Verify: `pip install -r requirements.txt` succeeds; `git status` clean tree tracked.
- [ ] Task 2: Generator → `bronze.customers_raw` (2,000 seeded synthetic rows).
      Verify: script runs; `select count(*)` returns 2000; no duplicate emails.

### Checkpoint: Foundation
- [ ] Bronze loads with correct shape and row count

### Phase 2: Detection and governance core
- [ ] Task 3: PII detection with a Presidio scan per column and custom recognizers,
      classification persisted to `bronze.pii_classification`.
      Verify: scan flags name/email/phone/location + SSN/payment via custom recognizers.
- [ ] Task 4: Masking + encryption modules (`masking.py`, `encryption.py`).
      Verify: unit tests for every mask function and encrypt/decrypt round trip.
- [ ] Task 5: `apply_governance` → `silver.stg_customers_governed`.
      Verify: zero plaintext SSN-format or full-email values in silver; row count matches bronze.

### Checkpoint: Governance core
- [ ] Detection output persisted; silver provably contains no plaintext direct identifiers

### Phase 3: Access, audit, deletion
- [ ] Task 6: dbt project with sources, a silver contract model, three gold views,
      schema tests, two PII-leakage tests.
      Verify: `dbt run` and `dbt test` pass; leakage tests fail when masking is broken.
- [ ] Task 7: Access control with the `query_as_role` choke point and role allowlist,
      justified unmasked lookup, admin-only decryption.
      Verify: unit tests: unknown role raises; analyst view lacks encrypted columns.
- [ ] Task 8: Audit logging for access and sensitive access, with justification.
      Verify: every `query_as_role` call writes a row; non-admin decryption raises.
- [ ] Task 9: Deletion workflow that cascades across all materialized layers,
      hashed deletion certificate.
      Verify: isolated test DB: record gone from bronze/silver/gold; hashed audit row retained.

### Checkpoint: Governance behaviors
- [ ] Role enforcement, audit trail, and deletion cascade all proven by tests

### Phase 4: Operations and polish
- [ ] Task 10: Compliance monitor with sensitive-access anomaly checks and gold leak checks.
      Verify: unit tests with seeded audit rows.
- [ ] Task 11: CI with GitHub Actions for unit tests and dbt governance tests.
      Verify: workflow YAML valid; commands match what runs locally.
- [ ] Task 12: Docs including README, data_classification.md, ADRs 0001-0004, runbook, and plan/todo.
      Verify: README quick start works on a fresh clone path; docs match the code.
- [ ] Task 13: Final verification with full pytest, `dbt run && dbt test`,
      end-to-end pipeline run; radon complexity pass; commits per slice.

### Checkpoint: Complete
- [ ] All acceptance criteria met; suite green; docs truthful

## Risks and Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Python 3.14 wheels missing for spaCy/dbt | High | Use a python3.12 venv (confirmed available) |
| Presidio misses synthetic SSN/payment formats | Medium | Custom PatternRecognizers; scan output verified against known ground truth |
| dbt writes to the same DuckDB file as long-lived Python connections | Medium | Close connections before dbt subprocess; profile path via `CV_DB_PATH` env var |
| spaCy model download slow in CI | Low | `en_core_web_sm`, cached pip step; document the lg trade-off |
| duckdb file lock contention in tests | Low | Each test gets its own tmp DB path; no cross-process writes |

## Open Questions

- None blocking. Snowflake stretch goal is out of scope for this build.
