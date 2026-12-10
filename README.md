# ComplianceVault

A PII-aware data pipeline that shows governance built into the architecture:
automated PII detection, masking and encryption at the bronze→silver boundary,
role-based gold views, full audit logging, and a right-to-be-forgotten
deletion workflow that cascades correctly across layers, all on synthetic
data, fully testable, with CI that fails the build if plaintext PII ever
leaks into a governed layer.

**All data in this repo is synthetic (Faker). Never load real personal data
into this project.**

## Problem

GDPR and CCPA make two things mandatory for pipelines holding personal data:
limit who can see each field, and erase a person on request. Most portfolio
projects bolt masking onto the reporting layer. That fails in two ways: one
new consumer or dashboard leaks everything, and deletion requests miss
downstream copies. This project applies both controls where the data enters
the pipeline, then proves the controls with tests.

## Architecture

```
Faker generator ──▶ bronze.customers_raw        (raw, pipeline-only)
                         │
                         ▼   governance/apply_governance.py — the boundary
                    silver.stg_customers_governed  (masked + encrypted; the only materialized governed table)
                         │
                         ▼   dbt: contract view + role views
        gold.customers_analyst_view   masked, no street, year of birth
        gold.customers_support_view   masked + masked street address
        gold.customers_admin_view     full governed row (audit-logged reads)
                         │
                         ▼
        audit.access_log / audit.sensitive_access_log / audit.deletion_log
```

Key property: **silver never contains plaintext direct identifiers.** Gold
views can only project governed data, so adding a consumer cannot create a
leak by omission. Plaintext exists downstream of bronze only inside two
functions that demand a role, a written justification, and log before they
produce a value.

## Repository layout

| Path | Purpose |
|---|---|
| `generator/` | Seeded synthetic data into bronze |
| `governance/pii_detection.py` | Presidio scan → `bronze.pii_classification` |
| `governance/apply_governance.py` | The bronze→silver boundary (COLUMN_RULES) |
| `governance/masking.py`, `governance/encryption.py` | Masking transforms, Fernet encryption |
| `governance/access_control.py` | Role allowlist + justified lookups + admin decryption |
| `governance/audit_log.py` | Access log and sensitive-access log |
| `governance/deletion_workflow.py` | Right-to-be-forgotten cascade + certificate |
| `governance/compliance_monitor.py` | Anomaly and leak checks for scheduling |
| `dbt/` | Contract model, gold role views, PII-leakage tests |
| `tests/` | 33 tests covering every governance behavior |
| `docs/` | Classification table, ADRs, runbook |

## Quick start

```bash
python3.12 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python -m spacy download en_core_web_sm
python scripts/run_pipeline.py
```

The pipeline prints the detection scan, builds silver, and finishes with
`dbt test` at `PASS=18`. Configuration is env-var driven; see
[.env.example](.env.example).

## Key design decisions

- **Masking and encryption at the bronze→silver boundary, not in gold views.**
  One rule per column in one place ([ADR-0001](docs/decisions/0001-masking-at-bronze-silver-boundary.md)).
- **dbt owns the contract, Python owns the single materialization.** Views all
  the way down means deletions propagate for free
  ([ADR-0002](docs/decisions/0002-dbt-contract-over-python-materialization.md)).
- **Role checks enforced in application code.** DuckDB has no native RLS; the
  limitation is stated plainly, with the warehouse-native path as the upgrade
  ([ADR-0003](docs/decisions/0003-application-enforced-rls.md)).
- **Decryption demands a written justification; the deletion log stores a
  hash, not an ID.** You must prove a deletion without the proof itself being
  PII ([ADR-0004](docs/decisions/0004-justification-gated-decryption-and-hashed-deletion-log.md)).

The full column register lives in
[docs/data_classification.md](docs/data_classification.md), the source of
truth the code implements, including where automated detection disagreed with
it and why the table wins.

## Evidence

Transcripts from a real run (reproduce with the Quick start plus the runbook).

**Deletion cascade: record exists in three layers, is deleted, proof retained:**

```
$ python -m governance.deletion_workflow 42
{
  "customer_id": 42,
  "requested_by": "compliance-team",
  "layers_processed": [
    {"layer": "bronze.customers_raw",         "rows_deleted": 1},
    {"layer": "silver.stg_customers_governed", "rows_deleted": 1}
  ],
  "views_auto_reflected": [
    "gold.customers_admin_view", "gold.customers_analyst_view",
    "gold.customers_support_view", "silver.customers_governed"
  ],
  "status": "completed"
}

bronze.customers_raw: 0 rows for customer 42; 1999 total remain
silver.stg_customers_governed: 0 rows for customer 42; 1999 total remain
gold.customers_analyst_view: 0 rows for customer 42; 1999 total remain
deletion log: [('504c2ce8fd66fb1c', 'compliance-team')]   ← hashed, no PII
```

**Boundary holds: scans against the governed layer:**

```
plaintext SSN format in ssn_encrypted: 0
unmasked emails (no ***):             0
sample: [(1, 'A*** H***', 'd***@example.net', '1988',
          'gAAAAABqxkAa5MfH_Y99-hpekntHgzxlD7zaI4...'), ...]
```

**The dbt leakage tests catch a deliberate break.** Comment out the masking
call in `apply_governance.py`, rebuild, and `dbt test` fails with
`assert_no_plaintext_email_in_gold_analyst_view` returning rows; the same
control CI enforces on every push:

```
$ dbt test --profiles-dir .
Failure in test assert_no_plaintext_email_in_gold_analyst_view
  Got 1 result, configured to fail if num_rows > 0
Done. PASS=17 WARN=0 ERROR=1 SKIP=0 TOTAL=18
```

**Role views differ for the same customer:**

```
analyst: (1, 'A*** H***', 'd***@example.net', '***-***-8888', '1988', ...)
support: (1, 'A*** H***', 'd***@example.net', '***-***-8888', 'Main St', ...)
admin:   (1, 'A*** H***', 'd***@example.net', '***-***-8888', '1988', 'gAAAAABqxkAa...', ...)
```

## How to operate it

The [runbook](docs/runbook.md) covers fresh builds, role queries, justified
lookups, deletions, scheduled monitoring, and key handling. Run tests with
`pytest tests/ -v`; lint with `ruff check governance generator tests scripts`.

## What I would do differently at scale

- Move enforcement into the warehouse: Snowflake dynamic data masking and
  row-access policies put the control below every code path, so no query can
  bypass it. Application-enforced RBAC is a stopgap I would not ship.
- Managed KMS with rotation instead of a key file. A lost key means lost data;
  this build tells you that loudly but cannot recover.
- Query-plan-based column audit instead of logging the query text.
- Stream detection results into the catalog as column tags, so classification
  follows the data into every downstream tool.
- Audit log archival to cold storage on a schedule; this build has no
  retention policy.

## Stretch goals not yet built

Snowflake masking policies; consent management with SCD2 opt-in history;
Fernet key rotation; applying the same boundary to a CDC stream; a self-serve
temporary-elevation workflow with expiry.
