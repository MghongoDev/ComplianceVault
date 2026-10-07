# Runbook

How-to guides for operating ComplianceVault locally. Explanations live in the
README and the ADRs; reference material lives in
[docs/data_classification.md](data_classification.md).

## Prerequisites

- Python 3.12
- A virtualenv with `pip install -r requirements.txt`
- The spaCy model Presidio uses: `python -m spacy download en_core_web_sm`
  (set `CV_SPACY_MODEL=en_core_web_lg` for better recall; ~500 MB)

## Fresh build

```bash
python scripts/run_pipeline.py            # generate → detect → govern → dbt run → dbt test
python scripts/run_pipeline.py --rows 200 # smaller demo dataset
```

What you should see: 2,000 rows in bronze, a per-column PII scan summary, the
silver staging build line, and `dbt test` ending `PASS=18`.

## Query a role view

All reads go through the choke point — never query bronze or silver directly:

```python
from governance.access_control import query_as_role

analyst_rows = query_as_role("select * from {view} limit 5", role="analyst", user="jsmith")
admin_rows   = query_as_role("select * from {view} limit 5", role="admin",   user="root")
```

Every call writes a row to `audit.access_log`.

## Justified unmasked access

```python
from governance.access_control import lookup_customer_unmasked, admin_decrypt_field

lookup_customer_unmasked(7, role="support", user="mreyes",
                         justification="Ticket 4021: delivery failure")

admin_decrypt_field(7, "ssn_encrypted", role="admin", user="root",
                    justification="Compliance review CV-2026-01")
```

Both write to `audit.sensitive_access_log`. Wrong role → `PermissionError` or
`UnauthorizedAccessError`. Empty justification → `PermissionError`.

## Right-to-be-forgotten deletion

```bash
python -m governance.deletion_workflow 42
```

The certificate lists every layer touched, the views that reflected the
deletion, and the completion time. Confirm zero rows remain:

```bash
python - <<'EOF'
from governance.db import connect
con = connect()
for name in ("bronze.customers_raw", "silver.stg_customers_governed", "gold.customers_analyst_view"):
    n = con.execute(f"select count(*) from {name} where customer_id = 42").fetchone()[0]
    print(name, n)
con.close()
EOF
```

## Scheduled compliance checks

`governance/compliance_monitor.py` exposes two checks for cron or Airflow:

```bash
python - <<'EOF'
from governance.compliance_monitor import check_unusual_sensitive_access, check_pii_leakage_in_gold
print(check_unusual_sensitive_access(threshold=5, window_hours=1))
print("leaked rows:", check_pii_leakage_in_gold())
EOF
```

Recommended schedule: anomaly check every 15 minutes; leak check after every
pipeline run and daily.

## Encryption key

- The key lives at `secrets/encryption.key` (gitignored). Back it up like a
  production secret: losing it makes all ciphertext unrecoverable.
- Deleting the file generates a NEW key on the next run; old ciphertext then
  fails decryption with an explicit InvalidToken error.
- Key rotation (re-encrypt under a new key) is not implemented; see ADR-0004.

## Audit log growth

`audit.access_log` grows without bound in this build. For long-lived local
databases, archive rows older than N days:

```sql
delete from audit.access_log where accessed_at < now() - interval 90 days;
```

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Catalog Error: schema "gold" does not exist` | dbt has not run against this database | `python scripts/run_pipeline.py` |
| `IO Error: Could not set lock on file` | Two processes writing the DuckDB file | Close other connections; DuckDB allows one writer per file |
| dbt resolves the wrong data file | Relative profile path resolves from the working directory | Run dbt from `dbt/` (`cd dbt && dbt run --profiles-dir .`) or set `CV_DB_PATH` |
| Presidio misses ssn/payment columns | Custom recognizers not registered | Use `governance.pii_detection` (registers them); not a bare AnalyzerEngine |
| `Skipping rule-coverage check` in the silver build | Detection never ran | `python -m governance.pii_detection` before building silver |
| `InvalidToken` on decrypt | Key changed or file deleted | Restore the original key; see ADR-0004 |
