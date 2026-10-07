# ComplianceVault — Implementation Guide

A step-by-step build guide for a PII-aware data pipeline implementing automated PII detection, column-level encryption/masking, row-level access control, full audit logging, and a "right to be forgotten" deletion workflow that cascades correctly across pipeline layers.

**Estimated timeline:** 4–6 weeks part-time, or 2–3 weeks full-time.

**A note before you start:** this project uses **entirely synthetic PII** that you generate yourself with Faker. Never load real customer data, scraped personal data, or any dataset containing real individuals' information into this project — the point is to demonstrate governance engineering, not to handle actual sensitive data outside a controlled, compliant environment.

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Prerequisites & Accounts](#2-prerequisites--accounts)
3. [Local Environment Setup](#3-local-environment-setup)
4. [Generate a Synthetic PII Dataset](#4-generate-a-synthetic-pii-dataset)
5. [Design the Layered Governance Model](#5-design-the-layered-governance-model)
6. [Automated PII Detection & Classification](#6-automated-pii-detection--classification)
7. [Column-Level Masking & Encryption](#7-column-level-masking--encryption)
8. [Row-Level Access Control by Role](#8-row-level-access-control-by-role)
9. [Full Audit Logging](#9-full-audit-logging)
10. [The Right-to-Be-Forgotten Deletion Workflow](#10-the-right-to-be-forgotten-deletion-workflow)
11. [Model the Pipeline with dbt](#11-model-the-pipeline-with-dbt)
12. [Validate Governance Controls with Automated Tests](#12-validate-governance-controls-with-automated-tests)
13. [CI/CD](#13-cicd)
14. [Documentation & Lineage](#14-documentation--lineage)
15. [Observability & Alerting](#15-observability--alerting)
16. [Polish for Portfolio Presentation](#16-polish-for-portfolio-presentation)
17. [Stretch Goals](#17-stretch-goals)
18. [Troubleshooting Guide](#18-troubleshooting-guide)

---

## 1. Architecture Overview

```
┌────────────────┐    ┌───────────────┐    ┌──────────────────────────────────┐
│ Synthetic PII    │──▶│  Bronze layer  │──▶│         PII Detection             │
│ generator (Faker)│    │  (raw, but     │    │  (Presidio: scan & classify       │
│                  │    │   access-      │    │   every column automatically)     │
└────────────────┘    │   restricted)  │    └────────────────┬─────────────────┘
                        └───────────────┘                     │
                                                                ▼
                                                    ┌──────────────────────────┐
                                                    │   Silver layer            │
                                                    │   masking/encryption      │
                                                    │   applied at the          │
                                                    │   bronze→silver boundary  │
                                                    └────────────┬─────────────┘
                                                                 │
                                     ┌───────────────────────────┼───────────────────────────┐
                                     ▼                            ▼                            ▼
                            ┌─────────────────┐        ┌─────────────────┐        ┌─────────────────┐
                            │ Gold: analyst    │        │ Gold: support    │        │ Gold: admin       │
                            │ view (masked)    │        │ view (partial)   │        │ view (full, only  │
                            │                  │        │                  │        │ w/ audit trail)   │
                            └─────────────────┘        └─────────────────┘        └─────────────────┘
                                     │                            │                            │
                                     └────────────────────────────┼────────────────────────────┘
                                                                    ▼
                                                        ┌──────────────────────┐
                                                        │  Audit log (every     │
                                                        │  query logged: who,   │
                                                        │  what columns, when)  │
                                                        └──────────────────────┘

                                    Right-to-be-forgotten deletion cascades
                                    bronze → silver → gold → audit-of-deletion
```

**Core design principle:** masking and access control are applied at the **bronze→silver boundary**, not bolted onto gold-layer views as an afterthought. This means silver itself never contains unmasked PII outside of a tightly-scoped "raw PII" schema that only the pipeline's encryption/masking process can read — this is the architectural decision that most distinguishes "governance built into the pipeline" from "governance as a UI feature," and it's worth being able to explain clearly in an interview.

---

## 2. Prerequisites & Accounts

| Tool | Purpose | Notes |
|---|---|---|
| [Microsoft Presidio](https://microsoft.github.io/presidio/) | Automated PII detection/classification | Open source, pip-installable, no account needed |
| DuckDB (local, free) or Snowflake trial | Warehouse with masking/RBAC features | Start local with DuckDB + hand-rolled masking views; Snowflake's native `CREATE MASKING POLICY` is a strong stretch-goal addition |
| `cryptography` (Python library) | Column-level encryption for high-sensitivity fields (e.g., payment tokens) | Free, pip-installable |
| Faker | Synthetic PII data generation | Free, pip-installable |
| dbt Core | Layered modeling with masking applied in the transformation layer | Free, local |
| GitHub account | Version control + CI | Free |

No external APIs or real data sources are needed — you generate and fully control the dataset, which lets you validate detection/masking/deletion against known ground truth (you know exactly which fields are PII because you generated them).

---

## 3. Local Environment Setup

```bash
mkdir compliancevault && cd compliancevault
git init
python3 -m venv venv && source venv/bin/activate

pip install presidio-analyzer presidio-anonymizer \
            faker \
            duckdb \
            cryptography \
            dbt-core dbt-duckdb \
            pytest \
            python-dotenv

# Presidio needs a spaCy language model for NLP-based entity recognition
python -m spacy download en_core_web_lg

pip freeze > requirements.txt
```

Project skeleton:

```
compliancevault/
├── generator/
│   └── generate_synthetic_customers.py
├── governance/
│   ├── pii_detection.py
│   ├── masking.py
│   ├── access_control.py
│   ├── audit_log.py
│   └── deletion_workflow.py
├── dbt/
│   └── models/
│       ├── bronze/
│       ├── silver/
│       └── gold/
├── tests/
│   ├── test_pii_detection.py
│   ├── test_masking.py
│   ├── test_access_control.py
│   └── test_deletion_cascade.py
├── docs/
│   └── data_classification.md
├── .github/workflows/
├── .env
└── README.md
```

```bash
echo ".env" >> .gitignore
echo "venv/" >> .gitignore
echo "*.duckdb" >> .gitignore
echo "*.key" >> .gitignore   # never commit encryption keys
```

---

## 4. Generate a Synthetic PII Dataset

Build a realistic customer dataset with a deliberate mix of field sensitivity levels — this variety is what gives your classification and masking logic something meaningful to do.

```python
# generator/generate_synthetic_customers.py
import duckdb
import random
from faker import Faker

fake = Faker()
Faker.seed(42)  # reproducible dataset across runs

def generate_customers(n=2000):
    rows = []
    for i in range(1, n + 1):
        rows.append({
            "customer_id": i,
            "full_name": fake.name(),
            "email": fake.unique.email(),
            "phone_number": fake.phone_number(),
            "date_of_birth": fake.date_of_birth(minimum_age=18, maximum_age=90).isoformat(),
            "ssn_like_id": fake.ssn(),  # synthetic — Faker's SSNs are not real
            "street_address": fake.street_address(),
            "city": fake.city(),
            "state": fake.state_abbr(),
            "zip_code": fake.zipcode(),
            "payment_token": fake.credit_card_number(),  # synthetic, never real card data
            "signup_date": fake.date_between(start_date="-3y", end_date="today").isoformat(),
            "marketing_opt_in": random.choice([True, False]),
            "account_status": random.choice(["active", "active", "active", "closed", "suspended"]),
        })
    return rows

def load_to_bronze(rows, db_path="data/compliancevault.duckdb"):
    con = duckdb.connect(db_path)
    con.execute("create schema if not exists bronze")
    con.execute("""
        create or replace table bronze.customers_raw (
            customer_id int, full_name varchar, email varchar, phone_number varchar,
            date_of_birth varchar, ssn_like_id varchar, street_address varchar,
            city varchar, state varchar, zip_code varchar, payment_token varchar,
            signup_date varchar, marketing_opt_in boolean, account_status varchar
        )
    """)
    for r in rows:
        con.execute(
            "insert into bronze.customers_raw values (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            list(r.values())
        )
    print(f"Loaded {len(rows)} synthetic customer records into bronze.customers_raw")

if __name__ == "__main__":
    rows = generate_customers(2000)
    load_to_bronze(rows)
```

```bash
mkdir -p data
python generator/generate_synthetic_customers.py
```

Restrict filesystem/database access to the `bronze` schema immediately — even in a local DuckDB file, document (and where possible enforce) that only the governance pipeline process should read from `bronze.customers_raw` directly. In the Snowflake stretch goal (Section 17) this becomes a real, enforced permission grant.

---

## 5. Design the Layered Governance Model

Before writing detection/masking code, write out your data classification scheme explicitly — this document is itself a strong portfolio artifact, since it's exactly the kind of deliverable a real data governance function produces.

```markdown
# docs/data_classification.md

| Column | Classification | Handling rule |
|---|---|---|
| customer_id | Non-PII (system key) | No masking; safe for all roles |
| full_name | Direct identifier | Masked for analyst role; visible to support/admin with audit log |
| email | Direct identifier | Masked (partial) for analyst; full for support/admin with audit log |
| phone_number | Direct identifier | Masked for analyst; full for support/admin with audit log |
| date_of_birth | Quasi-identifier | Generalized to birth year only for analyst; full for admin |
| ssn_like_id | Sensitive/restricted | Encrypted at rest; visible only to admin role, always audit-logged |
| street_address, city, state, zip_code | Quasi-identifier | City/state visible to analyst; street address masked except for support/admin |
| payment_token | Sensitive/restricted | Encrypted at rest; visible only to admin role, always audit-logged |
| signup_date, marketing_opt_in, account_status | Non-PII | No masking; safe for all roles |
```

This table becomes the direct input to your masking and access-control logic in the next two sections — treat it as the source of truth, not something you improvise ad hoc in code.

---

## 6. Automated PII Detection & Classification

Rather than hand-coding which columns are PII (which doesn't scale and isn't the point of the project), use Presidio to *automatically* scan sample data and classify columns — then compare its output against your hand-written classification table above as a validation step.

```python
# governance/pii_detection.py
import duckdb
from presidio_analyzer import AnalyzerEngine
from collections import Counter

analyzer = AnalyzerEngine()

def scan_column(con, table: str, column: str, sample_size=200) -> dict:
    """Sample values from a column and run Presidio entity recognition against them."""
    sample = con.execute(
        f"select {column} from {table} using sample {sample_size} rows"
    ).fetchall()

    entity_counts = Counter()
    for (value,) in sample:
        if value is None:
            continue
        results = analyzer.analyze(text=str(value), language="en")
        for r in results:
            entity_counts[r.entity_type] += 1

    detection_rate = sum(entity_counts.values()) / max(len(sample), 1)
    return {
        "column": column,
        "entities_detected": dict(entity_counts),
        "detection_rate": round(detection_rate, 3),
        "likely_pii": detection_rate > 0.3,  # threshold — tune based on your own results
    }

def scan_table(db_path="data/compliancevault.duckdb", table="bronze.customers_raw"):
    con = duckdb.connect(db_path)
    columns = [row[0] for row in con.execute(f"describe {table}").fetchall()]
    results = []
    for col in columns:
        result = scan_column(con, table, col)
        results.append(result)
        flag = "PII" if result["likely_pii"] else "  -"
        print(f"[{flag}] {col}: {result['entities_detected']}")
    return results

if __name__ == "__main__":
    scan_table()
```

```bash
python governance/pii_detection.py
```

**Expect Presidio to correctly flag** `full_name` (PERSON), `email` (EMAIL_ADDRESS), `phone_number` (PHONE_NUMBER), and `street_address`/`city`/`state` (LOCATION) out of the box. It will likely **miss** `ssn_like_id` and `payment_token` unless you register custom recognizers, since Faker's synthetic formats don't always match Presidio's default regex patterns exactly. **This gap is itself worth documenting** — add a section to your README explaining that automated detection is a strong first pass but not a substitute for a maintained data classification table, and that you closed the gap with custom recognizers:

```python
# governance/pii_detection.py (addition)
from presidio_analyzer import Pattern, PatternRecognizer

ssn_recognizer = PatternRecognizer(
    supported_entity="US_SSN_LIKE",
    patterns=[Pattern(name="ssn_pattern", regex=r"\d{3}-\d{2}-\d{4}", score=0.85)],
)
payment_recognizer = PatternRecognizer(
    supported_entity="PAYMENT_TOKEN",
    patterns=[Pattern(name="cc_pattern", regex=r"\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}", score=0.85)],
)
analyzer.registry.add_recognizer(ssn_recognizer)
analyzer.registry.add_recognizer(payment_recognizer)
```

Rerun `scan_table()` and confirm both fields are now caught. Persist the final classification output as a table so downstream masking logic reads it programmatically instead of depending on hardcoded column names:

```python
# governance/pii_detection.py (addition)
def persist_classification(con, results, table_name="bronze.pii_classification"):
    con.execute(f"""
        create or replace table {table_name} (
            column_name varchar, likely_pii boolean, detection_rate double, scanned_at timestamp default now()
        )
    """)
    for r in results:
        con.execute(
            f"insert into {table_name} values (?, ?, ?, now())",
            [r["column"], r["likely_pii"], r["detection_rate"]]
        )
```

---

## 7. Column-Level Masking & Encryption

Apply two distinct techniques based on your classification table: **masking** (irreversible, for fields that only need to be obscured for lower-privilege roles) and **encryption** (reversible with a key, for fields that must be recoverable by authorized roles/processes).

```python
# governance/masking.py
import hashlib
import re

def mask_email(email: str) -> str:
    """user@example.com -> u***@example.com"""
    if not email or "@" not in email:
        return email
    local, domain = email.split("@", 1)
    return f"{local[0]}***@{domain}"

def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "***"

def mask_name(name: str) -> str:
    parts = name.split()
    return " ".join([p[0] + "***" for p in parts])

def generalize_dob_to_year(dob_str: str) -> str:
    """Full DOB is a quasi-identifier that can re-identify someone combined with
    zip+gender (the classic k-anonymity example) — generalize to birth year only."""
    return dob_str.split("-")[0] if dob_str else None

def hash_deterministic(value: str, salt: str) -> str:
    """One-way, deterministic (same input -> same output) hash — useful when analysts
    need to join/group on a masked identifier without seeing the real value."""
    return hashlib.sha256((salt + value).encode()).hexdigest()[:16]
```

```python
# governance/encryption.py
from cryptography.fernet import Fernet
import os

def load_or_create_key(key_path="secrets/encryption.key"):
    os.makedirs(os.path.dirname(key_path), exist_ok=True)
    if os.path.exists(key_path):
        with open(key_path, "rb") as f:
            return f.read()
    key = Fernet.generate_key()
    with open(key_path, "wb") as f:
        f.write(key)
    print(f"Generated new encryption key at {key_path} — treat this as a secret, never commit it.")
    return key

def get_cipher():
    key = load_or_create_key()
    return Fernet(key)

def encrypt_value(value: str, cipher=None) -> str:
    cipher = cipher or get_cipher()
    return cipher.encrypt(value.encode()).decode()

def decrypt_value(token: str, cipher=None) -> str:
    cipher = cipher or get_cipher()
    return cipher.decrypt(token.encode()).decode()
```

Apply both at the bronze→silver transformation boundary:

```python
# governance/apply_governance.py
import duckdb
from masking import mask_email, mask_phone, mask_name, generalize_dob_to_year, hash_deterministic
from encryption import get_cipher, encrypt_value

def build_silver_layer(db_path="data/compliancevault.duckdb"):
    con = duckdb.connect(db_path)
    con.execute("create schema if not exists silver")

    rows = con.execute("select * from bronze.customers_raw").fetchall()
    columns = [d[0] for d in con.description]
    cipher = get_cipher()

    con.execute("""
        create or replace table silver.customers_governed (
            customer_id int,
            full_name_masked varchar,
            email_masked varchar,
            phone_masked varchar,
            birth_year varchar,
            ssn_encrypted varchar,
            payment_token_encrypted varchar,
            city varchar, state varchar,  -- coarse location retained, street address dropped downstream of silver
            signup_date varchar, marketing_opt_in boolean, account_status varchar,
            customer_id_hash varchar  -- deterministic hash for join/group-by without exposing raw ID relationships
        )
    """)

    for row in rows:
        r = dict(zip(columns, row))
        con.execute("""
            insert into silver.customers_governed values (?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, [
            r["customer_id"],
            mask_name(r["full_name"]),
            mask_email(r["email"]),
            mask_phone(r["phone_number"]),
            generalize_dob_to_year(r["date_of_birth"]),
            encrypt_value(r["ssn_like_id"], cipher),
            encrypt_value(r["payment_token"], cipher),
            r["city"], r["state"],
            r["signup_date"], r["marketing_opt_in"], r["account_status"],
            hash_deterministic(str(r["customer_id"]), salt="compliancevault-2026"),
        ])
    print(f"Built silver.customers_governed with {len(rows)} masked/encrypted rows")

if __name__ == "__main__":
    build_silver_layer()
```

```bash
python governance/apply_governance.py
duckdb data/compliancevault.duckdb "select * from silver.customers_governed limit 5"
```

Confirm visually that `full_name_masked`, `email_masked`, etc. show masked values, and that `ssn_encrypted`/`payment_token_encrypted` are unreadable ciphertext — this is the exact table/screenshot to include in your README as evidence the boundary works.

---

## 8. Row-Level Access Control by Role

Build role-specific gold-layer views on top of `silver.customers_governed`, each exposing a different level of detail per your classification table — this is the "different views for different roles" pattern that real warehouse RBAC (Snowflake roles, BigQuery authorized views, Postgres row-level security) implements natively, built here first as explicit SQL so the logic is fully visible and explainable.

```sql
-- governance/access_control.sql (run via duckdb CLI or a Python runner)

create schema if not exists gold;

-- Analyst role: masked PII only, no encrypted fields decrypted, no exact DOB
create or replace view gold.customers_analyst_view as
select
    customer_id,
    full_name_masked,
    email_masked,
    phone_masked,
    birth_year,
    city, state,
    signup_date, marketing_opt_in, account_status,
    customer_id_hash
from silver.customers_governed;

-- Support role: can see full name/email/phone to help a customer, but never
-- SSN or payment token in plaintext — those remain encrypted even for support.
create or replace view gold.customers_support_view as
select
    customer_id,
    full_name_masked,   -- support still gets masked name/email by default; see decrypt_for_support() for justified lookups
    email_masked,
    phone_masked,
    birth_year, city, state,
    signup_date, marketing_opt_in, account_status
from silver.customers_governed;

-- Admin role: full access, but every query against this view must be logged
-- (enforced in application code — see Section 9 — since DuckDB itself has no
-- native row-level security to lean on; document this as a known limitation
-- versus Snowflake's native RLS/masking policies, addressed in the stretch goal).
create or replace view gold.customers_admin_view as
select * from silver.customers_governed;
```

```bash
duckdb data/compliancevault.duckdb < governance/access_control.sql
```

Wrap access to these views in a small access-control layer that enforces role checks in application code (since DuckDB itself has no native RBAC) — this is honest about the local tool's limitation while still demonstrating the *pattern* correctly:

```python
# governance/access_control.py
import duckdb

ROLE_VIEWS = {
    "analyst": "gold.customers_analyst_view",
    "support": "gold.customers_support_view",
    "admin": "gold.customers_admin_view",
}

class UnauthorizedAccessError(Exception):
    pass

def query_as_role(sql_fragment: str, role: str, user: str, db_path="data/compliancevault.duckdb"):
    """Every read goes through this function — never let application code query
    silver/bronze tables directly. This single choke point is also where audit
    logging hooks in (Section 9)."""
    if role not in ROLE_VIEWS:
        raise UnauthorizedAccessError(f"Unknown role: {role}")

    view = ROLE_VIEWS[role]
    con = duckdb.connect(db_path)
    full_query = sql_fragment.format(view=view)
    result = con.execute(full_query).fetchdf()

    from audit_log import log_access  # imported here to avoid circular import
    log_access(user=user, role=role, view=view, query=full_query)

    return result
```

```python
>>> from governance.access_control import query_as_role
>>> query_as_role("select * from {view} limit 5", role="analyst", user="jsmith")
```

---

## 9. Full Audit Logging

Every access to a governed view must be logged with who, what, and when — this is the control most compliance frameworks (SOC 2, GDPR Article 30) explicitly require, and its absence is one of the most common gaps in "PII-aware" portfolio projects that only implement masking.

```python
# governance/audit_log.py
import duckdb
from datetime import datetime, timezone

def ensure_audit_table(db_path="data/compliancevault.duckdb"):
    con = duckdb.connect(db_path)
    con.execute("""
        create table if not exists audit.access_log (
            log_id bigint,
            user_name varchar,
            role varchar,
            view_accessed varchar,
            query_text varchar,
            accessed_at timestamp,
            columns_accessed varchar
        )
    """)
    con.execute("create sequence if not exists audit.access_log_seq")

def log_access(user: str, role: str, view: str, query: str, db_path="data/compliancevault.duckdb"):
    con = duckdb.connect(db_path)
    con.execute("create schema if not exists audit")
    ensure_audit_table(db_path)

    # Naive column extraction from the query text — good enough for a portfolio
    # project; a production system would parse the query plan instead of the raw string.
    columns_accessed = "unknown"

    con.execute("""
        insert into audit.access_log values (
            nextval('audit.access_log_seq'), ?, ?, ?, ?, ?, ?
        )
    """, [user, role, view, query, datetime.now(timezone.utc), columns_accessed])

def query_audit_trail(user: str = None, db_path="data/compliancevault.duckdb"):
    con = duckdb.connect(db_path)
    if user:
        return con.execute(
            "select * from audit.access_log where user_name = ? order by accessed_at desc", [user]
        ).fetchdf()
    return con.execute("select * from audit.access_log order by accessed_at desc").fetchdf()
```

**Add an extra, stricter rule for the most sensitive fields:** any access to `ssn_encrypted` or `payment_token_encrypted` in decrypted form should be logged as a distinct, higher-severity event, since these are your "restricted" classification tier:

```python
# governance/audit_log.py (addition)
def log_sensitive_decryption(user: str, role: str, field: str, justification: str, db_path="data/compliancevault.duckdb"):
    """Call this explicitly any time code decrypts SSN or payment_token — never let
    decryption happen silently as a side effect of a general query."""
    if role != "admin":
        raise PermissionError(f"Role '{role}' is not authorized to decrypt {field}")
    con = duckdb.connect(db_path)
    con.execute("create schema if not exists audit")
    con.execute("""
        create table if not exists audit.sensitive_access_log (
            user_name varchar, role varchar, field varchar,
            justification varchar, accessed_at timestamp
        )
    """)
    con.execute(
        "insert into audit.sensitive_access_log values (?, ?, ?, ?, ?)",
        [user, role, field, justification, datetime.now(timezone.utc)]
    )
    print(f"SENSITIVE ACCESS LOGGED: {user} ({role}) decrypted {field} — justification: {justification}")
```

```python
# Example of a justified, logged decryption — never decrypt without going through this path
from governance.encryption import decrypt_value, get_cipher
from governance.audit_log import log_sensitive_decryption

def admin_lookup_ssn(customer_id: int, user: str, justification: str):
    log_sensitive_decryption(user=user, role="admin", field="ssn_encrypted", justification=justification)
    con = duckdb.connect("data/compliancevault.duckdb")
    encrypted = con.execute(
        "select ssn_encrypted from silver.customers_governed where customer_id = ?", [customer_id]
    ).fetchone()[0]
    return decrypt_value(encrypted, get_cipher())
```

Requiring a `justification` string as a parameter — even though nothing stops a caller from passing a lazy one — is a deliberate design choice worth explaining in an interview: it makes the *code itself* enforce that decryption is a documented, deliberate act, not an accidental side effect, which is exactly the kind of "governance by design" argument that shows systems-thinking maturity.

---

## 10. The Right-to-Be-Forgotten Deletion Workflow

Build a workflow that correctly cascades a deletion request across every layer — bronze, silver, gold, and any derived aggregates — and produces a deletion certificate as proof of compliance.

```python
# governance/deletion_workflow.py
import duckdb
import json
from datetime import datetime, timezone

def process_deletion_request(customer_id: int, requested_by: str, db_path="data/compliancevault.duckdb"):
    """
    Cascades a right-to-be-forgotten deletion across all pipeline layers.
    Returns a deletion certificate documenting exactly what was removed and when.
    """
    con = duckdb.connect(db_path)
    certificate = {
        "customer_id": customer_id,
        "requested_by": requested_by,
        "requested_at": datetime.now(timezone.utc).isoformat(),
        "layers_processed": [],
    }

    # 1. Confirm the record exists before claiming deletion (avoid a false-positive certificate)
    exists = con.execute(
        "select count(*) from bronze.customers_raw where customer_id = ?", [customer_id]
    ).fetchone()[0]
    if exists == 0:
        certificate["status"] = "no_record_found"
        return certificate

    # 2. Delete from bronze (the raw source of truth)
    con.execute("delete from bronze.customers_raw where customer_id = ?", [customer_id])
    certificate["layers_processed"].append({"layer": "bronze.customers_raw", "rows_deleted": 1})

    # 3. Delete from silver (masked/encrypted layer)
    con.execute("delete from silver.customers_governed where customer_id = ?", [customer_id])
    certificate["layers_processed"].append({"layer": "silver.customers_governed", "rows_deleted": 1})

    # 4. Gold views are views, not materialized tables here, so they auto-reflect
    # the silver deletion — but if you materialize any gold tables (e.g., for
    # performance), you must explicitly delete from those too. Document this
    # explicitly rather than assuming views make gold-layer deletion "free":
    materialized_gold_tables = []  # populate if/when you materialize any gold tables
    for table in materialized_gold_tables:
        con.execute(f"delete from {table} where customer_id = ?", [customer_id])
        certificate["layers_processed"].append({"layer": table, "rows_deleted": 1})

    # 5. Preserve an audit record of the deletion ITSELF — deleting a customer
    # should not delete the fact that they existed and were deleted; this is
    # a common real-world requirement (you must prove you deleted the data,
    # which requires keeping a minimal, non-identifying record that you did).
    con.execute("create schema if not exists audit")
    con.execute("""
        create table if not exists audit.deletion_log (
            customer_id_hash varchar,  -- hashed, not the raw ID — the deletion log itself must not retain PII
            requested_by varchar, requested_at timestamp, completed_at timestamp,
            layers_processed varchar
        )
    """)
    from masking import hash_deterministic
    con.execute("""
        insert into audit.deletion_log values (?, ?, ?, ?, ?)
    """, [
        hash_deterministic(str(customer_id), salt="compliancevault-2026"),
        requested_by, certificate["requested_at"], datetime.now(timezone.utc), json.dumps(certificate["layers_processed"])
    ])

    certificate["status"] = "completed"
    certificate["completed_at"] = datetime.now(timezone.utc).isoformat()
    return certificate

if __name__ == "__main__":
    cert = process_deletion_request(customer_id=42, requested_by="compliance-team")
    print(json.dumps(cert, indent=2))
```

```bash
python governance/deletion_workflow.py
```

**Validate the deletion actually worked end-to-end** — this is the single most convincing artifact for this project, analogous to the replay-from-Kafka test in a CDC project:

```bash
duckdb data/compliancevault.duckdb "select count(*) from bronze.customers_raw where customer_id = 42;"
duckdb data/compliancevault.duckdb "select count(*) from silver.customers_governed where customer_id = 42;"
duckdb data/compliancevault.duckdb "select count(*) from gold.customers_analyst_view where customer_id = 42;"
# All three should return 0.
duckdb data/compliancevault.duckdb "select * from audit.deletion_log;"
# Should show the hashed deletion record — proof of compliance without retaining PII.
```

Screenshot this sequence for your README — "record exists in all 3 layers → deletion requested → record confirmed gone from all 3 layers → hashed audit proof retained" is a complete, demonstrable compliance workflow.

---

## 11. Model the Pipeline with dbt

Wrap the governed silver/gold logic in dbt so it's version-controlled, testable, and documented the same way as any other pipeline — this also gives you dbt's built-in testing framework for governance-specific tests in the next section.

```bash
cd dbt
dbt init compliancevault
```

```yaml
# dbt/profiles.yml
compliancevault:
  target: dev
  outputs:
    dev:
      type: duckdb
      path: ../data/compliancevault.duckdb
```

```sql
-- dbt/models/silver/customers_governed.sql
{{ config(materialized='table') }}

-- Note: the actual masking/encryption logic (Section 7) is Python, not SQL,
-- because Fernet encryption isn't natively expressible in DuckDB SQL. Here,
-- dbt's role is to formalize and test the CONTRACT of what silver should look
-- like, run as a post-hook validation step after the Python governance script executes.
select * from {{ source('bronze', 'customers_governed_output') }}
```

```yaml
# dbt/models/silver/schema.yml
version: 2
models:
  - name: customers_governed
    description: "PII-masked and encrypted customer data. No plaintext direct identifiers permitted in this table."
    columns:
      - name: full_name_masked
        tests:
          - not_null
      - name: ssn_encrypted
        description: "Fernet-encrypted; must never contain plaintext SSN-formatted values."
      - name: customer_id
        tests:
          - unique
          - not_null
```

Add a **custom dbt test** that actively scans for PII leakage — this is more valuable than generic not-null tests, because it directly tests the governance property you actually care about:

```sql
-- dbt/tests/assert_no_plaintext_ssn_in_silver.sql
-- This test FAILS (returns rows) if any value in ssn_encrypted matches the raw
-- SSN pattern, which would mean encryption silently failed for some rows.
select customer_id, ssn_encrypted
from {{ ref('customers_governed') }}
where regexp_matches(ssn_encrypted, '^\d{3}-\d{2}-\d{4}$')
```

```sql
-- dbt/tests/assert_no_plaintext_email_in_gold_analyst_view.sql
-- Fails if the analyst-facing view ever contains a full, unmasked email address.
select customer_id, email_masked
from {{ ref('customers_analyst_view') }}
where regexp_matches(email_masked, '^[^*]+@[^*]+$')
```

```bash
dbt run
dbt test
```

These two tests are the ones to highlight explicitly in your README — "a dbt test that fails the build if plaintext PII ever leaks into a masked layer" is a concrete, understandable, high-value governance control.

---

## 12. Validate Governance Controls with Automated Tests

Beyond dbt tests on the data itself, write Python tests validating the *behavior* of your governance code — access control enforcement, encryption round-tripping, and deletion cascade completeness.

```python
# tests/test_access_control.py
import pytest
from governance.access_control import query_as_role, UnauthorizedAccessError

def test_analyst_role_never_sees_encrypted_fields():
    result = query_as_role("select * from {view} limit 10", role="analyst", user="test_analyst")
    assert "ssn_encrypted" not in result.columns
    assert "payment_token_encrypted" not in result.columns

def test_unknown_role_raises():
    with pytest.raises(UnauthorizedAccessError):
        query_as_role("select * from {view}", role="super_secret_role", user="attacker")

def test_analyst_view_email_is_masked():
    result = query_as_role("select email_masked from {view} limit 20", role="analyst", user="test_analyst")
    for val in result["email_masked"]:
        assert "***" in val
```

```python
# tests/test_masking.py
from governance.masking import mask_email, mask_phone, generalize_dob_to_year

def test_mask_email_preserves_domain():
    assert mask_email("jane.doe@example.com") == "j***@example.com"

def test_generalize_dob_drops_month_and_day():
    result = generalize_dob_to_year("1990-04-15")
    assert result == "1990"
    assert "-" not in result
```

```python
# tests/test_deletion_cascade.py
import duckdb
from governance.deletion_workflow import process_deletion_request

def test_deletion_removes_from_all_layers(tmp_path):
    # Set up an isolated test database with one seeded customer, run the
    # deletion workflow, then assert zero rows remain in every layer.
    db_path = str(tmp_path / "test.duckdb")
    con = duckdb.connect(db_path)
    con.execute("create schema bronze")
    con.execute("create table bronze.customers_raw (customer_id int, email varchar)")
    con.execute("insert into bronze.customers_raw values (999, 'test@example.com')")
    con.execute("create schema silver")
    con.execute("create table silver.customers_governed (customer_id int)")
    con.execute("insert into silver.customers_governed values (999)")

    cert = process_deletion_request(customer_id=999, requested_by="test", db_path=db_path)

    assert cert["status"] == "completed"
    remaining_bronze = con.execute("select count(*) from bronze.customers_raw where customer_id = 999").fetchone()[0]
    remaining_silver = con.execute("select count(*) from silver.customers_governed where customer_id = 999").fetchone()[0]
    assert remaining_bronze == 0
    assert remaining_silver == 0
```

```bash
pytest tests/ -v
```

---

## 13. CI/CD

```yaml
# .github/workflows/ci.yml
name: CI

on:
  pull_request:
    branches: [main]
  push:
    branches: [main]

jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install -r requirements.txt
      - run: python -m spacy download en_core_web_lg
      - run: pytest tests/ -v

  dbt-governance-tests:
    runs-on: ubuntu-latest
    needs: unit-tests
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install dbt-duckdb
      - name: Generate synthetic fixture data and run governance pipeline
        run: |
          python generator/generate_synthetic_customers.py
          python governance/pii_detection.py
          python governance/apply_governance.py
      - working-directory: dbt
        run: |
          dbt run
          dbt test   # includes the PII-leakage tests from Section 11 — these must pass on every PR
```

**The PII-leakage dbt tests failing the build is the single most important CI behavior in this entire project** — make sure that's genuinely wired up and genuinely fails if you temporarily break masking (test this deliberately: comment out the masking call in `apply_governance.py`, confirm CI catches it, then revert).

---

## 14. Documentation & Lineage

```bash
cd dbt
dbt docs generate
dbt docs serve --port 8081
```

Write a `README.md` covering:

```markdown
# ComplianceVault

## Problem
[GDPR/CCPA context; why governance needs to be built into pipelines, not bolted on]

## Architecture
[Diagram from Section 1 — emphasize the bronze→silver masking boundary]

## Data classification
[Link to docs/data_classification.md]

## Key design decisions
- Why masking/encryption happens at the bronze→silver boundary, not in gold views
- Why deletion produces a hashed audit record rather than leaving no trace at all
- Why sensitive-field decryption requires an explicit, logged justification
- Known limitation: DuckDB has no native RLS — documented workaround via
  application-layer role enforcement, with Snowflake native RLS as a stretch goal

## Evidence
- [Screenshot] PII detection scan results (Presidio) vs. hand-written classification table
- [Screenshot] Full deletion-cascade validation (exists in 3 layers -> deleted -> audit proof retained)
- [Screenshot] dbt test suite catching a deliberately-reintroduced plaintext-PII bug

## How to run it
[Setup instructions]

## What I'd do differently at scale
[E.g., "at real scale I'd move from application-enforced RBAC to the warehouse's
native row/column security (Snowflake dynamic data masking, BigQuery column-level
security) so access control can't be bypassed by any code path that queries the
warehouse directly — application-layer enforcement alone is a real limitation of
this local DuckDB build, and I'd treat it as a stopgap, not a production pattern."]
```

Being explicit about that DuckDB limitation (rather than glossing over it) is exactly the kind of self-aware technical honesty that reads well in an interview — a candidate who says "here's the real production gap in my local build and here's how I'd close it" is more credible than one who implies the demo is production-ready as-is.

---

## 15. Observability & Alerting

Add monitoring specifically for governance-relevant events — this is different from typical pipeline monitoring (freshness/volume) and worth calling out as its own category:

```python
# governance/compliance_monitor.py
import duckdb
from datetime import datetime, timedelta, timezone

def check_unusual_sensitive_access(db_path="data/compliancevault.duckdb", threshold=5, window_hours=1):
    """Flag if any single user has decrypted sensitive fields an unusual number
    of times in a short window — a real compliance-relevant anomaly pattern."""
    con = duckdb.connect(db_path)
    con.execute("create schema if not exists audit")
    cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)
    result = con.execute("""
        select user_name, count(*) as access_count
        from audit.sensitive_access_log
        where accessed_at > ?
        group by user_name
        having count(*) > ?
    """, [cutoff, threshold]).fetchall()

    for user, count in result:
        print(f"ALERT: {user} decrypted sensitive fields {count} times in the last {window_hours}h")
    return result

def check_pii_leakage_in_gold(db_path="data/compliancevault.duckdb"):
    """Runtime equivalent of the dbt PII-leakage tests — useful as a scheduled
    health check independent of the CI/build-time check."""
    con = duckdb.connect(db_path)
    leaked = con.execute("""
        select count(*) from gold.customers_analyst_view
        where regexp_matches(email_masked, '^[^*]+@[^*]+$')
    """).fetchone()[0]
    if leaked > 0:
        print(f"CRITICAL: {leaked} rows with unmasked email detected in gold.customers_analyst_view")
    return leaked
```

Wire both into a scheduled check (cron, or an Airflow DAG if you want to reuse orchestration patterns from other projects) with Slack alerting, same pattern as the earlier two guides.

---

## 16. Polish for Portfolio Presentation

1. **Record a demo video** covering: the Presidio scan output, the masked/encrypted silver table, role-based query results side by side (analyst vs. admin view of the same customer), the full deletion-cascade proof, and the dbt test suite catching an intentionally-reintroduced leak.
2. **Include the data classification table** (Section 5) directly in your repo, not just described — it's a real governance artifact and hiring managers who've done compliance-adjacent work will recognize it immediately.
3. **Draft resume bullets now:**
   - "Built an automated PII detection pipeline (Presidio) achieving [X]% recall against a hand-labeled classification table across [N] columns, closing detection gaps with custom regex recognizers"
   - "Implemented column-level masking and encryption at the bronze→silver boundary, enforced via dbt tests that fail the build on any plaintext-PII leakage"
   - "Designed role-based gold-layer views (analyst/support/admin) with full audit logging of every access, including justification-required logging for sensitive-field decryption"
   - "Built a right-to-be-forgotten deletion workflow cascading across 3 pipeline layers, validated end-to-end with zero residual PII and a hashed compliance audit trail"

---

## 17. Stretch Goals

- **Migrate to Snowflake and use native `CREATE MASKING POLICY` and row-access policies** instead of application-layer enforcement — this closes the exact limitation flagged in Section 14 and is worth doing specifically to be able to say "I implemented this both ways and understand the trade-off."
- **Add a consent-management layer**: track `marketing_opt_in` changes over time (SCD2-style, reusing the pattern from a lakehouse project) and enforce that downstream marketing-facing gold views automatically exclude opted-out customers.
- **Add key rotation** for the Fernet encryption — implement a process that re-encrypts existing ciphertext under a new key and retires the old one, a real operational requirement for any encryption-at-rest system.
- **Integrate with the CDC project (#3)**: apply this same governance layer to a live CDC stream instead of a static batch dataset, so masking/encryption happens continuously as new records arrive.
- **Add a self-serve access-request workflow**: a simple form/API where a "support" user can request temporary elevated access to a specific customer's unmasked record, with automatic expiry and mandatory justification logging — this models real just-in-time access patterns used at companies with mature data governance.

---

## 18. Troubleshooting Guide

| Symptom | Likely cause | Fix |
|---|---|---|
| Presidio fails to detect `ssn_like_id` or `payment_token` | Faker's synthetic formats don't match Presidio's default built-in recognizers | Register custom `PatternRecognizer`s (Section 6) tuned to your synthetic data's actual format |
| `python -m spacy download en_core_web_lg` fails or is very slow | Large model download (~500MB+) | Use `en_core_web_sm` instead for faster local iteration, and note in your README that you'd use the large model in production for better recall |
| dbt PII-leakage test doesn't fail even after you deliberately break masking | Test is querying the wrong ref, or materialization caching is masking (no pun intended) the change | Run `dbt run --full-refresh` before `dbt test` to eliminate any stale materialized table; double check the test's `ref()` points at the actual broken model |
| Deletion workflow certificate shows `completed` but a record still appears in a gold view | A gold table was materialized (not a view) and wasn't included in `materialized_gold_tables` in the deletion script | Audit every gold-layer object type (`select table_name, table_type from information_schema.tables where table_schema='gold'`) and ensure the deletion workflow covers every materialized one explicitly |
| Encryption key file goes missing and old ciphertext can no longer be decrypted | `secrets/encryption.key` wasn't backed up, or got regenerated by `load_or_create_key()` because the path changed | Treat key loss as a real incident in your README's "what I'd do differently" section — this is exactly why production systems use a managed KMS (AWS KMS, GCP KMS, HashiCorp Vault) instead of a bare file on disk, and is worth naming explicitly as a known local-build limitation |
| Audit log grows very large over time in the local DuckDB file | No retention/archival policy | Document (or implement) a retention policy — e.g., archive `audit.access_log` older than N days to cold storage — since real compliance audit logs are typically retained for years but not necessarily in the hot query path |

---

**When you're done:** you'll have a working, tested pipeline demonstrating automated PII classification, masking/encryption applied at the correct architectural boundary, role-based access control with full audit logging, and a validated right-to-be-forgotten deletion workflow — directly answering the governance, compliance, and access-control vocabulary that appears in senior data engineering JDs at any company handling regulated or sensitive customer data, and rarely demonstrated in competing portfolios.
