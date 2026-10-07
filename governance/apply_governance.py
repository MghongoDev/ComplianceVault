"""Apply the bronze→silver governance boundary.

This is the single materialization point of governed data. Every direct
identifier is masked or encrypted here — never downstream in gold views —
so silver carries no plaintext PII and every role view is a projection of
governed rows. Column rules implement docs/data_classification.md.
"""

import duckdb

from governance import config
from governance.db import connect, ensure_schemas
from governance.encryption import encrypt_value, get_cipher
from governance.masking import (
    generalize_dob_to_year,
    hash_deterministic,
    mask_email,
    mask_name,
    mask_phone,
    mask_street_address,
)

SILVER_TABLE = "silver.stg_customers_governed"

SILVER_COLUMNS = [
    "customer_id",
    "full_name_masked",
    "email_masked",
    "phone_masked",
    "street_address_masked",
    "birth_year",
    "city",
    "state",
    "ssn_encrypted",
    "payment_token_encrypted",
    "signup_date",
    "marketing_opt_in",
    "account_status",
    "customer_id_hash",
]

_DDL = f"""
create or replace table {SILVER_TABLE} (
    customer_id integer,
    full_name_masked varchar,
    email_masked varchar,
    phone_masked varchar,
    street_address_masked varchar,
    birth_year varchar,
    city varchar,
    state varchar,
    ssn_encrypted varchar,
    payment_token_encrypted varchar,
    signup_date varchar,
    marketing_opt_in boolean,
    account_status varchar,
    customer_id_hash varchar
)
"""

# Classification source of truth: docs/data_classification.md. Values are
# callables applied to (raw value, cipher). Passthrough rules still appear
# here so the coverage check in verify_pii_rule_coverage() stays honest.
COLUMN_RULES = {
    "full_name": lambda value, cipher: mask_name(value),
    "email": lambda value, cipher: mask_email(value),
    "phone_number": lambda value, cipher: mask_phone(value),
    "date_of_birth": lambda value, cipher: generalize_dob_to_year(value),
    "ssn_like_id": lambda value, cipher: encrypt_value(value, cipher),
    "payment_token": lambda value, cipher: encrypt_value(value, cipher),
    "street_address": lambda value, cipher: mask_street_address(value),
    # zip_code is dropped at the boundary: zip + birth year re-identifies.
    "zip_code": lambda value, cipher: None,
    # Non-PII or handled-by-key columns pass through unchanged.
    "customer_id": lambda value, cipher: value,
    "city": lambda value, cipher: value,
    "state": lambda value, cipher: value,
    "signup_date": lambda value, cipher: value,
    "marketing_opt_in": lambda value, cipher: value,
    "account_status": lambda value, cipher: value,
}


def verify_pii_rule_coverage(con: duckdb.DuckDBPyConnection) -> None:
    """Fail loudly if detection flagged a PII column that has no handling rule.

    This closes the loop between automated detection (Section 6) and the
    transform rules: a new PII column reaching bronze must get an explicit
    rule before the governed layer can be built.
    """
    if not _classification_exists(con):
        print("Skipping rule-coverage check: bronze.pii_classification not found. "
              "Run governance.pii_detection first.")
        return
    flagged = {
        row[0]
        for row in con.execute(
            f"select column_name from {config.SCHEMAS_BRONZE}.pii_classification where likely_pii"
        ).fetchall()
    }
    unhandled = flagged - set(COLUMN_RULES)
    if unhandled:
        raise ValueError(
            f"PII detected in column(s) {sorted(unhandled)} but no transform rule exists. "
            "Add a rule to COLUMN_RULES before building the governed layer."
        )


def _classification_exists(con: duckdb.DuckDBPyConnection) -> bool:
    result = con.execute(
        "select count(*) from information_schema.tables where table_schema = 'bronze'"
        " and table_name = 'pii_classification'"
    ).fetchone()
    return bool(result and result[0])


def build_silver_layer(db_path=None) -> int:
    """Transform bronze into the governed silver staging table. Returns row count."""
    con = connect(db_path)
    try:
        ensure_schemas(con, config.SCHEMAS_BRONZE, config.SCHEMAS_SILVER)
        verify_pii_rule_coverage(con)

        rows = con.execute(
            "select " + ", ".join(COLUMN_RULES) + " from bronze.customers_raw"
        ).fetchall()
        cipher = get_cipher()
        salt = config.DETERMINISTIC_HASH_SALT

        governed_rows = []
        for row in rows:
            raw = dict(zip(COLUMN_RULES, row))
            governed_rows.append([
                raw["customer_id"],
                COLUMN_RULES["full_name"](raw["full_name"], cipher),
                COLUMN_RULES["email"](raw["email"], cipher),
                COLUMN_RULES["phone_number"](raw["phone_number"], cipher),
                COLUMN_RULES["street_address"](raw["street_address"], cipher),
                COLUMN_RULES["date_of_birth"](raw["date_of_birth"], cipher),
                raw["city"],
                raw["state"],
                COLUMN_RULES["ssn_like_id"](raw["ssn_like_id"], cipher),
                COLUMN_RULES["payment_token"](raw["payment_token"], cipher),
                raw["signup_date"],
                raw["marketing_opt_in"],
                raw["account_status"],
                hash_deterministic(str(raw["customer_id"]), salt),
            ])

        con.execute(_DDL)
        column_list = ", ".join(SILVER_COLUMNS)
        placeholders = ", ".join("?" for _ in SILVER_COLUMNS)
        con.executemany(
            f"insert into {SILVER_TABLE} ({column_list}) values ({placeholders})",
            governed_rows,
        )
        print(f"Built {SILVER_TABLE} with {len(governed_rows)} masked/encrypted rows")
        return len(governed_rows)
    finally:
        con.close()


if __name__ == "__main__":
    build_silver_layer()
