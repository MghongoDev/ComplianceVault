"""Generate a synthetic customer dataset and load it into bronze.customers_raw.

All values come from Faker and are synthetic — Faker's SSNs and card numbers
are fabricated patterns, not real identifiers. Never load real customer data.

Usage:
    python -m generator.generate_synthetic_customers [--rows 2000] [--db-path PATH]
"""

import argparse

from faker import Faker

from governance import config
from governance.db import connect, ensure_schemas

# One ordered list defines both the table DDL and the insert order.
COLUMNS = [
    "customer_id",
    "full_name",
    "email",
    "phone_number",
    "date_of_birth",
    "ssn_like_id",
    "street_address",
    "city",
    "state",
    "zip_code",
    "payment_token",
    "signup_date",
    "marketing_opt_in",
    "account_status",
]

BRONZE_TABLE = "bronze.customers_raw"

_DDL = f"""
create or replace table {BRONZE_TABLE} (
    customer_id integer,
    full_name varchar,
    email varchar,
    phone_number varchar,
    date_of_birth varchar,
    ssn_like_id varchar,
    street_address varchar,
    city varchar,
    state varchar,
    zip_code varchar,
    payment_token varchar,
    signup_date varchar,
    marketing_opt_in boolean,
    account_status varchar
)
"""

# Weighted toward active so status filters have a realistic skew.
_ACCOUNT_STATUSES = ["active", "active", "active", "closed", "suspended"]


def generate_customers(n: int = 2000, seed: int = 42) -> list[tuple]:
    """Return n synthetic customer rows as tuples in COLUMNS order."""
    fake = Faker()
    Faker.seed(seed)
    fake.unique.clear()

    rows = []
    for customer_id in range(1, n + 1):
        rows.append((
            customer_id,
            fake.name(),
            fake.unique.email(),
            fake.phone_number(),
            fake.date_of_birth(minimum_age=18, maximum_age=90).isoformat(),
            fake.ssn(),
            fake.street_address(),
            fake.city(),
            fake.state_abbr(),
            fake.zipcode(),
            fake.credit_card_number(),
            fake.date_between(start_date="-3y", end_date="today").isoformat(),
            fake.boolean(chance_of_getting_true=50),
            fake.random_element(_ACCOUNT_STATUSES),
        ))
    return rows


def load_to_bronze(rows: list[tuple], db_path=None) -> int:
    """Create bronze.customers_raw and batch-insert the rows. Returns row count."""
    con = connect(db_path)
    try:
        ensure_schemas(con, config.SCHEMAS_BRONZE)
        con.execute(_DDL)
        placeholders = ", ".join("?" for _ in COLUMNS)
        column_list = ", ".join(COLUMNS)
        con.executemany(
            f"insert into {BRONZE_TABLE} ({column_list}) values ({placeholders})",
            rows,
        )
        return len(rows)
    finally:
        con.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--db-path", default=None)
    args = parser.parse_args()

    rows = generate_customers(args.rows, seed=args.seed)
    loaded = load_to_bronze(rows, db_path=args.db_path)
    print(f"Loaded {loaded} synthetic customer records into {BRONZE_TABLE}")


if __name__ == "__main__":
    main()
