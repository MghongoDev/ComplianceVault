"""Right-to-be-forgotten deletion with a compliance certificate.

The cascade discovers materialized tables dynamically: every BASE TABLE in
bronze, silver, or gold that carries a customer_id column is deleted from,
so a future materialized gold table is covered without editing this file.
Views are never deleted from — they reflect the underlying deletions — but
they are listed in the certificate as evidence of coverage.

The deletion log stores a hashed customer ID, not the raw one: you must be
able to PROVE the deletion happened without the proof itself retaining PII.
"""

import json
from datetime import datetime, timezone

from governance import config
from governance.db import connect, ensure_schemas
from governance.masking import hash_deterministic

DELETION_LOG = f"{config.SCHEMAS_AUDIT}.deletion_log"

# Schemas the cascade sweeps. Audit is deliberately excluded: the audit trail
# of the deletion must survive the deletion.
_CASCADE_SCHEMAS = (config.SCHEMAS_BRONZE, config.SCHEMAS_SILVER, config.SCHEMAS_GOLD)


def _materialized_customer_tables(con) -> list[str]:
    """Return 'schema.table' for every materialized table carrying customer_id."""
    rows = con.execute(
        "select table_schema, table_name from information_schema.tables"
        " where table_type = 'BASE TABLE' and table_schema in (?, ?, ?)"
        " order by table_schema, table_name",
        list(_CASCADE_SCHEMAS),
    ).fetchall()

    qualified = []
    for schema, table in rows:
        columns = [r[0] for r in con.execute(f"describe {schema}.{table}").fetchall()]
        if "customer_id" in columns:
            qualified.append(f"{schema}.{table}")
    return qualified


def _view_names(con) -> list[str]:
    rows = con.execute(
        "select table_schema, table_name from information_schema.tables"
        " where table_type = 'VIEW' and table_schema in (?, ?, ?)"
        " order by table_schema, table_name",
        list(_CASCADE_SCHEMAS),
    ).fetchall()
    return [f"{schema}.{table}" for schema, table in rows]


def _ensure_deletion_log(con) -> None:
    ensure_schemas(con, config.SCHEMAS_AUDIT)
    con.execute(f"""
        create table if not exists {DELETION_LOG} (
            customer_id_hash varchar,
            requested_by varchar,
            requested_at timestamp,
            completed_at timestamp,
            layers_processed varchar
        )
    """)


def process_deletion_request(customer_id: int, requested_by: str, db_path=None) -> dict:
    """Cascade a deletion across all pipeline layers and return the certificate.

    Returns status 'no_record_found' if the customer does not exist in bronze,
    so a certificate never claims a deletion that did not happen.
    """
    con = connect(db_path)
    try:
        certificate = {
            "customer_id": customer_id,
            "requested_by": requested_by,
            "requested_at": datetime.now(timezone.utc).isoformat(),
            "layers_processed": [],
        }

        exists = con.execute(
            "select count(*) from bronze.customers_raw where customer_id = ?", [customer_id]
        ).fetchone()[0]
        if exists == 0:
            certificate["status"] = "no_record_found"
            return certificate

        for table in _materialized_customer_tables(con):
            deleted = con.execute(
                f"delete from {table} where customer_id = ?", [customer_id]
            ).fetchone()[0]
            certificate["layers_processed"].append({"layer": table, "rows_deleted": deleted})

        certificate["views_auto_reflected"] = _view_names(con)
        certificate["status"] = "completed"

        completed_at = datetime.now(timezone.utc)
        _ensure_deletion_log(con)
        con.execute(
            f"insert into {DELETION_LOG} values (?, ?, ?, ?, ?)",
            [
                hash_deterministic(str(customer_id), config.DETERMINISTIC_HASH_SALT),
                requested_by,
                certificate["requested_at"],
                completed_at,
                json.dumps(certificate["layers_processed"]),
            ],
        )

        certificate["completed_at"] = completed_at.isoformat()
        return certificate
    finally:
        con.close()


if __name__ == "__main__":
    import sys

    customer = int(sys.argv[1]) if len(sys.argv) > 1 else 42
    cert = process_deletion_request(customer, requested_by="compliance-team")
    print(json.dumps(cert, indent=2))
