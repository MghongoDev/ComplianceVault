import json

import duckdb
import pytest

from governance.db import connect
from governance.deletion_workflow import process_deletion_request


@pytest.fixture
def mini_db(tmp_path):
    """Isolated governed stack: bronze + silver + a materialized gold table + a gold view."""
    db_path = tmp_path / "test.duckdb"
    con = duckdb.connect(str(db_path))
    con.execute("create schema bronze")
    con.execute("create schema silver")
    con.execute("create schema gold")
    con.execute("create table bronze.customers_raw (customer_id int, email varchar)")
    con.execute("insert into bronze.customers_raw values (999, 'test@example.com')")
    con.execute("create table silver.stg_customers_governed (customer_id int)")
    con.execute("insert into silver.stg_customers_governed values (999)")
    con.execute("create table gold.customers_summary (customer_id int, total int)")
    con.execute("insert into gold.customers_summary values (999, 5)")
    con.execute(
        "create view gold.customers_analyst_view as select customer_id from silver.stg_customers_governed"
    )
    con.close()
    return db_path


def test_deletion_removes_customer_from_every_layer(mini_db):
    cert = process_deletion_request(customer_id=999, requested_by="test", db_path=mini_db)

    assert cert["status"] == "completed"
    layers = {entry["layer"]: entry["rows_deleted"] for entry in cert["layers_processed"]}
    assert layers == {
        "bronze.customers_raw": 1,
        "silver.stg_customers_governed": 1,
        "gold.customers_summary": 1,
    }

    con = connect(mini_db)
    counts = {
        name: con.execute(f"select count(*) from {name} where customer_id = 999").fetchone()[0]
        for name in ("bronze.customers_raw", "silver.stg_customers_governed",
                     "gold.customers_summary", "gold.customers_analyst_view")
    }
    con.close()
    assert counts == {
        "bronze.customers_raw": 0,
        "silver.stg_customers_governed": 0,
        "gold.customers_summary": 0,
        "gold.customers_analyst_view": 0,
    }


def test_certificate_lists_views_that_reflected_the_deletion(mini_db):
    cert = process_deletion_request(customer_id=999, requested_by="test", db_path=mini_db)
    assert "gold.customers_analyst_view" in cert["views_auto_reflected"]


def test_no_record_found_does_not_claim_a_deletion(mini_db):
    cert = process_deletion_request(customer_id=12345, requested_by="test", db_path=mini_db)
    assert cert["status"] == "no_record_found"
    assert cert["layers_processed"] == []


def test_deletion_log_keeps_hashed_proof_without_pii(mini_db):
    process_deletion_request(customer_id=999, requested_by="compliance-team", db_path=mini_db)

    con = connect(mini_db)
    rows = con.execute(
        "select customer_id_hash, requested_by, layers_processed from audit.deletion_log"
    ).fetchall()
    con.close()

    assert len(rows) == 1
    id_hash, requested_by, layers_json = rows[0]
    assert id_hash != "999" and len(id_hash) == 16
    assert requested_by == "compliance-team"
    assert json.loads(layers_json)[0]["layer"] == "bronze.customers_raw"
