import pytest

from governance.access_control import query_as_role
from governance.audit_log import log_access, log_sensitive_access, query_audit_trail


def test_governed_reads_are_audit_logged(governed_db):
    query_as_role("select * from {view} limit 1", role="analyst", user="audit_probe", db_path=governed_db)
    trail = query_audit_trail(user="audit_probe", db_path=governed_db)
    assert not trail.empty
    latest = trail.iloc[0]
    assert latest["role"] == "analyst"
    assert "gold.customers_analyst_view" in latest["view_accessed"]


def test_access_log_records_role_and_user(tmp_path):
    log_access("jsmith", "support", "gold.customers_support_view", "select 1", db_path=tmp_path / "a.duckdb")
    trail = query_audit_trail(db_path=tmp_path / "a.duckdb")
    assert len(trail) == 1
    assert trail.iloc[0]["user_name"] == "jsmith"


def test_sensitive_access_is_recorded_with_justification(tmp_path):
    db_path = tmp_path / "a.duckdb"
    log_sensitive_access("root", "admin", "ssn_encrypted", "Incident IR-42", db_path=db_path)
    con_trail = query_audit_trail(db_path=db_path)
    assert con_trail.empty  # sensitive access is not a view access

    from governance.db import connect
    con = connect(db_path)
    rows = con.execute("select user_name, role, field, justification from audit.sensitive_access_log").fetchall()
    con.close()
    assert rows == [("root", "admin", "ssn_encrypted", "Incident IR-42")]
