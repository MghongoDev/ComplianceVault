from datetime import datetime, timedelta, timezone

from governance.audit_log import log_sensitive_access
from governance.compliance_monitor import (
    check_pii_leakage_in_gold,
    check_unusual_sensitive_access,
)


def test_no_anomalies_below_threshold(governed_db):
    offenders = check_unusual_sensitive_access(governed_db, threshold=10, window_hours=1)
    assert offenders == []


def test_flags_user_above_threshold(tmp_path):
    db_path = tmp_path / "monitor.duckdb"
    for i in range(7):
        log_sensitive_access("overzealous_analyst", "admin", "ssn_encrypted",
                             f"bulk review {i}", db_path=db_path)
    offenders = check_unusual_sensitive_access(db_path, threshold=5, window_hours=1)
    assert offenders == [("overzealous_analyst", 7)]


def test_ignores_old_accesses_outside_window(tmp_path):
    db_path = tmp_path / "monitor.duckdb"
    for i in range(7):
        log_sensitive_access("historical_user", "admin", "ssn_encrypted", f"old {i}", db_path=db_path)

    # Backdate every record past the monitoring window.
    from governance.db import connect
    con = connect(db_path)
    stale = datetime.now(timezone.utc) - timedelta(hours=48)
    con.execute("update audit.sensitive_access_log set accessed_at = ?", [stale])
    con.close()

    assert check_unusual_sensitive_access(db_path, threshold=5, window_hours=1) == []


def test_gold_view_has_no_leaked_emails(governed_db):
    assert check_pii_leakage_in_gold(governed_db) == 0
