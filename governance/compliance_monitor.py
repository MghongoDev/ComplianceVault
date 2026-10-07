"""Compliance monitoring — a category apart from freshness/volume checks.

Two checks, both runnable on a schedule (cron or Airflow):

- check_unusual_sensitive_access — flags any user decrypting or unmasking
  restricted fields more than a threshold in a time window.
- check_pii_leakage_in_gold — the runtime twin of the dbt leakage tests,
  catching leaks between builds rather than only at build time.
"""

from datetime import datetime, timedelta, timezone

from governance import audit_log
from governance.db import connect

DEFAULT_ANOMALY_THRESHOLD = 5
DEFAULT_WINDOW_HOURS = 1


def check_unusual_sensitive_access(
    db_path=None,
    threshold: int = DEFAULT_ANOMALY_THRESHOLD,
    window_hours: int = DEFAULT_WINDOW_HOURS,
) -> list[tuple]:
    """Return (user, access_count) pairs above the threshold inside the window.

    An empty or missing audit trail is a normal state for a freshly
    deployed database, so this check creates the audit objects it reads.
    """
    con = connect(db_path)
    try:
        audit_log.ensure_audit_objects(con)
        cutoff = datetime.now(timezone.utc) - timedelta(hours=window_hours)
        offenders = con.execute(
            """
            select user_name, count(*) as access_count
            from audit.sensitive_access_log
            where accessed_at > ?
            group by user_name
            having count(*) > ?
            order by access_count desc
            """,
            [cutoff, threshold],
        ).fetchall()
    finally:
        con.close()

    for user, count in offenders:
        print(f"ALERT: {user} accessed sensitive fields {count} times in the last {window_hours}h")
    return offenders


def check_pii_leakage_in_gold(db_path=None) -> int:
    """Count unmasked emails in the analyst view. 0 means the boundary held."""
    con = connect(db_path)
    try:
        leaked = con.execute(
            """
            select count(*) from gold.customers_analyst_view
            where regexp_matches(email_masked, '^[^*]+@[^*]+$')
            """
        ).fetchone()[0]
    finally:
        con.close()

    if leaked:
        print(f"CRITICAL: {leaked} rows with unmasked email detected in gold.customers_analyst_view")
    return int(leaked)
