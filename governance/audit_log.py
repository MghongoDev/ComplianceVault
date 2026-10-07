"""Audit logging for governed reads and sensitive access.

Two logs, two severities:

- audit.access_log — every query_as_role call: who, which role, which view,
  what query, when. The control SOC 2 and GDPR Article 30 expect.
- audit.sensitive_access_log — every unmasked lookup or decryption of a
  restricted field, with the caller's written justification.

The log functions are recorders only. Role authorization lives with the
action functions in governance.access_control, and sensitive access is
logged BEFORE the value is produced, so a crash leaves evidence.
"""

from datetime import datetime, timezone

from governance import config
from governance.db import connect, ensure_schemas

ACCESS_LOG = f"{config.SCHEMAS_AUDIT}.access_log"
SENSITIVE_LOG = f"{config.SCHEMAS_AUDIT}.sensitive_access_log"


def ensure_audit_objects(con) -> None:
    """Create the audit schema, tables, and ID sequence if missing."""
    ensure_schemas(con, config.SCHEMAS_AUDIT)
    con.execute("create sequence if not exists audit.access_log_seq")
    con.execute(f"""
        create table if not exists {ACCESS_LOG} (
            log_id bigint,
            user_name varchar,
            role varchar,
            view_accessed varchar,
            query_text varchar,
            accessed_at timestamp,
            columns_accessed varchar
        )
    """)
    con.execute(f"""
        create table if not exists {SENSITIVE_LOG} (
            user_name varchar,
            role varchar,
            field varchar,
            justification varchar,
            accessed_at timestamp
        )
    """)


def log_access(user: str, role: str, view: str, query: str, db_path=None) -> None:
    """Record one governed read. Column extraction is naive by design:
    a production system would derive columns from the query plan, not the text."""
    con = connect(db_path)
    try:
        ensure_audit_objects(con)
        con.execute(
            f"insert into {ACCESS_LOG} values (nextval('audit.access_log_seq'), ?, ?, ?, ?, ?, ?)",
            [user, role, view, query, datetime.now(timezone.utc), "unknown"],
        )
    finally:
        con.close()


def log_sensitive_access(
    user: str, role: str, field: str, justification: str, db_path=None
) -> None:
    """Record one sensitive access with its justification. Call this BEFORE
    producing the unmasked value, never as a side effect after the fact."""
    con = connect(db_path)
    try:
        ensure_audit_objects(con)
        con.execute(
            f"insert into {SENSITIVE_LOG} values (?, ?, ?, ?, ?)",
            [user, role, field, justification, datetime.now(timezone.utc)],
        )
        print(f"SENSITIVE ACCESS LOGGED: {user} ({role}) accessed {field} — justification: {justification}")
    finally:
        con.close()


def query_audit_trail(user: str | None = None, db_path=None):
    """Return the access log, optionally filtered to one user, newest first."""
    con = connect(db_path)
    try:
        ensure_audit_objects(con)
        if user:
            return con.execute(
                f"select * from {ACCESS_LOG} where user_name = ? order by accessed_at desc",
                [user],
            ).fetchdf()
        return con.execute(f"select * from {ACCESS_LOG} order by accessed_at desc").fetchdf()
    finally:
        con.close()
