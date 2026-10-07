"""Role-based access control and the single choke point for every read.

DuckDB has no native row-level security, so role enforcement lives here, in
one place, in front of the gold views:

- query_as_role          — role-allowlisted read of a gold view, audit-logged.
- lookup_customer_unmasked — support/admin justified lookup served from bronze
  by this module (never by the caller). Audit-logged as sensitive access.
- admin_decrypt_field    — admin-only decryption of SSN / payment ciphertext,
  justification required, logged before decryption.

Application code must never query bronze or silver directly. The allowlist is
the boundary; bypassing it is a code-review problem, not a configuration one
(see docs/decisions/0003-application-enforced-rls.md).
"""

import duckdb

from governance import audit_log
from governance.db import connect
from governance.encryption import decrypt_value

ROLE_VIEWS = {
    "analyst": "gold.customers_analyst_view",
    "support": "gold.customers_support_view",
    "admin": "gold.customers_admin_view",
}

# Fields restricted to the admin decryption path, mapped to their ciphertext
# column in the governed staging table.
SENSITIVE_FIELDS = {
    "ssn_encrypted": "ssn_encrypted",
    "payment_token_encrypted": "payment_token_encrypted",
}

_UNMASKED_FIELDS = ["full_name", "email", "phone_number", "street_address"]


class UnauthorizedAccessError(Exception):
    """Raised when a role is unknown or not permitted to perform an action."""


def _require_justification(justification: str | None, action: str) -> str:
    """A written justification is part of the contract for sensitive actions.
    Nothing stops a caller from passing a lazy one — the point is that the
    code itself makes decryption a documented, deliberate act."""
    if not justification or not justification.strip():
        raise PermissionError(f"A written justification is required to {action}.")
    return justification.strip()


def query_as_role(sql_fragment: str, role: str, user: str, db_path=None):
    """Run a query against the view assigned to the role, then audit-log it.

    `sql_fragment` is a trusted internal template that may reference {view}.
    Unknown roles raise UnauthorizedAccessError — there is no default view.
    """
    if role not in ROLE_VIEWS:
        raise UnauthorizedAccessError(f"Unknown role: {role}")

    view = ROLE_VIEWS[role]
    full_query = sql_fragment.format(view=view)

    con = connect(db_path)
    try:
        result = con.execute(full_query).fetchdf()
    finally:
        con.close()

    audit_log.log_access(user=user, role=role, view=view, query=full_query, db_path=db_path)
    return result


def lookup_customer_unmasked(
    customer_id: int, role: str, user: str, justification: str, db_path=None
) -> dict | None:
    """Serve direct identifiers from bronze for a justified support/admin case.

    Only this function may read bronze on behalf of a user, and it always
    writes a sensitive-access record first. Returns None if the customer
    does not exist.
    """
    if role not in ("support", "admin"):
        raise UnauthorizedAccessError(f"Role '{role}' cannot perform unmasked lookups.")
    justification = _require_justification(justification, "view unmasked customer data")

    con = connect(db_path)
    try:
        row = con.execute(
            f"select {', '.join(_UNMASKED_FIELDS)} from bronze.customers_raw where customer_id = ?",
            [customer_id],
        ).fetchone()
    finally:
        con.close()

    if row is None:
        return None

    audit_log.log_sensitive_access(
        user=user,
        role=role,
        field="bronze.customers_raw (unmasked customer record)",
        justification=justification,
        db_path=db_path,
    )
    return dict(zip(_UNMASKED_FIELDS, row))


def admin_decrypt_field(
    customer_id: int,
    field: str,
    role: str,
    user: str,
    justification: str,
    db_path=None,
) -> str:
    """Decrypt a restricted field for an admin with a written justification.

    Logs the access before decrypting so intent is recorded even if
    decryption itself fails. Non-admin roles are rejected outright.
    """
    if field not in SENSITIVE_FIELDS:
        raise ValueError(f"Unknown restricted field: {field}. Allowed: {sorted(SENSITIVE_FIELDS)}")
    if role != "admin":
        raise PermissionError(f"Role '{role}' is not authorized to decrypt {field}")
    justification = _require_justification(justification, f"decrypt {field}")

    con = connect(db_path)
    try:
        row = con.execute(
            f"select {SENSITIVE_FIELDS[field]} from silver.stg_customers_governed where customer_id = ?",
            [customer_id],
        ).fetchone()
    finally:
        con.close()

    if row is None:
        raise LookupError(f"Customer {customer_id} not found in the governed layer.")

    audit_log.log_sensitive_access(
        user=user, role="admin", field=field, justification=justification, db_path=db_path
    )
    return decrypt_value(row[0])
