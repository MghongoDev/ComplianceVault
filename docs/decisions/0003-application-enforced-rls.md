# ADR-0003: Application-enforced role checks on DuckDB (known limitation)

## Status
Accepted

## Date
2026-10-07

## Context
The gold layer needs role-based access: analysts see masked data, support gets
justified unmasked lookups, admins see everything with an audit trail. DuckDB
has no native row-level security, column grants, or masking policies.

## Decision
Enforce roles in application code at one choke point:
`governance.access_control.query_as_role`. It binds each role to exactly one
gold view from an allowlist, rejects unknown roles, and writes an audit row
for every call. Unmasked access exists only in two functions that demand a
role and a written justification and log before they produce a value.

## Alternatives considered
- Per-role database users and grants: DuckDB does not support them.
- views-only enforcement (rely on nothing but the view definitions): views
  control columns, not callers — anyone holding the file can query anything.
- Snowflake / BigQuery native security: correct production answer; out of
  scope for a local build (stretch goal).

## Consequences
- The pattern is honest and explainable: one allowlist, one audit hook, no
  default view.
- Real limitation, stated plainly: enforcement lives in code, so a code path
  that queries the warehouse directly bypasses it. This is a demo constraint,
  not a production pattern. The production upgrade is warehouse-native
  masking/RLS (Snowflake `CREATE MASKING POLICY`, row-access policies) so the
  enforcement point moves below every possible code path.
- The choke point still earns its keep locally: it is the single place audit
  logging and role checks can be verified by tests.
