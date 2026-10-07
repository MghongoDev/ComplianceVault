# ADR-0002: dbt owns the contract; Python owns the one materialization

## Status
Accepted

## Date
2026-10-07

## Context
Fernet encryption cannot be expressed in DuckDB SQL, so the governance
transforms live in Python. dbt is still wanted for lineage, documentation, and
its test framework. The question is what dbt should own.

A second question followed: if dbt re-materialized a governed table, a rerun
would resurrect rows deleted by a right-to-be-forgotten request unless the
deletion also swept the dbt source — two sources of truth for the same row.

## Decision
Python builds `silver.stg_customers_governed`, the only materialized governed
table. dbt materializes nothing downstream of it:

- `silver.customers_governed` — a view; the formal contract with schema tests.
- `gold.customers_analyst_view` / `customers_support_view` /
  `customers_admin_view` — views over the contract.

Everything downstream of the staging table is a view, so a deletion in the
staging table is visible in gold immediately, and the deletion workflow only
sweeps materialized tables (discovered dynamically, not listed by name).

## Alternatives considered
- dbt re-materializes silver as a table: gives dbt ownership but creates a
  second copy of governed data that deletions must chase.
- dbt does everything in SQL: impossible for Fernet; partial masking in SQL
  would split the boundary across two languages.

## Consequences
- One materialization point; deletion propagation is free for views.
- dbt tests (`dbt test`) validate the contract and the leakage properties at
  build time; the runtime monitor covers the space between builds.
- View-heavy gold means repeated expansion at query time — irrelevant at this
  scale, and materializing a gold table later is a deliberate act that the
  dynamic deletion sweep already covers.
- The `generate_schema_name` macro pins models to the exact `silver`/`gold`
  schemas rather than dbt's default concatenation.
