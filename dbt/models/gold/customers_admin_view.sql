-- Admin role: full access to the governed row, including ciphertext. DuckDB
-- has no native row-level security, so every query against this view must go
-- through governance.access_control.query_as_role, which writes the audit
-- log. Documented as a limitation versus warehouse-native RLS (see
-- docs/decisions/0003 for the trade-off and the Snowflake stretch goal).
select * from {{ ref('customers_governed') }}
