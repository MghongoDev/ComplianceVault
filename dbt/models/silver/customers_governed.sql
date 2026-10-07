{{ config(materialized='view') }}

-- Contract model for the governed layer. The actual masking/encryption is
-- Python (Fernet cannot be expressed in SQL), applied in
-- governance/apply_governance.py. dbt formalizes and tests what silver must
-- look like; gold views may only reference this model, never the source.
select * from {{ source('governed_staging', 'stg_customers_governed') }}
