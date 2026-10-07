-- Analyst role: masked PII only. No street address, no encrypted fields,
-- birth date generalized to year. See docs/data_classification.md.
select
    customer_id,
    full_name_masked,
    email_masked,
    phone_masked,
    birth_year,
    city,
    state,
    signup_date,
    marketing_opt_in,
    account_status,
    customer_id_hash
from {{ ref('customers_governed') }}
