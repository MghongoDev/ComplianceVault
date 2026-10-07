-- This test FAILS (returns rows) if any value in ssn_encrypted matches the
-- raw SSN pattern, which would mean encryption silently failed for some rows.
select customer_id, ssn_encrypted
from {{ ref('customers_governed') }}
where regexp_matches(ssn_encrypted, '^\d{3}-\d{2}-\d{4}$')
