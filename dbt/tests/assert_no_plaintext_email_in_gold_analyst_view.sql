-- Fails if the analyst-facing view ever contains a full, unmasked email
-- address: a conforming masked value always carries *** before the @.
select customer_id, email_masked
from {{ ref('customers_analyst_view') }}
where regexp_matches(email_masked, '^[^*]+@[^*]+$')
