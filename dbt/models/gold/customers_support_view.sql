-- Support role: masked name/email/phone by default; the masked street address
-- is exposed because support needs it to resolve delivery issues. Plaintext
-- name/email/phone require a justified, audit-logged lookup through
-- governance.access_control.lookup_customer_unmasked. SSN and payment token
-- remain encrypted even for support.
select
    customer_id,
    full_name_masked,
    email_masked,
    phone_masked,
    street_address_masked,
    birth_year,
    city,
    state,
    signup_date,
    marketing_opt_in,
    account_status
from {{ ref('customers_governed') }}
