# Data Classification

Source of truth for every handling decision in this pipeline. The transform
rules in `governance/apply_governance.py` (`COLUMN_RULES`) implement this
table; the access rules in `governance/access_control.py` enforce it. When
code and table disagree, this file wins and the code must be fixed.

All data in this project is synthetic (Faker). The column names mirror a
realistic customer table so the governance decisions transfer.

## Tiers

| Tier | Meaning | Handling |
|---|---|---|
| Non-PII | No way to identify a person | Unrestricted |
| Quasi-identifier | Identifies when combined with other fields | Generalize or drop at the boundary; never full in analyst views |
| Direct identifier | Identifies alone | Masked at the boundary; plaintext only via justified, audit-logged lookup |
| Restricted | Identifies alone; high harm if exposed | Encrypted at the boundary; plaintext only via admin decryption with justification |

## Column register

| Column | Classification | Handling rule |
|---|---|---|
| customer_id | Non-PII (system key) | No masking; safe for all roles; pinned through every layer for deletion cascades |
| full_name | Direct identifier | Masked (`J*** D***`) at the boundary; plaintext only via justified lookup (support/admin) |
| email | Direct identifier | Local part masked (`d***@example.net`), domain kept; plaintext only via justified lookup |
| phone_number | Direct identifier | Masked (`***-***-1234`); plaintext only via justified lookup |
| date_of_birth | Quasi-identifier | Generalized to birth year at the boundary; no view ever sees month or day |
| ssn_like_id | Restricted | Fernet-encrypted at the boundary; decrypted only by admin with written justification |
| payment_token | Restricted | Fernet-encrypted at the boundary; decrypted only by admin with written justification |
| street_address | Quasi-identifier | House number dropped at the boundary (`123 Main St` → `Main St`); street kept for support |
| city, state | Quasi-identifier (coarse) | Kept unmasked; coarse enough for analytics |
| zip_code | Quasi-identifier | Dropped at the boundary — zip + birth year re-identifies (the k-anonymity pairing) |
| signup_date | Non-PII | Unrestricted |
| marketing_opt_in | Non-PII | Unrestricted |
| account_status | Non-PII | Unrestricted |

## What leaves bronze

| Survives to silver | Dropped or transformed at the boundary |
|---|---|
| customer_id, city, state, signup_date, marketing_opt_in, account_status | full_name, email, phone_number, date_of_birth, ssn_like_id, payment_token, street_address (all masked/encrypted/generalized), zip_code (dropped) |

## Automated detection vs. this table

Presidio (`governance/pii_detection.py`) scans bronze and writes its output to
`bronze.pii_classification`. Automated detection is a first pass, not ground
truth. Findings from the current scan against known ground truth:

- Correct: full_name (PERSON), email (EMAIL_ADDRESS), phone_number
  (PHONE_NUMBER), date_of_birth (DATE_TIME), city/state/street (LOCATION), and
  ssn_like_id + payment_token via the custom US_SSN_LIKE / PAYMENT_TOKEN
  recognizers registered in `pii_detection.py`.
- False positives: customer_id and signup_date — digit strings read as dates.
  signup_date is genuinely a date, but a signup date alone identifies no one.
- Miss: zip_code carries no default recognizer, yet it is the quasi-identifier
  that matters most when paired with birth year. Only this table catches it.

Conclusion: automated detection reduces the chance an unregistered column
slips through; it does not replace a maintained classification. The
`verify_pii_rule_coverage` check in `apply_governance.py` closes the loop —
the governed layer refuses to build while a detection-flagged column has no
rule here or in `COLUMN_RULES`.

## Retention and deletion

- Right-to-be-forgotten requests cascade across every materialized layer that
  carries `customer_id` (`governance/deletion_workflow.py`) and produce a
  certificate.
- The deletion log stores a salted hash of the ID, never the ID: proof of
  deletion without retaining the PII it proves deleted.
- `audit.access_log` and `audit.sensitive_access_log` have no retention policy
  in this build. Production keeps audit logs for years but not in the hot
  query path — archive on a schedule (see the runbook).
