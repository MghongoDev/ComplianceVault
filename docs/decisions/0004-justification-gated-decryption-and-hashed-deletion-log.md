# ADR-0004: Justification-gated decryption and a hashed deletion log

## Status
Accepted

## Date
2026-10-07

## Context
Two controls needed explicit design:

1. Restricted fields (SSN-like ID, payment token) are recoverable by design.
   What stops decryption from becoming a silent side effect of an ordinary
   query?
2. Right-to-be-forgotten requires proving a deletion happened. But a proof
   record holding the customer ID would itself be PII that the deletion was
   supposed to remove.

## Decision
- Decryption happens only in `admin_decrypt_field`, which requires the admin
  role and a non-empty justification string, and writes the sensitive-access
  record BEFORE decrypting. The justification is not validated for quality —
  the point is that the code itself makes decryption a documented, deliberate
  act. Unmasked non-restricted fields follow the same shape through
  `lookup_customer_unmasked` (support or admin).
- The deletion log (`audit.deletion_log`) stores a salted, deterministic hash
  of the customer ID, the requester, timestamps, and the layers processed —
  never the raw ID.

## Alternatives considered
- Decrypt in place via a SQL UDF: invisible to audit; rejected.
- Store deletion proofs keyed by raw ID: the proof would retain the PII; a
  hash proves the event without identifying the person.
- No justification parameter: decryption would look identical to a typo'd
  SELECT; the parameter forces intent into every call site and every stack
  trace.

## Consequences
- The hash needs a stable salt (`CV_HASH_SALT`); changing it invalidates all
  stored hashes, so it is treated as configuration, not a secret to rotate
  casually.
- Key management is the weak point of this build: the Fernet key is a file
  (`secrets/encryption.key`, gitignored). Lost key means unrecoverable
  ciphertext — `decrypt_value` says exactly that. Production uses a managed
  KMS (AWS KMS, GCP KMS, HashiCorp Vault) with rotation; key rotation is a
  listed stretch goal.
- Sensitive access is logged before the value exists, so a crash mid-decrypt
  still leaves evidence.
