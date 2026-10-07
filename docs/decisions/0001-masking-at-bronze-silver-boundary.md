# ADR-0001: Apply masking and encryption at the bronze→silver boundary

## Status
Accepted

## Date
2026-10-07

## Context
PII enters the pipeline once, in bronze. Something must decide where it stops
being plaintext. Three options:

1. Mask inside each gold view, per role.
2. Mask in a downstream BI tool.
3. Mask once at the bronze→silver boundary; every downstream layer projects
   governed data only.

Options 1 and 2 mean every new consumer multiplies the places where plaintext
can leak: one forgotten view or one new dashboard defeats the control. They
also put masking logic in the wrong place — downstream, where review pressure
is lowest.

## Decision
Mask, generalize, or encrypt every direct identifier at the bronze→silver
boundary (`governance/apply_governance.py`). Silver holds no plaintext direct
identifiers. Gold views are projections of silver; they can only ever show
governed data. Plaintext survives downstream of bronze only inside the
justified-lookup path (`lookup_customer_unmasked`, `admin_decrypt_field`),
which reads bronze on the caller's behalf, demands a role and a justification,
and logs sensitive access before producing the value.

## Alternatives considered
- Per-view masking (Snowflake-style dynamic masking applied per gold view):
  the native-tool version is sound (stretch goal), but the hand-rolled per-view
  version spreads the same rule across N objects.
- Masking in the BI layer: weakest option; anyone with warehouse access sees
  plaintext.

## Consequences
- One masking rule per column, in one file, next to the classification table.
- Role views cannot expose what silver never had; adding a gold view cannot
  create a leak by omission.
- Cost: the justified-lookup path must exist for support/admin workflows, and
  it reads bronze — a tightly scoped exception that must stay the only one.
- Lossy by design: masked values cannot be un-masked, so analyses needing
  plaintext must go through the audit-logged path, not around it.
