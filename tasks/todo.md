# ComplianceVault — Task List

Companion to `tasks/plan.md`. Check items as they complete.

## Phase 1: Foundation
- [x] Task 1: Scaffold (venv, requirements, .gitignore, layout, git init)
- [x] Task 2: Generator → bronze.customers_raw

## Checkpoint: Foundation
- [x] Bronze loads with correct shape and row count

## Phase 2: Detection and governance core
- [x] Task 3: PII detection + persisted classification
- [x] Task 4: Masking + encryption modules (unit tested)
- [x] Task 5: apply_governance → silver staging

## Checkpoint: Governance core
- [x] Silver provably contains no plaintext direct identifiers

## Phase 3: Access, audit, deletion
- [x] Task 6: dbt project (silver contract, gold views, PII-leakage tests)
- [x] Task 7: Access control choke point
- [x] Task 8: Audit logging (access + sensitive access)
- [x] Task 9: Right-to-be-forgotten deletion cascade

## Checkpoint: Governance behaviors
- [x] Role enforcement, audit trail, deletion cascade proven by tests

## Phase 4: Operations and polish
- [x] Task 10: Compliance monitor
- [x] Task 11: CI workflow
- [x] Task 12: Docs (README, classification, ADRs, runbook)
- [ ] Task 13: Final verification and clean tree
