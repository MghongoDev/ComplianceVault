# ComplianceVault — Task List

Companion to `tasks/plan.md`. Check items as they complete.

## Phase 1: Foundation
- [ ] Task 1: Scaffold (venv, requirements, .gitignore, layout, git init)
- [ ] Task 2: Generator → bronze.customers_raw

## Checkpoint: Foundation
- [ ] Bronze loads with correct shape and row count

## Phase 2: Detection and governance core
- [ ] Task 3: PII detection + persisted classification
- [ ] Task 4: Masking + encryption modules (unit tested)
- [ ] Task 5: apply_governance → silver staging

## Checkpoint: Governance core
- [ ] Silver provably contains no plaintext direct identifiers

## Phase 3: Access, audit, deletion
- [ ] Task 6: dbt project (silver contract, gold views, PII-leakage tests)
- [ ] Task 7: Access control choke point
- [ ] Task 8: Audit logging (access + sensitive access)
- [ ] Task 9: Right-to-be-forgotten deletion cascade

## Checkpoint: Governance behaviors
- [ ] Role enforcement, audit trail, deletion cascade proven by tests

## Phase 4: Operations and polish
- [ ] Task 10: Compliance monitor
- [ ] Task 11: CI workflow
- [ ] Task 12: Docs (README, classification, ADRs, runbook)
- [ ] Task 13: Final verification and clean tree
