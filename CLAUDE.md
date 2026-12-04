# CLAUDE.md

## Project identity

- Product: **Commit Trust** — a GitHub Action and CLI for cryptographic commit signature verification, contributor identity verification, email-domain ownership checks, and commit trust policy enforcement.
- Organisation: **POSTURE Technology** (`Posture-Cybersecurity`). Commit Trust is part of POSTURE's security engineering ecosystem (POSTURE Guard, ASIP).
- Repository: `Posture-Cybersecurity/commit-trust-action` on GitHub; local path `C:\Users\user\Documents\Organization\POSTURE\commit-trust-action`.
- License: Apache-2.0. Node >=24. No POSTURE-hosted service; traffic goes only to GitHub and the runner's DNS resolver.

## Architecture

- Action entry: `src/action/run.ts` (`runAction`), invoked via `src/index.ts`; runtime artifact `dist/index.js`.
- CLI entry: `src/cli/index.ts` (or `src/cli.ts`); artifact `dist/cli.js`.
- GitHub client + App auth: `src/github/client.ts`, `src/github/app.ts`, `src/github/membership.ts`, `src/github/team.ts` (Model C team authorisation).
- Commit discovery: `src/github/commits.ts` (PR commits API, compare, event payload, SHA validation).
- Verification: `src/verify/evaluate.ts`, `src/policy/engine.ts`, `src/signature/evaluate.ts`, `src/identity/evaluate.ts`, `src/identity/authorization.ts` (developer authorisation; design: `docs/security/DEVELOPER-AUTHORIZATION-DESIGN.md`).
- Policy loading/validation: `src/config/load.ts`, `src/config/policy.ts`, `src/config/types.ts`.
- Domain/DNS: `src/domain/challenge.ts`, `src/domain/dns.ts`, `src/domain/verify.ts`, `src/lib/domain.ts`.
- Reporting/output: `src/report/report.ts`; redaction: `src/redact.ts`; logging: `src/logger.ts`.
- Errors: `src/errors.ts`. Types: `src/types.ts`.
- Event identification and `pull_request_target` rejection: `src/action/run.ts` (around event handling).
- Policy-source restrictions for PRs: `src/config/load.ts`.
- Inputs: `src/action/inputs.ts`.

Trust boundaries: policy is read from trusted base SHA on PRs; fork metadata is validated; all failures fail closed; secrets redacted.

## Repository structure

- `src/` — TypeScript source.
- `dist/` — committed runtime bundles (`index.js`, `cli.js`, `bundle-manifest.json`); must not drift.
- `scripts/` — build (`build.mjs`, `verify-bundle.mjs`) and validation (`validate-examples.ts`).
- `tests/` — `unit/`, `security/` (scenario matrix A–T), `cli/`, `helpers/` (harness + factories).
- `examples/policies/` — validated example policies.
- `schema/` — JSON schema.
- `docs/security/` — PSA reports and blocker register.
- `.github/workflows/ci.yml` — CI (contents: read, SHA-pinned actions).
- `.claude/commands/fortify.md` — security engineering rules.

## Security invariants

- No `pull_request_target`, `workflow_run`, `issue_comment`, `repository_dispatch`, or `schedule` executing untrusted code.
- Least-privilege permissions; third-party Actions pinned to full SHAs.
- Policy never trusted from PR head/working tree on PR events.
- `commit-shas` rejected for event-derived runs.
- Fail closed on missing credentials, API/DNS failures, unknown signature types.
- Secrets never printed; redactor + `::add-mask::`.
- App private key only via `${{ secrets.* }}`.
- Membership requires at least one identity role; pending invitations not active.
- Full SHA validation; no abbreviated SHAs where full required.
- No production DNS changes, release tags, or production-readiness claims without authorisation.

## Testing

- `npm run check` = typecheck → lint → test → validate:examples → build → audit:runtime.
- `npm test` all; `npm run test:unit`; `npm run test:security`; `npm run test:cli`.
- Single file: `node --import tsx --test tests/unit/commits.test.ts`.
- Single name: `node --import tsx --test tests/security/*.test.ts --test-name-pattern "Scenario R"`.
- Harness injects fetch/DNS/stdout; tests parallel-safe; no network/credentials needed.
- CI: `npm ci --ignore-scripts`, then typecheck/lint/test/test:cli/validate:examples/build/drift/audit.

## PSA-003 history

- B-01 SSH signing identity (Ed25519, fingerprint `SHA256:+7GIWZb6WfhYQcMCnR5yfNYNvU/LIRlPXeXOCezzLss`) — closed.
- B-02 GitHub App auth (App ID 6000212, installation 187661813) — live run 46542320992 — closed.
- B-03 membership (active/pending/non-member) — runs 46619344228, 46620188749 — closed.
- B-04 DNS ownership (domain `b04-test.posture.technology`, positive + negative) — closed with deferred limitations (records retained).
- B-05 external fork PR security validation — security validation PASS/CLOSED; cleanup BLOCKED (external permission). PR #1 closed, not merged; 3 unsigned commits rejected (`UNSIGNED_COMMIT`); secrets absent; read-only token. Report: `docs/security/PSA-003-B05-REPORT.md`. Inspection: `docs/security/PSA-003-B05-INSPECTION.md`.
- B-06 (same-repo control PR) and B-07 (deleted fork) not started.

## Current state

- Completed: PSA-002, B-01–B-04, B-05 security validation + report + register update + regression tests.
- B-05 remediation (branch `psa-003-b05-remediation`, 168 tests): GAP1 report-only fork origin; GAP2 base repo identity; GAP3 head double-read + status only on evaluated head; GAP4 full-SHA validation; PR commit-list completeness / 250-commit limit. Live re-validation pending; not merged to `main`.
- Outstanding live tests: B05-06, B05-07.
- Outstanding cleanup: delete `B05_FORK_MARKER` repo secret, `B05_ORG_MARKER` org secret, remote branch `psa-003-b05-policy`, disposable fork `Hacksoull/commit-trust-action-b05-test` (blocked on `delete_repo` scope/admin rights).
- Deferred: B-04 cleanup of test TXT records (intentionally retained).
- No release tags, no production-readiness declaration.

## Current continuation point

PSA-003 B-05. Do not begin B-06 or B-07 until B-05 disposition is explicit and user authorises. Next: user review/merge of `psa-003-b05-remediation`; live re-validation of the corrected behaviour (with authorisation); resolve cleanup permission or record manual owner action; then close B-05 formally. B-05 is not fully closed.

## Operating rules for Claude

- Inspect before changing; use evidence, not assumptions.
- Preserve existing functionality; narrow targeted edits only.
- No history rewrites, force-push, unauthorised tags.
- Never disclose credentials; no billable AWS without approval.
- Maintain decision/evidence trail; update reports and blocker register.
- Never claim completion without validation; report exact commit and state.
- Preserve user authority over architecture/product decisions.
- Full handover: `docs/security/COMMIT-TRUST-ENGINEERING-HANDOVER.md`.
- Security rules: `.claude/commands/fortify.md`.
- Compact repo guidance: `AGENTS.md`.