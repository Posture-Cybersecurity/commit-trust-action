# Commit Trust — Engineering Handover

## 1. Project purpose

Commit Trust is a GitHub Action and CLI that evaluates commit trust using a policy the customer controls. It verifies commit signatures, author/committer/signer identity, optional email-domain ownership via DNS TXT, GitHub organisation/team membership via a customer-owned GitHub App, and commit-set coverage/integrity. It never contacts a POSTURE-hosted service.

## 2. Architecture

- Action entry: `src/action/run.ts` (`runAction`), runtime `dist/index.js` via `src/index.ts`.
- CLI entry: `src/cli/index.ts` (or `src/cli.ts`), runtime `dist/cli.js`.
- GitHub client + App auth: `src/github/client.ts`, `src/github/app.ts`, `src/github/membership.ts`, `src/github/team.ts` (Model C team authorisation).
- Commit discovery: `src/github/commits.ts` (PR commits API, compare, event payload, SHA validation).
- Verification: `src/verify/evaluate.ts`, `src/policy/engine.ts`, `src/signature/evaluate.ts`, `src/identity/evaluate.ts`, `src/identity/authorization.ts` (developer authorisation; design: `docs/security/DEVELOPER-AUTHORIZATION-DESIGN.md`).
- Policy: `src/config/load.ts`, `src/config/policy.ts`, `src/config/types.ts`.
- Domain/DNS: `src/domain/challenge.ts`, `src/domain/dns.ts`, `src/domain/verify.ts`, `src/lib/domain.ts`.
- Reporting: `src/report/report.ts`; redaction: `src/redact.ts`; logging: `src/logger.ts`; errors: `src/errors.ts`.
- Trust boundaries: policy from trusted base SHA on PRs; fork metadata validated; fail closed; secrets redacted.

## 3. Repository structure

- `src/` TypeScript source.
- `dist/` committed runtime bundles (must not drift).
- `scripts/` build/validate.
- `tests/` unit, security (A–T), cli, helpers.
- `examples/policies/` validated examples.
- `schema/` JSON schema.
- `docs/security/` PSA reports and blocker register.
- `.github/workflows/ci.yml` CI (contents: read, SHA-pinned).
- `.claude/commands/fortify.md` security rules; `AGENTS.md`; `CLAUDE.md`.

## 4. PSA-002 history

Repository and CI foundation: repo established, CI baseline, org runner validation, runtime/dependency checks, reports, tests. Commits: `0189bd3` initial, `3597694` membership fail-closed fix, `ae83de0` report, `cf608d3` closeout. Validation: typecheck/lint pass, 133 tests/31 suites, 5 CLI tests, 2 example policies, build + bundle verified, 0 runtime vulns.

## 5. PSA-003 B-01 through B-05

- B-01 SSH signing identity (Ed25519, fingerprint `SHA256:+7GIWZb6WfhYQcMCnR5yfNYNvU/LIRlPXeXOCezzLss`) — closed.
- B-02 GitHub App auth (App ID 6000212, installation 187661813) — live run 46542320992 — closed. Commits `11f885f`, `b908a2f`.
- B-03 membership (active/pending/non-member) — runs 46619344228, 46620188749 — closed. Commits `ac3d831`, `3f06668`.
- B-04 DNS ownership (domain `b04-test.posture.technology`) positive+negative — closed with deferred limitations (records retained). Commits `c6d917a`, `68e66a5`, `b511bf4`, `81dac6b`.
- B-05 external fork PR — security validation PASS/CLOSED; cleanup BLOCKED. Report `docs/security/PSA-003-B05-REPORT.md`, inspection `docs/security/PSA-003-B05-INSPECTION.md`. Commit `9618684`.

## 6. Important implementation decisions

- Policy trust boundary: `base-ref` default; `file` refused on PR/merge_group/workflow_run; `ref:`/`repo:` for trusted refs; `commit-shas` only manual events.
- Fail closed everywhere; no silent success.
- YAML hardening: duplicate-key rejection, merge keys disabled, bounded aliases/nesting, debug env vars removed.
- Path/report writes reject links/traversal.
- Full-SHA enforcement for commit identifiers.
- Redaction + `::add-mask::` before any output.

## 7. Security invariants

See CLAUDE.md § Security invariants and `.claude/commands/fortify.md`.

## 8. Live GitHub evidence

- B-02 run 46542320992 (GitHub App auth).
- B-03 runs 46619344228, 46620188749.
- B-04 runs 46625665339, 46626559438, 46626608576, 46629945922, 46630186803.
- B-05 PR #1 (closed, not merged): https://github.com/Posture-Cybersecurity/commit-trust-action/pull/1
- B-05 runs: 46638567410, 46638567444, 46638567602, 46639654867, 46639654970, 46639654983, 46640072828, 46640072831, 46640073142.
- Fork: `Hacksoull/commit-trust-action-b05-test` (ID 1479214814), base repo ID 1478382147, `head_repo_fork=true`.
- 3 unsigned commits rejected (`UNSIGNED_COMMIT`); secrets absent; read-only token.
- Pinned Action `@961868484b787e971b349af772887af80acd227a`; trusted policy ref `410809b58db1f66d70e56d7dce4a3315df5c7f70`.

## 9. Test results

- After the B-05 remediation (branch `psa-003-b05-remediation`): 168 tests pass (`npm test`), 5 CLI tests pass; typecheck, lint, validate:examples, build + bundle verification, audit:runtime and `git diff --check` all pass. Previously 136.
- B-05 scenario tests: `B05-SC-01` (now expects fail-closed on a stale head), `B05-SC-02`, `B05-SC-03`, plus new `B05-SC-04`…`B05-SC-08` in `tests/security/scenarios.test.ts`; commit-discovery regression tests in `tests/unit/commits.test.ts`.

## 10. Known gaps

B-05 implementation gaps — remediated, see `PSA-003-B05-REPORT.md` Section 21:
1. Explicit fork-origin classification — IMPLEMENTED, report-only (`context.pullRequestOrigin`).
2. Base repository identity validation — IMPLEMENTED; automated tests pass; live re-validation pending.
3. Current PR head SHA cross-check — IMPLEMENTED (double read, fail closed, status only on evaluated head); live re-validation pending.
4. Explicit full-SHA validation — IMPLEMENTED; live re-validation pending.
5. PR commit-list completeness / 250-commit API limit (found during assessment) — IMPLEMENTED; live re-validation pending.

Residual: A→B→A head flip during listing is not detectable by the double read (count + head checks still apply); fork-PR `workflow_run` association via `/commits/{sha}/pulls` not yet confirmed live (fails closed if unresolved).

Outstanding live tests: B05-06 (same-repo control PR), B05-07 (deleted/inaccessible fork).

Outstanding cleanup: `B05_FORK_MARKER` (repo secret), `B05_ORG_MARKER` (org secret), remote branch `psa-003-b05-policy`, disposable fork `Hacksoull/commit-trust-action-b05-test` (blocked on `delete_repo` scope/admin rights).

Deferred: B-04 test TXT record cleanup (records intentionally retained).

## 11. Cleanup dependencies

- Delete two disposable marker secrets (values never displayed).
- Delete remote test policy branch (verify deletion).
- Delete disposable fork only after B05-07 disposition; verify 404.
- If blocked, document exact permission and owner action.

## 12. Current Git state

- `main` at `e2bb179` (handover), tracking `origin/main`.
- B-05 remediation on branch `psa-003-b05-remediation` (based on `e2bb179`); see the commit recorded in the remediation report. Not merged to `main`.

## 13. Current blocker register

`docs/security/PSA-003-BLOCKER-REGISTER.md` — B-02/B-03/B-04 closed; B-05 security validation closed, GAP1–GAP4 + completeness implemented (live re-validation pending), B-05 cleanup blocked, B-05 not fully closed; B04 cleanup open; B04 removal/timeout deferred.

## 14. Exact next actions

1. Done: B-05 gaps assessed and remediated on `psa-003-b05-remediation` (report Section 21).
2. Review and merge the remediation branch (user decision); then live re-validation of the corrected behaviour (stale head, fork PR, `workflow_run` association) with user authorisation.
3. Resolve cleanup (delete secrets/branch/fork) or record manual owner action.
4. Execute B05-06 and B05-07 only after explicit user authorisation.
5. Update reports and blocker register; run `npm run check`; commit with focused message.

## 15. Risks and limitations

- Disposable fork still exists (external permission).
- No live same-repo control PR or deleted-fork test; coverage automated only.
- Corrected behaviour (stale head fails closed, >250-commit PRs refused, `workflow_run` association validation) is verified by automated tests only, not live.
- A→B→A head flip during commit listing is not detectable by the double read.
- B-05 temporary workflows only in closed PR/fork branch, not on `main`.
- B-06/B-07 not started.