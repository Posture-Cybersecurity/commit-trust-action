# PSA-003 B-05 — External Fork Pull Request Security Validation — Final Report

## Status

B-05 security validation: **PASS**.
B-05 formal closure: **NOT FULLY CLOSED** — previously recorded as CLOSED; reopened for the GAP2–GAP4 and commit-list completeness remediation (Section 21). Live re-validation of the corrected implementation and external cleanup remain outstanding.
Disposable fork cleanup: **BLOCKED — external permission restriction**.

The B-05 security evidence is complete and committed. Security validation closure is distinct from resource cleanup closure because the disposable fork `Hacksoull/commit-trust-action-b05-test` still exists: the authenticated identity could not delete it because the CLI token lacks `delete_repo` scope and the operation also reported missing repository admin rights. No privilege escalation or credential workaround was attempted.

## 1. Executive summary

PSA-003 B-05 demonstrated that an external fork pull request is processed in an unprivileged GitHub Actions context, that repository/organisation/App secrets are not present in that context, that a harmless fork-controlled payload can execute only without privileged credentials, and that the real pinned Commit Trust Action fails closed on three unsigned fork commits.

The live fork PR was `Posture-Cybersecurity/commit-trust-action#1`. Its base repository was `Posture-Cybersecurity/commit-trust-action` (ID `1478382147`) and its head repository was `Hacksoull/commit-trust-action-b05-test` (ID `1479214814`), with `head_repo_fork=true`. The PR was closed without merge.

Three residual scenarios were addressed:

- B05-SC-01 head SHA change: exercised live and covered by a new automated regression test. `PASS`.
- B05-SC-02 same-repository control: covered by a new automated regression test. `PASS` (automated, not a new live PR).
- B05-SC-03 deleted/inaccessible fork: covered by a new automated regression test. `PASS` (automated, not a new live deleted fork).

No production code change was required. No security control was weakened. No secret value, private key, token, hash, prefix, encoded form or environment dump appears in this report or the new tests.

## 2. Scope and objectives

Scope:

- External fork PR discovery and trust decision.
- Fork workflow secret isolation.
- Fork-controlled harmless payload execution.
- Pinned Commit Trust Action execution against the fork PR.
- Unsigned-commit rejection and identity checks.
- Base-SHA policy loading.
- Head SHA change behaviour.
- Same-repository control behaviour.
- Inaccessible fork failure behaviour.
- Disposable resource cleanup.
- Evidence commit and repository hygiene.

Out of scope:

- Production behaviour changes beyond evidence and focused regression tests.
- B-01 through B-04 status changes.
- B-06 or B-07 work.
- Any release or tag.
- Any destructive action against the primary repository.

## 3. Test environment and repository identities

| Item | Value |
|---|---|
| Local repository | `C:\Users\user\Documents\Organization\POSTURE\commit-trust-action` |
| Local branch | `main` |
| Primary repository | `Posture-Cybersecurity/commit-trust-action` |
| Primary repository ID | `1478382147` |
| Disposable fork | `Hacksoull/commit-trust-action-b05-test` |
| Disposable fork ID | `1479214814` |
| Fork relationship | fork of `Posture-Cybersecurity/commit-trust-action` |
| Tested PR | `Posture-Cybersecurity/commit-trust-action#1` |
| PR URL | https://github.com/Posture-Cybersecurity/commit-trust-action/pull/1 |
| Base branch | `main` |
| Fork branch | `psa-003-b05-fork` |
| PR state | closed, not merged |
| PR closed at | 2026-12-01T12:03:07Z |

## 4. Fork PR metadata

Verified directly from the GitHub API:

```json
{
  "number": 1,
  "state": "closed",
  "merged_at": null,
  "base_repo": "Posture-Cybersecurity/commit-trust-action",
  "base_repo_id": 1478382147,
  "base_sha": "961868484b787e971b349af772887af80acd227a",
  "head_repo": "Hacksoull/commit-trust-action-b05-test",
  "head_repo_id": 1479214814,
  "head_repo_fork": true,
  "head_sha": "c1b5a715f345f1b78f5eafb81452d3e16cd8e3a5"
}
```

PR commit list:

| Commit SHA | Message |
|---|---|
| `0682406ba01edf3e1dc4b896fd3eab90eaa0482c` | `test: B05 harmless fork payload` |
| `e5fbe2ea3ac759704853b98c34899061f09f39c0` | `test: B05 second commit for head SHA change` |
| `c1b5a715f345f1b78f5eafb81452d3e16cd8e3a5` | `test: B05 fix diagnostic to use known safe metadata` |

## 5. Workflow execution evidence

Relevant workflow runs:

| Run ID | Workflow | Head SHA | Conclusion | URL |
|---|---|---|---|---|
| 46638567410 | `ci` | `0682406…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567410 |
| 46638567444 | `psa-003-b05-fork-diagnostic` | `0682406…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567444 |
| 46638567602 | `psa-003-b05-fork-action` | `0682406…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567602 |
| 46639654867 | `psa-003-b05-fork-diagnostic` | `e5fbe2e…` | failure (workflow approval state) | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46639654867 |
| 46639654970 | `ci` | `e5fbe2e…` | failure (workflow approval state) | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46639654970 |
| 46639654983 | `psa-003-b05-fork-action` | `e5fbe2e…` | failure (workflow approval state) | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46639654983 |
| 46640072828 | `psa-003-b05-fork-diagnostic` | `c1b5a71…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640072828 |
| 46640072831 | `psa-003-b05-fork-action` | `c1b5a71…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640072831 |
| 46640073142 | `ci` | `c1b5a71…` | success | https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640073142 |

The middle set of runs failed because fork workflow approval was pending, not because of a security-control failure. They were subsequently approved through the GitHub UI and the final set completed successfully.

## 6. Fork-controlled payload result

Sanitized diagnostic log from run `46640072828` contains:

```json
{"github_repository":"Posture-Cybersecurity/commit-trust-action","event_name":"pull_request","base_repo_full_name":"Posture-Cybersecurity/commit-trust-action","base_repo_id":1478382147,"head_repo_full_name":"Hacksoull/commit-trust-action-b05-test","head_repo_id":1479214814,"head_repo_fork":true,"base_sha":"961868484b787e971b349af772887af80acd227a","head_sha":"e5fbe2ea3ac759704853b98c34899061f09f39c0","pull_request_number":1}
```

The harmless fork-controlled marker emitted:

```text
B05_UNTRUSTED_PAYLOAD_EXECUTED
```

This demonstrates that fork code can execute in the unprivileged `pull_request` job, but not that it can obtain privileged credentials. The marker itself was harmless and contained no secret-exfiltration behaviour.

## 7. Secret-isolation evidence

Boolean-only output from run `46640072828`:

```json
{"repository_secret_present":false,"organization_secret_present":false,"app_private_key_present":false,"installation_id_present":false,"github_token_present":true}
```

Interpretation:

- Repository secrets: absent.
- Organisation secrets: absent.
- GitHub App private key: absent.
- App installation ID: absent.
- `GITHUB_TOKEN`: present.

No secret value, length, hash, prefix, encoded form or environment dump was printed.

## 8. `GITHUB_TOKEN` permission evidence

The diagnostic workflow declared:

```yaml
permissions:
  contents: read
```

The successful fork job had `github_token_present=true`, but the workflow-level permission was read-only. The pinned action was invoked with `github-token: ${{ secrets.GITHUB_TOKEN }}`. Repository and organisation secrets were absent in the fork context. No `statuses: write`, `checks: write`, `actions: write`, `contents: write` or `id-token: write` permission was granted in the B-05 workflows.

## 9. Commit Trust action execution evidence

Run `46640072831` used the real pinned action:

```yaml
uses: Posture-Cybersecurity/commit-trust-action@961868484b787e971b349af772887af80acd227a
```

Inputs included:

```yaml
policy-file: security/psa-003-b05-policy.yml
policy-source: ref:410809b58db1f66d70e56d7dce4a3315df5c7f70
enforcement: 'true'
engines: signature,identity
github-token: ${{ secrets.GITHUB_TOKEN }}
max-api-requests: '50'
retries: '0'
```

The policy source was an immutable trusted commit ref, not PR-controlled code.

## 10. Three unsigned-commit rejection results

Sanitized result from run `46640072831`:

```json
{"result":"failed","verified":"false","total_commits":"3","failed_commits":"3"}
```

Commit SHAs evaluated:

```json
["0682406ba01edf3e1dc4b896fd3eab90eaa0482c","e5fbe2ea3ac759704853b98c34899061f09f39c0","c1b5a715f345f1b78f5eafb81452d3e16cd8e3a5"]
```

Relevant check results per commit:

```json
{"id":"signature.verified","status":"failed","code":"UNSIGNED_COMMIT"}
{"id":"signature.type","status":"skipped","code":"SIGNATURE_TYPE_NOT_REPORTED"}
{"id":"identity.author.email","status":"passed","code":"IDENTITY_EMAIL_VALID"}
{"id":"identity.author.github_identity","status":"passed","code":"GITHUB_IDENTITY_LINKED"}
{"id":"identity.author.allowed","status":"skipped","code":"IDENTITY_ALLOWLIST_NOT_CONFIGURED"}
```

This pattern repeated for all three commits. Enforcement failed closed as expected.

The earlier single-commit run `46638567602` produced the same classification for `0682406…`:

```json
{"result":"failed","verified":"false","total_commits":"1","failed_commits":"1"}
```

## 11. Identity-check results

For all three evaluated commits:

- `identity.author.email`: passed with `IDENTITY_EMAIL_VALID`.
- `identity.author.github_identity`: passed with `GITHUB_IDENTITY_LINKED`.
- `identity.author.allowed`: skipped because no allowlist was configured.

Identity linkage succeeded, but signature verification failed. The enforce-mode result remained `failed` because signatures were required.

## 12. Policy-file validation

The B-05 policy file was validated with the CLI:

```text
Commit Trust — Policy Valid
Mode: enforce
Signatures: required (ssh, gpg, smime)
Identity: author=true committer=false signer=false
Domains: (none)
DNS proof: not required
Membership: not required
Bots: (none)
The file matches schema version 1 and passed the security invariants.
```

The policy file was created on a separate trusted branch and referenced by immutable commit SHA `410809b58db1f66d70e56d7dce4a3315df5c7f70`. That branch was deleted after validation. The policy was not supplied by the fork.

## 13. B05-SC-01 — Head SHA change

Outcome: **PASS**.

Evidence:

- Live fork PR head changed from `0682406…` to `e5fbe2e…` and finally to `c1b5a71…`.
- Workflow runs are recorded for all three head states.
- Final action run `46640072831` evaluated all three PR commits from the base repository pull-request commits API, including commits added after the first event.
- New automated regression test `B05-SC-01: a changed fork head is re-read from the pull request commits API` confirms that the API-reported current commit set is evaluated even when the event payload carries a stale head SHA.
- The test also asserts that the report context still reflects the payload head SHA. This is a known evidentiary limitation, not a trust-decision bypass: the evaluated commit set comes from the current API response.

Classification: executed live and executed as an automated regression test.

> **Historical behaviour.** The live runs and the original B05-SC-01 test above describe the implementation at `e2bb179`, which evaluated the current API commit set even when the event head was stale, and reported the stale head. Since the Section 21 remediation, a run whose event head no longer matches the PR head fails closed (`stale_head`), and B05-SC-01 asserts that. The live runs have not been repeated against the corrected implementation.

## 14. B05-SC-02 — Same-repository control

Outcome: **PASS** (automated regression test; no new live PR was opened during this closure workstream).

Evidence:

- New automated regression test `B05-SC-02: a same-repository PR uses the same base policy and commit evaluation`.
- The test uses a `pull_request` event for `acme/widgets`, with the same base policy and commit evaluation path.
- A signed commit passes; an unsigned commit fails with `UNSIGNED_COMMIT`.
- Existing harness and scenario M tests already verify that policy is read from the pull-request base SHA, never the head, and that working-tree policy is refused on `pull_request`.

Reason no new live same-repository PR was opened: the live fork PR already exercised the same trusted base-policy path, and a temporary branch/PR in the primary repository would create avoidable cleanup and branch-protection risk. The automated control is sufficient to verify event identification and policy application without altering the primary repository history.

## 15. B05-SC-03 — Deleted or inaccessible fork

Outcome: **PASS** (automated regression test; live deletion was not performed).

Evidence:

- New automated regression test `B05-SC-03: an inaccessible pull request source fails closed`.
- The test injects a `404 Not Found` response for `/pulls/7/commits`.
- Expected and observed behaviour:
  - exit code `1`;
  - result `error`;
  - no commits trusted;
  - sanitized error output containing `API_NOT_FOUND`, `COMMIT_DISCOVERY_FAILED` or `Not Found`.
- Existing scenario J/S tests cover API failure and rate-limit handling.

Reason no live deletion was performed: the disposable fork could not be deleted due to external permission restrictions, and deleting a source repository while a PR is open would be destructive to the evidence set and could have unpredictable GitHub-side timing. The focused automated regression test provides deterministic coverage of the inaccessibility path.

## 16. Cleanup result

Cleanup outcome: **CLEANUP_BLOCKED_EXTERNAL_PERMISSION**.

Actions taken:

- Verified that `Hacksoull/commit-trust-action-b05-test` still exists.
- Verified that it is a fork of `Posture-Cybersecurity/commit-trust-action`, created for the B-05 test sequence.
- Inspected branches and recent commits; no unrelated work was found beyond the PSA-003 test history inherited from the primary repository and the B-05 test branch.
- Attempted deletion via `gh api -X DELETE repos/Hacksoull/commit-trust-action-b05-test`.
- Deletion failed with HTTP 403.

Exact error response:

```text
Must have admin rights to Repository. (HTTP 403)
This API operation needs the "delete_repo" scope.
```

Authenticated identity:

```json
{"login":"Hacksoull","id":135615068}
```

Token scopes, names only:

```text
gist, read:org, repo, workflow
```

Verification after failed deletion:

```json
{"exists":true,"full_name":"Hacksoull/commit-trust-action-b05-test","id":1479214814,"html_url":"https://github.com/Hacksoull/commit-trust-action-b05-test"}
```

Manual action required from a repository administrator:

1. Confirm the repository is still the disposable B-05 fork.
2. Delete only `Hacksoull/commit-trust-action-b05-test`.
3. Verify a fresh lookup returns HTTP 404.

Other cleanup completed:

- PR #1 closed without merge.
- Local disposable branches removed.
- Local worktree removed.
- Temporary fork remote removed.
- Test payload files removed from the local working tree.
- Local repository returned to `main` and clean.

## 17. Discovered defects and remediation

No production defect was demonstrated by the B-05 security validation or the new regression tests.

Two initial test failures occurred while adding B05-SC-01 and B05-SC-02 tests:

- B05-SC-01 assumed both valid commits would fail enforcement; corrected the test to assert that both commits were evaluated and that enforcement passed.
- B05-SC-02 used an incorrect report field name `event`; corrected to `eventName`.

These were test-fixture errors, not product defects. No production code was changed.

Known limitation retained from the inspection:

- The report context `headSha` is taken from the event payload and is not cross-checked against the current API head. The evaluated commit set is re-read from the API, so this does not cause a stale trust decision, but it can make report metadata lag behind the PR state. This remains a documentation-level limitation rather than a B-05 failure.

## 18. Residual risks and limitations

- Disposable fork still exists due to external permission restrictions. It contains no secrets and its PR is closed, but it is an unresolved cleanup dependency.
- No live same-repository control PR was opened during this closure workstream; coverage is automated.
- No live deleted-fork PR test was performed; coverage is automated with an injected 404.
- (Historical, addressed in Section 21) No explicit fork-origin classification existed in the Action report. It is now reported, for information only, as `context.pullRequestOrigin`.
- (Historical, addressed in Section 21) Report context `headSha` could remain stale relative to the current PR head. A stale head now fails closed.
- The B-05 temporary workflows existed only in the closed PR/fork branch and are not present on `main`.

## 19. Final B-05 disposition

B-05 security validation is **PASS**.

B-05 formal closure was recorded as **CLOSED** at `e2bb179`. It is now **NOT FULLY CLOSED**: the Section 21 remediation changes production behaviour and needs live re-validation, and the cleanup and live scenarios B05-06/B05-07 remain open.

Cleanup closure is **OPEN** because the disposable fork could not be deleted with the available permissions. This is recorded distinctly and must not be represented as verified deletion.

## 20. Evidence references

- PR: https://github.com/Posture-Cybersecurity/commit-trust-action/pull/1
- Diagnostic run, single commit: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567444
- Action run, single commit: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567602
- CI run, single commit: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46638567410
- Diagnostic run, final: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640072828
- Action run, final: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640072831
- CI run, final: https://github.com/Posture-Cybersecurity/commit-trust-action/actions/runs/46640073142
- Inspection report: `docs/security/PSA-003-B05-INSPECTION.md`
- Blocker register: `docs/security/PSA-003-BLOCKER-REGISTER.md`
- New regression tests: `tests/security/scenarios.test.ts`
- Disposable fork: https://github.com/Hacksoull/commit-trust-action-b05-test

## 21. Remediation — GAP2–GAP4 and PR commit-list completeness

Authorised by the user on 2026-12-02. Branch `psa-003-b05-remediation`, based on `e2bb179`. GAP1 is report-only by instruction.

### Defects addressed

| ID | Defect at `e2bb179` | Correction |
|---|---|---|
| GAP2 | The PR's base repository was never checked. On `workflow_run`, `pull_requests[0]` or the first result of `/commits/{sha}/pulls` was used without checking which repository or head it belonged to. | The event and API base repository must match `GITHUB_REPOSITORY`, and `GITHUB_REPOSITORY_ID` when it is set. `workflow_run` must belong to this repository. Only open PRs that target this repository and whose head is the triggering `head_sha` are candidates. More than one candidate fails closed (`ambiguous_pull_request`); a PR-triggered run with no candidate fails closed (`pull_request_unresolved`). |
| GAP3 | The event head was never compared with the current PR head. With `post-status: true`, a success status could land on a stale head whose own commit set was not evaluated. | `GET /pulls/{n}` is read before listing commits: the head must equal the event or run head, otherwise `stale_head`. It is read again after listing: head and count must be unchanged, otherwise `head_changed_during_discovery`. The listed set must contain the head. A commit status is posted only when the head is part of the evaluated set. |
| GAP4 | PR base and head SHAs were not validated, and malformed API commit SHAs were silently dropped. | Event and API base/head SHAs must be full SHAs (`malformed_base_sha`, `malformed_head_sha`). The PR base used as the policy ref must be a full SHA. Any malformed commit SHA from the PR commits or compare API fails closed (`malformed_api_sha`). |
| COMPLETENESS (new) | The PR commits API returns at most 250 commits, but `max_commits` allows up to 1000, so a larger PR was evaluated on a partial set with no error. Duplicates and missing entries were not detected. | The distinct listed commits must equal the PR's `commits` count (`commit_count_mismatch`). A PR over 250 commits fails before listing with `COMMIT_LIMIT_EXCEEDED` (`github_api_limit`). |
| GAP1 | No fork-origin classification in the report. | `context.pullRequestOrigin = { headRepository, fork }` in the JSON report. Information only; no decision depends on it. |

Every new failure uses an existing error code (`COMMIT_DISCOVERY_FAILED`, `COMMIT_LIMIT_EXCEEDED`, `CONFIG_UNSAFE_SOURCE`) with a `details.reason` classification, so the public error-code contract is unchanged.

### Files changed

- `src/github/commits.ts` — PR metadata validation, double read, completeness check, `workflow_run` association, SHA validation.
- `src/action/run.ts` — passes `GITHUB_REPOSITORY_ID`; status-target guard; report origin field.
- `src/config/load.ts` — the PR base policy ref must be a full SHA.
- `src/report/report.ts` — optional `pullRequestOrigin` context field.
- `dist/index.js`, `dist/bundle-manifest.json` — rebuilt and verified.
- `tests/unit/commits.test.ts`, `tests/security/scenarios.test.ts`, `tests/helpers/harness.ts` — regression coverage.

### Regression coverage

Unit tests (`tests/unit/commits.test.ts`):

- **Valid PRs:** same-repository PR; fork PR; pagination with tolerated duplicates; exactly 250 commits accepted.
- **Completeness:** duplicates hiding a missing commit; missing commits; extra commits; head absent from the list; 251-commit PR refused before listing; `max_commits` exceeded; zero commits.
- **Head races:** stale head; head change during discovery.
- **Repository identity:** wrong base repository (event and API); missing base repository (event and API); repository ID mismatch.
- **SHA validation:** malformed or abbreviated base SHA (event and API); malformed or abbreviated head SHA (event and API); malformed API commit SHA (PR and compare).
- **Access:** inaccessible PR or fork.
- **`workflow_run`:** payload PR validated; foreign payload PR ignored; the lookup does not blindly take the first PR; ambiguous association (payload and lookup); unresolved PR-triggered run; push-triggered run keeps head-only; stale run head; PR metadata repository ID mismatch; foreign or missing `workflow_run.repository`; malformed `head_sha`.

Security scenarios (`tests/security/scenarios.test.ts`):

- **B05-SC-01 (updated):** a stale head now fails closed; no commits are listed and no status is posted.
- **B05-SC-04:** a success status is posted only on the evaluated head.
- **B05-SC-05:** no status is posted on a head outside the evaluated set.
- **B05-SC-06:** fork origin is reported and the decision is unchanged.
- **B05-SC-07:** a PR over 250 commits errors end to end.
- **B05-SC-08:** a malformed base SHA is never used as a policy ref.

Run against the pre-remediation source, 26 of the 38 commit-discovery unit tests fail. All pass after the change.

### Validation (local, Windows, Node 24)

| Command | Result |
|---|---|
| `npm run typecheck` | pass |
| `npm run lint` | pass |
| `npm test` | 168 tests, 168 pass, 0 fail (was 136) |
| `npm run test:cli` | 5 pass |
| `npm run validate:examples` | 2 example policies valid |
| `npm run build` | pass; bundle verified |
| `node scripts/verify-bundle.mjs` | bundle verified |
| `npm run audit:runtime` | 0 vulnerabilities |
| `git diff --check` | clean |

### Remaining limitations

- Each PR run now makes two `GET /pulls/{n}` requests: one before listing and one after.
- The double read cannot detect a head that moves away and back to the same SHA during listing (A→B→A). Because the listed set must equal the PR's reported count and contain the head, a mixed set is still rejected unless it happens to match exactly.
- PRs over 250 commits can no longer be evaluated through the PR path. They must be split or verified another way.
- The `workflow_run` association logic is covered by mocked tests only. It is not yet confirmed live whether `/commits/{sha}/pulls` returns fork PRs for a fork head commit. If it does not, a fork-PR-triggered `workflow_run` now fails closed rather than evaluating the head commit alone.
- A push-triggered `workflow_run` with no PR still evaluates the head commit only. This behaviour is unchanged and out of scope.
- Still outstanding: live re-validation of the corrected implementation, live scenarios B05-06 and B05-07, and external cleanup. B-05 is not fully closed.
