# Developer Authorisation: Security Design Record

Status: implemented on branch `feature/developer-authorization`. Not merged and not released. Applies after v0.1.0.

## 1. Inspection findings (pre-change, v0.1.0 at `d842be6`)

| Area | Finding |
|---|---|
| Where OR semantics live | `src/identity/evaluate.ts`, `evaluateIdentity`: a single `identity.<role>.allowed` check is approved by the first match in this order: `exceptions.allowed_bots` → `exceptions.allowed_emails` → `identity.allowed_emails` → `identity.allowed_domains` → `identity.allowed_github_users`. Any one match passes. The lists are **not** cumulative. |
| Where mandatory checks are enforced | `src/policy/engine.ts`, `failedRequiredFor`: every check whose status is `failed` (or `unavailable` with a `fail` action) counts as a required failure. Checks are therefore combined with AND. A new, separate check id is cumulative by construction. |
| Existing team support | `github_membership.teams` (`src/github/membership.ts`). This runs only inside `github_membership.required`, requires active membership of **every** listed team, uses `GET /orgs/{org}/teams/{slug}/memberships/{user}`, treats a 404 as "not a member" without confirming that the team exists, and caches results rather than promises. |
| Bot handling | `isBotActor` trusts GitHub `type: Bot` together with the `[bot]` suffix. Membership skips bot exceptions by re-checking the login with a synthesised `type: 'Bot'`. That is safe only because user logins cannot contain `[`. |
| App auth | `src/github/app.ts`: JWT → installation token, with a client budget of `min(50, max_api_requests)`. `src/github/client.ts` retries 429/5xx for GETs (honouring `retry-after` and the rate-limit reset, capped at 30 s) and maps 403/429 to `API_FORBIDDEN` / `API_UNAVAILABLE`. |

## 2. GitHub API verification (docs.github.com, read 2026-12-03)

- **`GET /orgs/{org}/teams/{team_slug}`**: returns 200 or 404. The response contains `id`, `slug`, `privacy`, `parent` and `organization{login,id}`. Required permission: *Organization permissions for "Members"*, **read** (IAT supported).
- **`GET /orgs/{org}/teams/{team_slug}/memberships/{username}`**: returns 200 or 404 ("if user has no team membership"). `state` is `active` or `pending`. The team "must be visible to the authenticated user", and "Team members will include the members of child teams." Required permission: Members **read**.
- **`GET /orgs/{org}/memberships/{username}`**: requires Members **read**.
- **About teams**: child teams inherit the parent team's access. Secret teams cannot be nested.
- **Rate limits**: primary and secondary limits both return 403 or 429. Clients should honour `retry-after`, or `x-ratelimit-reset` when the remaining count is 0, and back off.
- **`GET /orgs/{org}/teams/{team_slug}/members`** (List team members): "Team members will include the members of child teams." The page makes **no statement** on whether members with a pending team invitation are excluded. Pending invitations have their own endpoint (`/invitations`). The response carries an `inherited` flag in API version `2026-03-10`.
- **`GET /orgs/{org}/members`** (List organization members): concealed members are returned only "If the authenticated user is also a member of this organization". Pending invitations are not mentioned.

Conclusion: **Model C requires no permission beyond the existing Members: read.**

## 3. Decisions

1. **Separate top-level block `developer_authorization`** (schema version stays 1, additive). With `required: false` (the default) nothing is evaluated and no checks are emitted, so v0.1.0 reports are unchanged.
2. **Cumulative by construction.** The feature emits its own check ids, `authorization.<role>`. It never reads `IdentityEvaluation.approved`, so no identity allowlist or email exception can satisfy it. This is proven by mutation testing (section 5).
3. **Every evaluated role.** Author, committer and signer are each authorised against the GitHub account GitHub linked to them. An unlinked role fails (`DEVELOPER_IDENTITY_UNVERIFIED`). Email allowlist entries match only when GitHub has linked the email, which happens only for verified addresses.
4. **Bots.** A role is skipped only when the identity engine matched it as `allowed_bot` from GitHub's real actor type. Login text alone is never enough. Every role is evaluated independently, so a human committer on a bot commit is still checked.
5. **Team resolution before membership.** A 404 from the membership endpoint is ambiguous: no membership, no such team, or a team the App cannot see. The team is therefore resolved first, and its `organization.login` and `slug` are verified. A 404 on membership then means "not a member". A failure to resolve the team is treated as unavailable.
6. **Nested teams count.** This follows GitHub's own answer. No direct-only filter is applied, which avoids depending on API version `2026-03-10`.
7. **Caching is per run, in memory, and shares promises.** Concurrent and repeated lookups share one request. Nothing persists between runs, so revocation is effective on the next run.
8. **Fail closed.** Every non-200/active outcome is `failed` or `unavailable`. While the feature is required, both failure keys must be `fail` (decision 15 replaced the earlier "`warn` for a staged rollout"; use `policy.enforcement: audit` instead).
9. **Configuration guards.** The policy is rejected when:
   - `required` is set without a model;
   - the allowlist is empty;
   - the team's organisation or slug is missing;
   - the team's organisation differs from `github_membership.organization`;
   - no identity role is evaluated;
   - an allowlist email cannot be parsed.
10. **Engine coupling.** Model B requires the `identity` engine. Model C also requires `membership`. Delegating either makes the run `partial`, which is a failure in enforce mode.
11. **No list-based batching.** Listing the team (or the organisation) would cut team lookups to `ceil(members / 100)` requests. GitHub does not document that the list excludes pending members, so a list could authorise an account whose invitation is pending. The per-account endpoint is the only one that states `active` or `pending`. Commit Trust keeps one authoritative lookup per distinct account, deduplicated across roles and commits. It does not infer organisation membership from team membership either.
12. **App request budget sized for the run** (`appRequestBudget` in `src/action/run.ts`). v0.1.0 capped the App client at a fixed `min(50, max_api_requests)`. With Model C and organisation membership, each distinct account costs two lookups, so a pull request with 25 different developers failed closed. The budget is now the planned lookups (distinct accounts × lookups per account + 1 team resolution) multiplied by `1 + retries`, never below 50 and never above `max_api_requests`. Because the workflow-token client has its own `max_api_requests` budget, a run can make up to about twice `max_api_requests` requests in total (follow-up review finding R4-2; documented, not changed). Raising a ceiling does not weaken fail-closed: every answer still needs an explicit `active`, and exceeding the budget is still `unavailable`. Commit details are now fetched before the App token is requested, so that the distinct accounts are known.
13. **Signatures and a committer-bound role are mandatory** (security review finding M-1). GitHub links a commit to an account from the email alone, and only a verified signature binds the committer email to the person who made the commit. The validator rejects `developer_authorization.required: true` with `signatures.required: false`, or with neither `verify_committer` nor `verify_signer`.
14. **Merge commits are always evaluated while a check is enforced** (security review finding H-1, present since v0.1.0). Merge commits were skipped by default, so an unsigned merge commit by anyone could carry arbitrary changes into a pull request that otherwise passed. `include_merge_commits` now defaults to true, and false is rejected while any engine is required or the run enforces (follow-up review finding R4-1: an identity allowlist with no required engine still let merges be skipped; the check now also runs after the Action's `enforcement` input is applied, because that input can turn an audit policy into an enforcing run). No exception is made for GitHub-created merges: a merge resolved in the web conflict editor is also committed by `web-flow`, so exempting `web-flow` would reopen the bypass for anyone with write access to the branch.
15. **Failure actions that protect authorisation must be `fail`** (final review finding CT-1). Decision 13 required signatures but still accepted `warn` for `unsigned_commit`, `invalid_signature`, `unverified_email` and `verification_unavailable`; a warned signature check is not a failure, so an unsigned commit using an authorised developer's email passed. While `developer_authorization.required` is true, those four keys and `unauthorized_developer` and `developer_authorization_unavailable` must be `fail`; anything else is `CONFIG_INVALID` naming the setting, before any commit is evaluated. Staged rollout uses `policy.enforcement: audit`, which reports violations as `failed`.
16. **Bots never satisfy authorisation** (final review finding CT-2). Previously an allowed bot skipped authorisation for every role, so a commit whose author, committer and signer were all an allowed general-purpose bot (for example `github-actions[bot]`, driven by any workflow) passed with no authorised human. Now the committer and signer, the roles bound by the signature, fail with `AUTOMATION_NOT_A_DEVELOPER` when they are a `[bot]` account or `web-flow`, whatever the exceptions say; only an allowed bot **author** is skipped, because the author line is unauthenticated and never trusted alone. Since decision 13 requires a committer or signer role, every passing commit has an authorised, signature-bound human. Bot logins are already rejected by the allowlist schema, and `web-flow` is rejected by the validator. Smallest safe design: approved automation is a bot-authored change re-committed and signed by an authorised developer. A per-bot opt-in that lets bot-only commits pass was **not** implemented: whoever can drive the bot would inherit authorisation, so it needs an explicit product decision.
17. **Non-enforced passes are labelled** (final review finding L-1). `summary.notEnforcedChecks` counts checks that are `warned`, `unavailable` with a non-failing action, or `skipped` because their failure action is `ignore` (follow-up review finding R3-2: `ignore` previously showed "✅ PASSED"). A passing run with a non-zero count gets the badge "PASSED, NOT FULLY ENFORCED", a `::warning::` annotation, a report warning and a commit status suffix. The field is additive in report version 1.
18. **Secondary rate limits are reported as rate limits** (final review finding I-2). A `403` with `retry-after` or a "rate limit" message is `API_UNAVAILABLE` with a rate-limit message, not `API_FORBIDDEN`, so Model C no longer tells operators to fix the App's permissions. It is still unavailable (fail closed) and is not retried.
19. **The enforcement workflow is outside Commit Trust's control** (final review finding CT-3). For `pull_request`, the workflow file comes from the pull request, so a contributor can remove or neutralise the step. This cannot be fixed in the Action. The deployment guide now recommends an organisation required workflow as the enforcement boundary and explains why required status checks, CODEOWNERS and token restrictions are not equivalent.

## 4. Threats and mitigations

| Threat | Mitigation | Test |
|---|---|---|
| Domain-approved employee not designated | Separate check, which domain approval cannot satisfy | `domain approval and organisation membership do not bypass team authorisation`; `rejects an unlisted username even though the domain is approved` |
| Email allowlist or exception bypass | Authorisation never consults identity allowlists or exceptions | `email allowlists and email exceptions do not bypass team authorisation`; `is not satisfied by identity allowlists or email exceptions` |
| Human posing as a bot | Requires GitHub type `Bot` plus a configured `[bot]` login | `fails a human account using a bot name (GitHub reports type User)`; `a human cannot claim the bot exception with the bot name and email` |
| General-purpose bot launders an unauthorised change (CT-2) | Committer and signer must be an authorised human; bots and `web-flow` fail | `fails an all-bot commit with a GitHub-verified signature, without looking the bot up`; `fails a bot-authored change committed by an unauthorised human` |
| Downgraded failure action reopens impersonation (CT-1) | Six failure keys must be `fail` while authorisation is required | `rejects failure_policy.<key>: warn before evaluating any commit` (six cases); `requires "fail" for every authorisation and signature failure action (review finding CT-1)` |
| Pull request edits the workflow that enforces Commit Trust (CT-3) | Not enforceable in the Action; documented: organisation required workflow, plus CODEOWNERS | Documentation only |
| Unverified or forged email | Requires a GitHub-linked account | `authorises a listed email only when GitHub linked it…`; `fails an unlinked identity without calling the API` |
| Same-slug team in another organisation, wrong slug | Organisation pinned in the request path; response `organization.login` and `slug` verified; team 404 is unavailable | `refuses a team GitHub reports under another organisation or slug`; `fails closed on a wrong team slug` |
| API error treated as membership | Only 200 with `state: active` passes; 403, 404-team, 429, 5xx, timeout, budget exhaustion and unknown state are all unavailable | `treats 429, rate-limited 403 and 5xx…`; `reports missing credentials and missing App permission…` |
| Stale authorisation | No cross-run cache | `applies removal from the team on the next run` |
| Skipping the check by delegating engines | `requiredEngines` includes the needed engines, so the run is partial | `a run that delegates the membership engine is never a pass under Model C` |
| Pending team invitee authorised by a list response | No list endpoint is used; only per-account `state: active` passes | `does not treat a pending team invitation as membership` (unit) |
| Too many accounts exhausts the budget | Budget sized for the run; overflow is `unavailable`, never a pass | `fails closed when the distinct accounts exceed limits.max_api_requests` |
| Removed developer keeps passing | No cross-run cache | `a developer removed from the team fails on the next run of the same pull request` |
| Impersonating an authorised developer with their email (unsigned commit, or author-only policy) | Validator requires `signatures.required` and a committer or signer role | `rejects configurations where an authorised developer can be impersonated (review finding M-1)` |
| Unverified changes in a skipped merge commit | Merge commits evaluated; opting out rejected while a check is enforced | `an unsigned merge commit by a non-member fails the pull request instead of being skipped` |

## 5. Evidence

The new suites are `tests/unit/developer-authorization.test.ts` (36 tests) and `tests/security/developer-authorization.test.ts` (42 tests). Restoring the old merge-commit exclusion makes the three merge-commit tests fail. Restoring the old failure-action check makes the seven CT-1 tests fail, restoring the old all-role bot skip makes the two all-bot tests fail, and removing the `ignore` clause from `isNotEnforced` makes the R3-2 test fail. Reverting the merge-commit rule to required engines only makes the R4-1 unit test fail, and removing the run-time check makes the R4-1 enforcement-input test fail.

Request counts measured end to end, with Model C and organisation membership both required:

| Commits | Workflow token | App: one developer | App: a different developer per commit |
|---|---|---|---|
| 1 | 5 | 3 | 3 |
| 10 | 14 | 3 | 21 |
| 25 | 29 | 3 | 51 |
| 40 | 44 | 3 | 81 |
| 100 | 104 | 3 | 201 |
| 100 commits, 200 distinct accounts | 104 | 3 | 401 needed: fails closed at 300 |

Restoring the v0.1.0 fixed App budget of 50 makes four of these tests fail: 25, 40 and 100 developers, and the over-limit case. That proves the tests exercise the budget.

Mutation check: seven deliberate defects were introduced one at a time, and the suites failed for every one.

| Mutation | Tests failed |
|---|---|
| Identity approval accepted as authorisation | 8 |
| Team-membership 404 treated as membership | 6 |
| Team organisation check removed | 1 |
| Bot exception decided from the login text alone | 1 |
| Unavailable treated as passed | 3 |
| Request deduplication removed | 2 |
| Authorisation never evaluated | 13 |

The files were restored after each mutation.

## 6. Residual risks

- A passing status on an open pull request is not revoked when a developer is removed. A re-run is required, so operators must re-run checks or require up-to-date branches.
- Team maintainers and organisation owners can grant commit authority. Team administration is now part of the trust base.
- Child-team members are authorised. An organisation that nests teams under the designated team extends authority to those teams.
- Commits made in the GitHub web interface (committer `web-flow`) always fail developer authorisation. This is consistent with existing domain-based identity checks. The same applies to **Update branch** and squash merges written by GitHub, and merge-queue commits. GitHub documents that rebase merges are added without signature verification, so they lose the developers' signatures and are not supported (follow-up review S-1). Developer authorisation therefore belongs on `pull_request` runs and is not compatible with a merge queue.
- Bot-only pull requests (for example unmodified Dependabot updates) fail; an authorised developer must re-commit and sign them.
- The workflow that runs Commit Trust can be edited by the pull request it checks. Only an organisation required workflow (or equivalent central control) removes this; CODEOWNERS review of workflow changes is a weaker second layer.
- Each run costs one App request per distinct account per lookup. Pull requests with more than 149 distinct accounts (Model C with organisation membership, default limits) fail closed unless `max_api_requests` is raised.
- Live validation against a real organisation has **not** been performed for this feature.
