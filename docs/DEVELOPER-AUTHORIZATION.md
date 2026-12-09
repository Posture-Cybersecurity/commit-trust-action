# Developer Authorisation

*Unreleased: introduced after v0.1.0. Policies that leave this feature disabled behave exactly as they did in v0.1.0.*

An organisation may have 100 employees who all hold a verified `@acme.example` address, while only 40 of them are designated developers. Identity checks answer the question "is this a real Acme employee?" Developer authorisation answers a separate question: "is this person allowed to produce commits that pass Commit Trust?"

## 1. How it combines with other checks

Developer authorisation is an **independent, mandatory check**. It does not add another route to identity approval.

Every configured check must pass for a commit to pass:

| Check | Configured by | Fails when |
|---|---|---|
| Signature | `signatures` | the commit is unsigned or unverified, or uses an unaccepted signature type |
| Identity linked and approved | `identity` | the email is unverified, or its domain, email or user is not approved |
| Domain control | `domain_verification` | the DNS proof is missing |
| Organisation membership | `github_membership` | the account is not an active member |
| **Developer authorisation** | `developer_authorization` | the account is not an authorised developer |

Some settings give an identity **no** developer authorisation. These include:

- `identity.allowed_domains`
- `identity.allowed_emails`
- `identity.allowed_github_users`
- `exceptions.allowed_emails`
- organisation membership

The only "OR" in the policy sits inside the identity `allowed` check, where any one of the identity allowlists approves the identity. It is evaluated separately, and it cannot satisfy developer authorisation.

## 2. Which identity must be authorised

Each identity role the policy evaluates must be authorised separately:

- **author** (`identity.verify_author`, default true): the person credited with writing the change.
- **committer** (`identity.verify_committer`, default true): the person who created the commit object.
- **signer** (`identity.verify_signer`, default true): the GitHub account GitHub linked to the **committer** email. GitHub binds signature verification to the committer email, so this is the account whose key signed the commit.

The account used for each role is the one **GitHub linked** to that role's email. GitHub links a commit email only to an account that has verified it, or to the account's noreply address.

**Only the signature makes that link trustworthy.** Anyone can type an authorised developer's email into `git config`, and GitHub will link the commit to that developer's account. A GitHub-verified signature proves that the committer email belongs to the person who signed. Nothing authenticates the author email. Commit Trust therefore rejects a policy with `developer_authorization.required: true` unless:

- `signatures.required` is true, and
- `identity.verify_committer` or `identity.verify_signer` is true.

All three roles are checked so that no one can launder work through someone else:

- An authorised developer cannot commit, sign and push a change written by an unauthorised author.
- An unauthorised person cannot get an authorised author's name onto their own commit.

If a role is not linked to any GitHub account, the check fails as `DEVELOPER_IDENTITY_UNVERIFIED`.

**Bots and automation.** A bot never stands in for an authorised developer. Bots commit on behalf of whoever drives them (a workflow, a dependency update, an issue comment), so a bot that could satisfy authorisation would let anyone with access to that automation pass.

- **Committer and signer:** a bot account (login ending in `[bot]`) or GitHub's `web-flow` account always fails with `AUTOMATION_NOT_A_DEVELOPER`, even when the bot is listed in `exceptions.allowed_bots`. No team lookup is made for it.
- **Author:** an author listed in `exceptions.allowed_bots` is skipped (`DEVELOPER_AUTHORIZATION_BOT_EXCEPTION`). The author line is not authenticated, so it is never trusted on its own; the committer must still be an authorised developer.
- A bot login cannot be listed in `developer_authorization.allowlist.github_users` (the schema accepts only user logins), and `web-flow` is rejected.

A role counts as an allowed bot only when its login ends in `[bot]`, it is listed in `exceptions.allowed_bots`, and GitHub reports the linked account as type `Bot` (if GitHub omits the type, the `[bot]` suffix alone decides). User accounts cannot contain `[` in their login, so a human cannot claim a bot exception.

**Approved automation** therefore needs an authorised developer to take responsibility for the change: check out the bot's branch, commit (for example `git commit --amend --no-edit -S`, or `git rebase --exec 'git commit --amend --no-edit -S' <base>`), and push. The bot stays the author; the authorised developer is the signed committer. Bot-only pull requests, such as unmodified Dependabot or Renovate pull requests, fail developer authorisation.

## 3. Model B: explicit developer allowlist

```yaml
developer_authorization:
  required: true
  model: allowlist
  allowlist:
    github_users: [alice-acme, bob-acme]
    emails: [carol@acme.example]
```

A role is authorised when either of these is true:

- **GitHub user:** its GitHub-linked login is in `github_users`. Matching is case-insensitive, because GitHub logins are.
- **Email:** its email is in `emails` **and** GitHub linked that email to an account, which GitHub does only for a verified address. Matching is case-insensitive and exact, with no wildcards or domain matching.

Entries are validated when the policy is loaded:

- A malformed email, an invalid login or an unknown key is a configuration error (`CONFIG_INVALID`).
- An empty allowlist is rejected, because it would authorise nobody.

Model B needs no GitHub App. Adding or removing a developer means changing the policy file on the protected base branch, so every change is reviewed.

## 4. Model C: GitHub Team (recommended)

```yaml
github_membership:            # optional, cumulative
  required: true
  organization: acme
developer_authorization:
  required: true
  model: github_team
  github_team:
    organization: acme
    team: commit-trusted-developers
```

You manage membership in GitHub (**Organisation → Teams**), and the policy file never changes.

### How the check works

For each run, Commit Trust makes these calls with the customer GitHub App's installation token:

1. `GET /orgs/{org}/teams/{team_slug}`, **once**. This confirms the team exists, is visible to the App and belongs to the configured organisation:
   - GitHub's reported `organization.login` must match the configured organisation (case-insensitive).
   - `slug` must equal the configured slug exactly.
   - Anything else is treated as unavailable.
2. `GET /orgs/{org}/teams/{team_slug}/memberships/{username}`, **once per distinct login**. Only a `200` response with `state: active` authorises. Other outcomes:

   | Response | Result |
   |---|---|
   | `404` | Not a team member (the team was already confirmed in step 1). |
   | `state: pending` | Not authorised. |
   | Any other state | Unavailable. |

### Fail-closed behaviour

None of the following counts as membership. Each is reported as `DEVELOPER_AUTHORIZATION_UNAVAILABLE`, which is a required failure:

- missing App credentials
- App authentication failure
- `403` (missing permission)
- the team is not found
- a team belonging to another organisation
- `429` or a rate-limited `403`, including GitHub's secondary rate limit (a `403` with `retry-after` or a "secondary rate limit" message). These are reported as a rate limit, not as a missing permission; re-run the job later.
- `5xx` responses
- timeouts
- malformed responses
- an exhausted request budget

Retries for `429` and `5xx` are bounded by `limits.retries`. A `retry-after` header is honoured, up to 30 seconds.

### Nested teams

GitHub's membership endpoint includes members of child teams in its answer: "Team members will include the members of child teams". Commit Trust accepts that answer, so **members of child teams are authorised**. If you do not want that, use a team with no child teams. Secret teams cannot have child teams.

### Caching and revocation

- **Within a run:** lookups are cached in memory, keyed by lowercase login. Two commits by the same developer cost one API call.
- **Across runs:** nothing is persisted. Removing someone from the team takes effect at the next run or re-run.

A pull request that already shows a passing check keeps it until the workflow runs again. See [section 7](#7-revocation-and-stale-passing-checks) for how to make sure a stale passing check cannot be used to merge.

### Request budget and operating limits

Commit Trust makes two kinds of GitHub API request, on two separate budgets.

| Client | Requests per run | Budget |
|---|---|---|
| Workflow token (`github-token`) | 1 policy read + 2 pull request reads + `ceil(N / 100)` commit-list pages + `N` commit reads | `limits.max_api_requests` (default 300) |
| GitHub App (`github-app-*`) | 1 token exchange (separate, fixed allowance) + 1 team resolution + per distinct account: 1 team-membership lookup, and 1 organisation-membership lookup when `github_membership.required` (+1 per `github_membership.teams` entry) | see below |

`N` is the number of commits. Lookups depend on the number of **distinct accounts** (`A`), not on commits. Each account is looked up once per run, whichever roles and commits it appears in. The signer is the committer's account, so each commit adds at most two accounts.

The App budget is sized for the run: every planned lookup, with room for each to be retried `limits.retries` times. It is never below 50 (the v0.1.0 fixed budget) and never above `limits.max_api_requests`. The two budgets are separate, so one run can make up to about twice `limits.max_api_requests` requests in total (plus the App token exchange). A run that needs more fails closed with `DEVELOPER_AUTHORIZATION_UNAVAILABLE` ("request limit reached"); it is never reported as a pass.

Exact counts with Model C and organisation membership both required, measured by the end-to-end tests in `tests/security/developer-authorization.test.ts`. The App column excludes the token exchange.

| Commits | Workflow-token requests | App requests: one developer | App requests: a different developer on every commit | Result at default limits |
|---|---|---|---|---|
| 1 | 5 | 3 | 3 | passes |
| 10 | 14 | 3 | 21 | passes |
| 25 | 29 | 3 | 51 | passes (v0.1.0's fixed budget of 50 would have failed closed) |
| 40 | 44 | 3 | 81 | passes |
| 100 | 104 | 3 | 201 | passes |
| 100, with a distinct author **and** committer on every commit (200 accounts) | 104 | 3 | 401 needed | fails closed at 300 |

Supported operating limits at the default `max_api_requests: 300`. These limits assume **no request is retried**. Retries count against the same budget, and the budget includes retry headroom (`1 + retries`) only while that fits under `max_api_requests`. With the default `retries: 2`, Model C with organisation membership keeps full retry headroom up to about **49 distinct accounts**. Above that, a single 429 or 5xx response can exhaust the budget. The run then fails closed; it never passes.

- **Model C with organisation membership:** up to **149 distinct accounts** per run with no retries (`2A + 1 ≤ 300`).
- **Model C alone:** up to **299 distinct accounts** per run with no retries (`A + 1 ≤ 300`).
- **Commits:** at most `limits.max_commits` (default 100). GitHub's pull request commits API returns at most 250, and Commit Trust refuses larger pull requests.

Raise `limits.max_api_requests` (or the `max-api-requests` input) if your pull requests regularly involve more people. App lookups count against the App installation's GitHub rate limit, not the workflow token's.

**Why each account is looked up individually.** GitHub's *List team members* endpoint could return the whole team in `ceil(members / 100)` requests. GitHub documents that it includes child-team members, but does not say whether it excludes members whose team invitation is still pending. Only the per-account endpoint reports `state: active` explicitly. Commit Trust therefore keeps one authoritative lookup per account, deduplicated across roles and commits, rather than infer membership from a list. For the same reason, organisation membership is not inferred from team membership.

### GitHub App permissions for Model C

| Setting | Value |
|---|---|
| Organization permissions → **Members** | **Read-only** |
| Repository permissions | none |
| Webhook | off |
| Installed on | the organisation that owns the team |

Source: GitHub's "Permissions required for GitHub Apps" page lists all three endpoints Commit Trust uses under *Organization permissions for "Members"* at **read**:

- `GET /orgs/{org}/teams/{team_slug}`
- `GET /orgs/{org}/teams/{team_slug}/memberships/{username}`
- `GET /orgs/{org}/memberships/{username}`

This is the same permission as the existing organisation membership check. An App already set up for `github_membership` needs no changes. Supply the App credentials through the existing `github-app-id`, `github-app-installation-id` and `github-app-private-key` inputs from `${{ secrets.* }}`.

### Organisation safety

- **Pinned organisation:** the organisation is set explicitly in the policy and used in every request path. Commit Trust never infers it from the pull request or the repository.
- **No match from another organisation:** a team with the same slug in another organisation can never match. The request path names the configured organisation, and the response's `organization.login` is checked against it.
- **Consistency:** if `github_membership.organization` is also set, it must equal `github_team.organization` (case-insensitive), or the policy is rejected.

## 5. Check codes

| Code | Status | Meaning |
|---|---|---|
| `DEVELOPER_AUTHORIZED` | passed | The role's account is listed (Model B), or is an active team member (Model C). |
| `DEVELOPER_NOT_AUTHORIZED` | failed | Model B: the account and email are not on the allowlist. |
| `NOT_A_TEAM_MEMBER` | failed | Model C: the account is not on the team, or was removed. |
| `TEAM_MEMBERSHIP_PENDING` | failed | Model C: the team invitation was not accepted. |
| `DEVELOPER_IDENTITY_UNVERIFIED` | failed | GitHub did not link the role to an account. |
| `AUTOMATION_NOT_A_DEVELOPER` | failed | The committer or signer is a bot or GitHub's `web-flow` account. |
| `DEVELOPER_AUTHORIZATION_UNAVAILABLE` | unavailable (required failure) | Model C: membership could not be established. |
| `DEVELOPER_AUTHORIZATION_BOT_EXCEPTION` | skipped | The author is a configured, genuine bot account. Only the author role can be skipped. |

Check ids are `authorization.author`, `authorization.committer` and `authorization.signer`. Each check runs under a different engine:

- **Model B:** the `identity` engine.
- **Model C:** the `membership` engine, because it needs the App client. With `engines: signature,identity`, the run is `partial` and fails in enforce mode.

Failure actions:

While `developer_authorization.required` is true, these failure actions must be `fail` (the default). The policy is rejected with `CONFIG_INVALID` before any commit is evaluated, and the error names the setting, if any of them is `warn` or `ignore`:

| Setting | Why it must be `fail` |
|---|---|
| `unauthorized_developer` | Otherwise an unauthorised developer passes. |
| `developer_authorization_unavailable` | Otherwise a developer whose authorisation could not be checked passes. |
| `unsigned_commit`, `invalid_signature`, `unverified_email`, `verification_unavailable` | Otherwise a commit without a GitHub-verified signature can use an authorised developer's email and pass as that developer. |

For a staged rollout, use `policy.enforcement: audit`. Violations are then reported as `failed` and the job exits successfully, with an audit-mode warning.

Policies without developer authorisation may still use `warn`, and `ignore` where the policy allows it. A run that passes only because a check was set to `warn` or `ignore` is labelled **PASSED, NOT FULLY ENFORCED** in the job summary, with a `::warning::` annotation, a `Not enforced` report warning, `summary.notEnforcedChecks` in the JSON report, and "not enforced" in the commit status description.

## 6. Deploying for 100 employees and 40 authorised developers

**Starting point:** every employee has `@acme.example` verified on their GitHub account. The organisation already runs Commit Trust with signatures and `allowed_domains: [acme.example]`.

1. **Create the team.** Go to **Organisation → Teams → New team**:
   - Name: `commit-trusted-developers`.
   - Visibility: **Visible**.
   - Parent team: none.

   The slug is the last segment of the team URL, `https://github.com/orgs/acme/teams/commit-trusted-developers`. Keep this team free of child teams unless you intend those members to be authorised.
2. **Add the 40 developers** with **Add a member**. Each must be an active organisation member; a pending invitation does not count. Limit team maintainers to the people who are allowed to grant commit authority. Team membership is now a security control.
3. **Set up the GitHub App.** If an App already exists for organisation membership, nothing changes; go to step 4. Otherwise, as an organisation owner:
   1. Go to **Organisation → Settings → Developer settings → GitHub Apps → New GitHub App**. Give it a name (for example `acme-commit-trust`) and any homepage URL.
   2. Under **Webhook**, clear **Active**.
   3. Under **Permissions → Organization permissions**, set **Members** to **Read-only**. Leave every repository and account permission at **No access**.
   4. Under **Where can this GitHub App be installed?**, choose **Only on this account**, then **Create GitHub App**.
   5. Note the **App ID**. Under **Private keys**, choose **Generate a private key**; a `.pem` file downloads.
   6. Choose **Install App** and install it on `acme`. The installation ID is the number at the end of the installation's settings URL (`.../settings/installations/<id>`).
   7. In the organisation's or repository's **Secrets and variables → Actions**, create the secrets `COMMIT_TRUST_APP_ID`, `COMMIT_TRUST_INSTALLATION_ID` and `COMMIT_TRUST_APP_PRIVATE_KEY` (the full contents of the `.pem` file). Then delete the downloaded `.pem` file.

   The App can read organisation and team membership and nothing else. It cannot read code or write anything.
4. **Update the policy** on the protected default branch (see [`examples/policies/developer-team.yml`](../examples/policies/developer-team.yml)). Start with `policy.enforcement: audit`. `warn` is not accepted for developer authorisation (see [section 5](#5-check-codes)).
5. **Pass the App inputs** in the workflow, and pin the Action to a full commit SHA that contains this feature:

   ```yaml
   on:
     pull_request:
   permissions:
     contents: read
     pull-requests: read
   jobs:
     commit-trust:
       runs-on: ubuntu-latest
       steps:
         - uses: <owner>/commit-trust-action@<full-commit-sha>
           with:
             github-token: ${{ secrets.GITHUB_TOKEN }}
             github-app-id: ${{ secrets.COMMIT_TRUST_APP_ID }}
             github-app-installation-id: ${{ secrets.COMMIT_TRUST_INSTALLATION_ID }}
             github-app-private-key: ${{ secrets.COMMIT_TRUST_APP_PRIVATE_KEY }}
   ```

   Pull requests from forks do not receive these secrets, so team authorisation is unavailable for them and they fail closed.
6. **Verify** with three pull requests, recording each run URL:
   - From a developer on the team: expect `DEVELOPER_AUTHORIZED`.
   - From an employee not on the team: expect `NOT_A_TEAM_MEMBER`.
   - From a team member's unsigned commit: expect `UNSIGNED_COMMIT`, which shows authorisation does not override signatures.
7. **Enforce.** Set `enforcement: enforce`, and make Commit Trust a merge requirement that contributors cannot edit. Read [Protecting the enforcement workflow](#protecting-the-enforcement-workflow) first: a status check from a workflow file that the pull request itself can change is not a trusted boundary. Also turn on **Require branches to be up to date before merging** (see [section 7](#7-revocation-and-stale-passing-checks)).

### Protecting the enforcement workflow

For `pull_request` events, GitHub runs the workflow file as it exists in the pull request. Anyone who can open a pull request, including from a fork, can change that file: delete the Commit Trust step, set the Action's `enforcement` input to `false` (which turns the run into an audit that exits successfully), or replace the job with one that always succeeds. The job then reports success under the same name. Commit Trust reads its **policy** from the protected base branch, but it cannot protect the **workflow** that runs it. A workflow that the pull request can modify must not be the only enforcement boundary.

The GitHub controls below are not equivalent. Choose them in this order.

| Control | What it protects | What it does not protect |
|---|---|---|
| **Required workflow** (an organisation ruleset with **Require workflows to pass before merging**) | The workflow file lives in a separate repository and runs at a ref the organisation chooses. A pull request in the target repository cannot change or remove it. **This is the recommended enforcement boundary.** | It is configured by organisation owners and depends on your GitHub plan; check GitHub's documentation for availability. Validate it on a test repository first, including how it receives the App secrets. |
| **Branch protection or ruleset: Require status checks to pass** | Blocks merging while the named check is failing or missing. | It matches the check by name. A pull request that edits the workflow file can produce a passing check with the same name. Restricting the check to the GitHub Actions source does not help, because the modified workflow also runs on GitHub Actions. Required alone, it is not a trusted boundary. |
| **CODEOWNERS with Require review from Code Owners**, covering `.github/workflows/` and `.github/commit-trust.yml` | A designated owner must approve any pull request that changes the workflow or the policy. | The modified workflow still runs and can report success; protection depends on the reviewer noticing the change. It does not stop a pull request from merging on a green check if the owner approves by mistake, and it only covers paths listed in CODEOWNERS. It is a useful second layer, **not** a substitute for a required workflow. |
| **Workflow permissions and token restrictions** (`permissions: contents: read`, read-only default `GITHUB_TOKEN`, fork pull request approval) | Limit what a workflow run can write. By default, `pull_request` runs from forks receive a read-only token and no secrets, so Model C fails closed for them. Private and internal repositories can be configured to send write tokens and secrets to fork pull request workflows; keep that setting off. | A same-repository contributor who edits the workflow can request broader permissions in the file. None of these settings stop the check from being removed or replaced. |

Recommended configuration for a repository that enforces developer authorisation:

1. Run Commit Trust as a **required workflow** from a repository that only security owners can change, pinned to a full commit SHA of this Action.
2. Add **CODEOWNERS** review for `.github/workflows/` and the policy file as a second layer.
3. Keep the default `GITHUB_TOKEN` read-only and require approval for workflows from fork pull requests.
4. If you cannot use required workflows, treat Commit Trust as a reporting control: a required status check from a workflow in the same repository is only as strong as the review of workflow changes.

Commit Trust does not change any of these settings.

**Day-to-day administration (no policy change):**

- **Add a developer:** Teams → `commit-trusted-developers` → Add a member. Their next pull request run passes authorisation.
- **Remove a developer:** remove them from the team, then re-run Commit Trust on open pull requests (see [section 7](#7-revocation-and-stale-passing-checks)). Removing them from the organisation also removes their team membership.
- **Audit:** the team's member list is the authoritative roster. GitHub's organisation audit log records `team.add_member` and `team.remove_member` events.

The same organisation using Model B would list 40 logins under `developer_authorization.allowlist.github_users`. Each addition or removal would then be a reviewed policy change.

## 7. Revocation and stale passing checks

**What is guaranteed.** Every run reads team membership (Model C), or the allowlist on the protected base branch (Model B), afresh. Nothing is cached between runs. A developer removed from the team fails with `NOT_A_TEAM_MEMBER` on the **next run** of any pull request, including a re-run of one that passed before. The end-to-end test `a developer removed from the team fails on the next run of the same pull request` covers this.

**What is not automatic.** Removing someone from a team does not start a workflow. A pull request that passed before the removal keeps its passing check on that head commit, and a ruleset that requires the check accepts it. The check records the state at the time of the run.

How the ruleset settings interact with this:

| Setting | Effect on a stale passing check |
|---|---|
| **Require status checks to pass** | Blocks merging while the check is failing or missing. It does **not** re-evaluate a check that already passed. |
| **Require branches to be up to date before merging** | If the base branch has moved, the pull request must be updated before merging. The update creates a new head commit, which triggers a new run against current team membership. If the base branch has not moved, the old passing check is still accepted. |
| New commits pushed to the pull request | Trigger a new run (`pull_request` `synchronize`), which re-evaluates every commit. |

**When you remove a developer:**

1. Remove the account from the team, or from the allowlist through a reviewed policy change.
2. Re-run the Commit Trust workflow on every open pull request that contains commits by that account. If you are unsure which are affected, re-run it on all open pull requests that target protected branches. With the GitHub CLI:

   ```text
   gh pr list --state open --json number,headRefName
   gh run list --workflow <commit-trust-workflow-file> --branch <headRefName> --limit 1 --json databaseId
   gh run rerun <databaseId>
   ```

3. Confirm that each re-run failed with `NOT_A_TEAM_MEMBER` for the removed account.

Until step 2 is done, anyone with merge rights can merge a pull request that passed earlier. On busy repositories, **Require branches to be up to date before merging** narrows that window. A merge queue does not help with developer authorisation: GitHub creates the queued merge commits, so a `merge_group` run fails them (see [Known limitations](#8-known-limitations)).

## 8. Known limitations

- **Passing checks are not revoked automatically.** A check stays green until a re-run, as described in section 7.
- **Commits made in the GitHub web interface** (edits, accepted suggestions, revert buttons) have the committer `GitHub <noreply@github.com>` (account `web-flow`). These commits fail developer authorisation with `AUTOMATION_NOT_A_DEVELOPER`, and `web-flow` cannot be allowlisted. They already fail domain-based identity checks. Make commits locally.
- **Merge commits are evaluated.** Every commit in the pull request is checked, including merge commits, because a merge commit can carry arbitrary changes. `pull_requests.include_merge_commits: false` is rejected in enforce mode (policy `enforcement: enforce` or the Action's `enforcement: true` input) and whenever an engine is required; it is allowed only in audit runs. A merge made with GitHub's **Update branch** button has the committer `web-flow`, so it fails developer authorisation like other web-interface commits. Update branches locally (merge or rebase, then sign and push).
- **GitHub merge methods.** Commit Trust authorises the commits in a pull request before it is merged. Commits that GitHub itself creates have the committer `web-flow` and fail developer authorisation:
  - **Update branch** button: the merge commit added to the pull request fails. Update branches locally.
  - **Squash and merge:** the commit GitHub writes to the base branch is committed by `web-flow`. A Commit Trust run on `push` to the default branch with developer authorisation required fails for it. Run developer authorisation on `pull_request` only, not on pushes to the protected branch.
  - **Rebase and merge:** GitHub's documentation says this method always rewrites the committer information and creates new commits, and that GitHub adds them **without signature verification**. The developers' signatures therefore do not reach the base branch, and these commits would fail Commit Trust's signature checks on a `push` run. Not supported; use **Create a merge commit**, which keeps the original signed commits. (Who GitHub records as the committer has not been validated live.)
  - **Merge queue** (`merge_group`): the merge commits GitHub creates for the queue fail. Developer authorisation is not compatible with a merge queue.
  - **Create a merge commit:** the merge commit is created after the check has passed and is not evaluated at pull-request time; a later `push` run would fail it for the same reason.
- **Bot-only pull requests fail.** See [Bots and automation](#2-which-identity-must-be-authorised). An authorised developer must re-commit and sign a bot's changes.
- **Request budget.** See [Request budget and operating limits](#request-budget-and-operating-limits). A run over the limit fails closed.
- **No direct-members-only mode.** Child-team members always count. GitHub's newer `inherited` flag on *List team members* is not used, so that Commit Trust stays on API version `2022-11-28`.
- **One team per policy.** You cannot list several teams or combine teams with OR. Use a parent team, or the existing `github_membership.teams` list, which requires the account to be in **every** listed team.
- **Authorisation reads account state at run time.** It checks the account's current team membership, not its membership when the commit was made.
- **Model B depends on GitHub's email links.** Email matching relies on GitHub linking the commit email to an account. Commit Trust does not query a user's email list.
