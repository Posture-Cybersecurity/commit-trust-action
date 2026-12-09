# Changelog

## 0.2.0 — 2026-12-09

### Added

- **Developer authorisation** (`developer_authorization`): an independent, mandatory control that limits which people can produce commits that pass Commit Trust. When it is enabled, every evaluated author, committer and signer must be an authorised developer, in addition to passing every other configured check. Two models are available:
  - **Model B, `allowlist`:** explicit GitHub users and verified emails listed in the policy.
  - **Model C, `github_team`:** active membership of one GitHub Team, read through the customer GitHub App. It needs only the existing permission, Organization → Members: read.

  Domain, email and user identity allowlists, email exceptions and organisation membership never satisfy developer authorisation. A bot never satisfies it: the signature-bound committer must be an authorised human, and a configured bot exception only skips the author role. See [docs/DEVELOPER-AUTHORIZATION.md](docs/DEVELOPER-AUTHORIZATION.md).
- New failure-policy keys `unauthorized_developer` and `developer_authorization_unavailable`, both defaulting to `fail`. While the feature is required, they and the four signature failure actions must be `fail`.
- New check codes:
  - `DEVELOPER_AUTHORIZED`
  - `DEVELOPER_NOT_AUTHORIZED`
  - `NOT_A_TEAM_MEMBER` and `TEAM_MEMBERSHIP_PENDING` (under `authorization.*`)
  - `DEVELOPER_IDENTITY_UNVERIFIED`
  - `DEVELOPER_AUTHORIZATION_UNAVAILABLE`
  - `DEVELOPER_AUTHORIZATION_BOT_EXCEPTION`
  - `AUTOMATION_NOT_A_DEVELOPER`
- Report field `summary.notEnforcedChecks`, and the "PASSED, NOT FULLY ENFORCED" label for runs that passed only because a check was set to `warn` or `ignore`.
- Example policies `examples/policies/developer-allowlist.yml` and `examples/policies/developer-team.yml`.
- `commit-trust policy validate` prints the developer-authorisation mode.

### Changed

- **Security (behaviour change):** merge commits in a pull request are now evaluated. `pull_requests.include_merge_commits` defaults to `true`, and `false` is rejected in enforce mode (including when the Action's `enforcement: true` input turns an audit policy into an enforcing run) and whenever an engine is required. Previously an unsigned merge commit by anyone could carry unverified changes into a pull request that otherwise passed (present since v0.1.0). Merges made with GitHub's **Update branch** button (committer `web-flow`) now fail identity and developer-authorisation checks; update branches locally instead.
- **Security:** `developer_authorization.required: true` now also requires `signatures.required: true` and `identity.verify_committer` or `identity.verify_signer`, because the account GitHub links to an unsigned commit, or to an author email, can be chosen by whoever makes the commit.
- **Security:** while `developer_authorization.required` is true, `unsigned_commit`, `invalid_signature`, `unverified_email`, `verification_unavailable`, `unauthorized_developer` and `developer_authorization_unavailable` must be `fail`. `warn` on a signature action let an unsigned commit pass as an authorised developer. Use `policy.enforcement: audit` for a staged rollout.
- **Security:** a bot or GitHub's `web-flow` account never satisfies developer authorisation as committer or signer (`AUTOMATION_NOT_A_DEVELOPER`), even when listed in `exceptions.allowed_bots`. Bot-only commits now fail; an authorised developer must re-commit and sign a bot's change. `web-flow` cannot be added to the developer allowlist.
- A passing run that relied on a `warn` or `ignore` failure action now uses a `::warning::` annotation instead of `::notice::`, is labelled "PASSED, NOT FULLY ENFORCED" in the job summary, and says "not enforced" in the commit status description.
- GitHub's secondary rate limit (a `403` with `retry-after` or a "rate limit" message) is reported as a rate limit instead of a permissions error: the error code is now `API_UNAVAILABLE` instead of `API_FORBIDDEN`. It still fails closed.
- Documentation: [Protecting the enforcement workflow](docs/DEVELOPER-AUTHORIZATION.md#protecting-the-enforcement-workflow) and the GitHub merge-method limitations of developer authorisation.
- The GitHub App request budget is now sized for the run: every planned membership and team lookup for the distinct accounts in the run, with retry headroom. It never drops below the previous fixed 50 and never exceeds `limits.max_api_requests`. Runs that previously failed closed with "request limit reached" because many different people committed can now complete. Runs over `max_api_requests` still fail closed. Commit details are now fetched before the App token is requested.

### Compatibility

- Schema version stays `1`. The developer-authorisation block is optional and disabled by default.
- Existing v0.1.0 policies validate and produce the same checks, with two deliberate security exceptions: merge commits are now evaluated, and an explicit `pull_requests.include_merge_commits: false` is rejected outside audit mode.
- Reporting is additive: `summary.notEnforcedChecks` is a new field, and passes that relied on `warn` or `ignore` are labelled as not fully enforced.

## 0.1.0

- Initial release.
