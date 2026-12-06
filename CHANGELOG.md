# Changelog

## Unreleased

### Added

- **Developer authorisation** (`developer_authorization`): an independent, mandatory control that limits which people can produce commits that pass Commit Trust. When it is enabled, every evaluated author, committer and signer must be an authorised developer, in addition to passing every other configured check. Two models are available:
  - **Model B, `allowlist`:** explicit GitHub users and verified emails listed in the policy.
  - **Model C, `github_team`:** active membership of one GitHub Team, read through the customer GitHub App. It needs only the existing permission, Organization → Members: read.

  Domain, email and user identity allowlists, email exceptions and organisation membership never satisfy developer authorisation. Configured bot exceptions (GitHub type `Bot`) are skipped. See [docs/DEVELOPER-AUTHORIZATION.md](docs/DEVELOPER-AUTHORIZATION.md).
- New failure-policy keys `unauthorized_developer` and `developer_authorization_unavailable`, both defaulting to `fail`. Neither can be set to `ignore` while the feature is required.
- New check codes:
  - `DEVELOPER_AUTHORIZED`
  - `DEVELOPER_NOT_AUTHORIZED`
  - `NOT_A_TEAM_MEMBER` and `TEAM_MEMBERSHIP_PENDING` (under `authorization.*`)
  - `DEVELOPER_IDENTITY_UNVERIFIED`
  - `DEVELOPER_AUTHORIZATION_UNAVAILABLE`
  - `DEVELOPER_AUTHORIZATION_BOT_EXCEPTION`
- Example policies `examples/policies/developer-allowlist.yml` and `examples/policies/developer-team.yml`.
- `commit-trust policy validate` prints the developer-authorisation mode.

### Changed

- **Security (behaviour change):** merge commits in a pull request are now evaluated. `pull_requests.include_merge_commits` defaults to `true`, and `false` is rejected while any check is enforced. Previously an unsigned merge commit by anyone could carry unverified changes into a pull request that otherwise passed (present since v0.1.0). Merges made with GitHub's **Update branch** button (committer `web-flow`) now fail identity and developer-authorisation checks; update branches locally instead.
- **Security:** `developer_authorization.required: true` now also requires `signatures.required: true` and `identity.verify_committer` or `identity.verify_signer`, because the account GitHub links to an unsigned commit, or to an author email, can be chosen by whoever makes the commit.

- The GitHub App request budget is now sized for the run: every planned membership and team lookup for the distinct accounts in the run, with retry headroom. It never drops below the previous fixed 50 and never exceeds `limits.max_api_requests`. Runs that previously failed closed with "request limit reached" because many different people committed can now complete. Runs over `max_api_requests` still fail closed. Commit details are now fetched before the App token is requested.

### Compatibility

- Schema version stays `1`. The new block is optional and disabled by default. Existing v0.1.0 policies validate unchanged, produce the same checks and reach the same results.

## 0.1.0

- Initial release.
