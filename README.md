# Commit Trust

Commit Trust is a GitHub Action and CLI that evaluates commit trust with a policy you control. It verifies:

- the commit signature and GitHub's signature verification result;
- the author, committer and signer identity, including optional domain control;
- GitHub organisation and team membership through a customer-owned GitHub App;
- optional developer authorisation, which limits passing commits to designated developers through an explicit allowlist or a GitHub Team;
- coverage and integrity of the commit set for the triggering event.

It never contacts a POSTURE-hosted service. API traffic goes to GitHub and DNS lookups go to the runner's resolver.

## Install

Pin the Action to a full commit SHA. Do not use a floating branch or tag.

```yaml
name: commit-trust
on:
  pull_request:

permissions:
  contents: read

jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full-commit-sha>
        with:
          fetch-depth: 0
      - uses: Posture-Cybersecurity/commit-trust-action@<full-commit-sha>
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

The policy defaults to `.github/commit-trust.yml`. A minimal policy is:

```yaml
version: 1
```

Start in `audit` mode. Use `policy.enforcement: enforce` only after the policy has been reviewed and tested. The full schema is in [`schema/commit-trust.schema.json`](schema/commit-trust.schema.json); examples are in [`examples/policies`](examples/policies).

## Developer authorisation

Identity checks establish that a commit comes from a real, approved identity (for example a verified `@acme.example` address). Developer authorisation is a separate, mandatory check: only designated developers can produce commits that pass. A domain, email or user allowlist never satisfies it.

```yaml
developer_authorization:
  required: true
  model: github_team            # or: allowlist
  github_team:
    organization: acme
    team: commit-trusted-developers
```

- **`github_team` (recommended):** the author, committer and signer must each be active members of the team. Administrators manage the roster in GitHub without editing the policy. The GitHub App needs only Organization → Members: read.
- **`allowlist`:** explicit `github_users` and verified `emails` listed in the policy.

Missing credentials, missing permissions and API failures fail closed. Signatures are required, the signature and authorisation failure actions must be `fail`, and a bot never satisfies authorisation: the signed committer must be an authorised human.

On `pull_request`, the workflow that runs Commit Trust comes from the pull request itself, so enforce it through an organisation required workflow rather than a same-repository status check alone (see [Protecting the enforcement workflow](docs/DEVELOPER-AUTHORIZATION.md#protecting-the-enforcement-workflow)).

See [`docs/DEVELOPER-AUTHORIZATION.md`](docs/DEVELOPER-AUTHORIZATION.md) for the full semantics, the GitHub App setup and a worked deployment for 100 employees with 40 developers.

## Policy trust boundary

`policy-source` decides which text is authoritative:

| Value | Meaning |
|---|---|
| `base-ref` | Default. Pull requests read the policy from the trusted base branch. |
| `file` | Read the policy from the checked-out working tree. Refused on `pull_request`, `merge_group` and `workflow_run`. |
| `ref:<ref>` | Read from a specific branch, tag or commit. Use an immutable commit for enforcement. |
| `repo:<owner>/<repo>@<ref>` | Read from another repository at a specific ref. |

A pull request must not be able to replace the policy that governs it. Keep the policy on a protected branch and review changes to it as security-control changes. `commit-shas` is accepted only for `workflow_dispatch`, `schedule` and `repository_dispatch`; event-derived runs reject it so explicit input cannot omit commits.

The Action records the policy path, source, resolved SHA where available, and a SHA-256 digest of the exact bytes it enforced.

## Important inputs

| Input | Purpose |
|---|---|
| `policy-file` | Repository-relative policy path. Default `.github/commit-trust.yml`. |
| `policy-source` | `base-ref` (default), `file`, `ref:<ref>`, or `repo:<owner>/<repo>@<ref>`. |
| `enforcement` | `true` for enforce mode, `false` for audit. Defaults to the policy value. |
| `github-token` | Token used for commit, policy and status API reads. |
| `github-app-id`, `github-app-installation-id`, `github-app-private-key` | Customer-owned App credentials for organisation membership and `github_team` developer authorisation. |
| `engines` | Comma-separated subset of `signature,identity,domain,membership`. |
| `commit-shas` | Optional full 40/64-hex SHAs for manual event runs only. |
| `max-commits`, `max-api-requests`, `api-timeout`, `dns-timeout`, `overall-timeout`, `retries` | Resource limits and timeouts. |
| `report-format`, `report-path` | `json` or `sarif`, written under the workspace. |
| `post-status`, `status-context` | Optional commit status publication. |
| `debug` | Redacted diagnostic logging. |

See [`action.yml`](action.yml) for descriptions and outputs.

## Security properties and limits

- GitHub's `verified` flag is not accepted on its own. The reason must agree, the signature envelope must be present, and the signature type must be accepted by policy.
- Missing credentials, API failures, DNS timeouts and unknown signature types fail closed by default. They are never reported as success.
- A DNS TXT challenge is public proof of control at lookup time. It is not a secret and does not prove employment or permanent ownership.
- Membership checks use a GitHub App owned by the customer. Pass `github-app-private-key` only through `${{ secrets.* }}`. GitHub prints the Action input block before the Action process starts, so a literal or generated input can appear in the runner log even though the Action later registers it with its redactor.
- A policy that requires organisation membership must evaluate at least one identity role. The policy validator rejects a configuration where membership is required but no author, committer or signer is checked, and a run with no linked account to check fails closed as `membership_unavailable`.
- Policy YAML is parsed with duplicate-key rejection, merge keys disabled, bounded aliases, bounded nesting and bounded error output. YAML parser debug environment variables are removed before parsing.
- Paths and report writes reject links and traversal outside the workspace.
- Workflow command data is escaped before logging.

Report vulnerabilities through a private GitHub security advisory for this repository. Do not include credentials, App private keys or policy challenge secrets in an issue.

## CLI

```sh
node dist/cli.js domain setup acme.example
node dist/cli.js domain verify acme.example --policy .github/commit-trust.yml
node dist/cli.js policy validate .github/commit-trust.yml
```

The CLI uses the same verification library as the Action and never contacts a POSTURE-hosted service.

## Build and release

The Action runs `dist/index.js` on the Node 24 Actions runtime. `dist/` is a committed artifact.

```sh
npm ci --ignore-scripts
npm run check
```

`npm run check` runs typecheck, lint, all tests, example-policy validation, the build, bundle verification and a runtime dependency audit. The build writes `dist/bundle-manifest.json`, which records the SHA-256 of each bundle file and a hash of every source input. Verification fails if the bundle is stale, modified, missing, or built for the wrong runtime.

CI rebuilds from the lockfile and fails if `dist/` drifts. A release must be created from the reviewed commit after that check passes; do not build a release from an unreviewed working tree. Consumers should pin the resulting commit SHA.

Node 24 or newer is required for development. Install lifecycle scripts are disabled in CI; `npm ci --ignore-scripts` plus the locked optional esbuild package is sufficient to build and test.

## License

Apache-2.0. Bundled third-party notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
