# Fortify — Commit Trust Security Engineering Rules

## Repository and branch discipline

- Inspect `git status`, branch, remote and recent log before changing.
- Do not rewrite history, force-push, amend published commits, or create tags without explicit authorisation.
- Preserve unrelated work; do not overwrite uncommitted changes.
- Use focused commits with clear messages; do not bundle unrelated changes.
- Push only if credentials and repository workflow permit; otherwise leave local commit intact and report.

## GitHub Actions workflow security

- Use `pull_request`, never `pull_request_target`, for fork-triggered workflows. Never run fork-controlled code in a privileged context.
- Never use `workflow_run`, `issue_comment`, `repository_dispatch`, or `schedule` to execute untrusted code with secrets.
- Grant least-privilege permissions (`permissions: contents: read` by default); escalate only with justification.
- Pin third-party Actions to full commit SHAs, never floating tags or branches.
- Do not persist checkout credentials (`persist-credentials: false`).
- Never print, echo, or log tokens, keys, hashes, prefixes, lengths, or environment dumps.
- Register secrets with the redactor before any output; mask with `::add-mask::`.
- Treat App private keys as `${{ secrets.* }}` only, never literals.
- Fail closed on missing credentials, API failures, DNS timeouts, or unknown signature types.

## Fork PR trust boundary

- Validate base repository identity against `GITHUB_REPOSITORY` and expected repository ID.
- Read policy from the trusted base SHA (`base-ref`), never from PR head or working tree, on `pull_request`/`merge_group`/`workflow_run`.
- `policy-source: file` is refused on those events.
- Evaluate the current commit set from the GitHub API, not stale event metadata.
- Require full 40/64-hex SHAs; reject abbreviated or malformed values.
- Never silently trust missing or inconsistent fork metadata.

## Policy and commit trust

- Policy must be loaded from a trusted source: `base-ref`, `ref:<commit>`, or `repo:<owner>/<repo>@<ref>` with immutable ref for enforcement.
- Commit signatures must be verified via GitHub's `verified` flag with matching reason, signature envelope and accepted type per policy.
- Identity (author/committer/signer) must be linked and email-validated; domain control via DNS TXT only when required.
- Organisation membership must use a customer-owned GitHub App; pending invitations are not active membership.
- Missing App credentials or API failures fail closed as `unavailable`/`membership_unavailable`.

## Secrets and credentials

- Never commit, print, or store tokens, private keys, passwords, or credentials.
- Never expose secret lengths, hashes, prefixes, or encoded forms.
- Use `::add-mask::` and the redactor; treat logs as untrusted.
- GitHub prints the Action input block before the Action starts; inputs must not contain literals.

## Testing and evidence

- Every change requires regression coverage where applicable.
- All scenarios must be classified `PASS`/`FAIL`/`NOT_TESTED`/`DEFERRED`; never convert untested to pass.
- Run `npm run check` (or typecheck → lint → test → validate:examples → build → audit:runtime) before completion.
- `dist/` must not drift; CI fails on bundle drift.
- Security claims require supporting evidence (run IDs, commit SHAs, sanitised outputs).
- Do not weaken controls to make tests pass.

## Documentation and evidence

- Update reports and blocker register with evidence references.
- Preserve existing conventions and do not remove prior evidence.
- Distinguish security validation closure from cleanup closure.
- Never declare production readiness or create release tags without explicit authorisation.
- Never modify production DNS or unrelated repositories.

## AWS

- No billable AWS resources without fresh explicit user approval.

## General

- Inspect before changing; prefer narrow targeted edits.
- Do not introduce unrelated dependencies or broad refactoring.
- Keep `AGENTS.md` and `CLAUDE.md` accurate and compact.
- Preserve the user's authority over architecture and product decisions.