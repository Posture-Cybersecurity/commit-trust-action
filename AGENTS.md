# AGENTS.md

## Commands

- Full local gate: `npm run check` (typecheck → lint → test → validate:examples → build → audit:runtime).
- CI runs typecheck, lint, `npm test`, `npm run test:cli`, validate:examples, build, bundle drift check, audit.
- Tests: `npm test` (all), `npm run test:unit`, `npm run test:security`, `npm run test:cli`.
- Single file: `npm test -- tests/security` or `node --import tsx --test tests/unit/commits.test.ts`.
- Single test name: `node --import tsx --test tests/security/*.test.ts --test-name-pattern "Scenario R"`.
- Build: `npm run build` (typecheck + esbuild bundle + bundle verification). `dist/` is committed and must not drift.
- Install: `npm ci --ignore-scripts`. Node >=24 required. CI disables lifecycle scripts.

## Structure

- `src/` — TypeScript source. Entry points: `src/action/run.ts` (Action), `src/cli/index.ts` (CLI).
- `dist/index.js`, `dist/cli.js` — committed runtime artifacts; rebuilt by `npm run build`.
- `scripts/` — build/validate scripts.
- `tests/helpers/harness.ts` — runs `runAction` with injected fetch/DNS/stdout; tests run in parallel safely.
- `tests/security/scenarios.test.ts` — security scenario matrix keyed to IDs A–T.
- `examples/policies/` — example policies validated by `validate:examples`.

## Key conventions

- Policy is never trusted from a PR head or working tree on `pull_request`/`merge_group`/`workflow_run`. `policy-source: file` is refused there; default is `base-ref` (read from trusted base SHA).
- `commit-shas` input is rejected for event-derived runs; only `workflow_dispatch`/`schedule`/`repository_dispatch` may supply it.
- All failures fail closed; missing credentials, API/DNS errors, unknown signature types never report success.
- `dist/` drift fails CI (`git diff --exit-code -- dist`).
- No floating tags/branches for consumers; pin to full commit SHA.
- Git identity for this repo's commits: `emanet1 <enamejewaemmanuel4719@gmail.com>`.

## Gotchas

- `npm audit --omit=dev` is the runtime audit; dev deps are not audited.
- YAML parser debug env vars are removed before parsing; duplicate keys rejected.
- Report writes and paths reject links/traversal outside workspace.
- Bundle manifest (`dist/bundle-manifest.json`) records source-input hashes; verification fails on stale/modified bundles.
- Tests use a deterministic REST mock; no network or GitHub credentials needed.