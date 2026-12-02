import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { generateKeyPairSync } from 'node:crypto';
import { stringify } from 'yaml';
import { runAction, type RunDependencies } from '../../src/action/run.js';
import type { RunReport } from '../../src/report/report.js';
import type { GithubCommitDetail } from '../../src/github/commits.js';
import type { DnsResolver } from '../../src/domain/dns.js';
import { createFetchMock, memoryResolver, type MockRoute } from './factories.js';
import type { JsonValue } from '../../src/lib/json.js';

export const BASE_SHA = 'b'.repeat(40);
export const HEAD_SHA = 'a'.repeat(40);
export const GITHUB_TOKEN = ['ghp', 'thisIsASecretTokenValue1234567890'].join('_');
export const APP_PRIVATE_KEY = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey
  .export({ type: 'pkcs1', format: 'pem' })
  .toString();

export const REPO_ID = 1001;
export const BASE_REPO = { full_name: 'acme/widgets', id: REPO_ID, url: 'https://api.github.test/repos/acme/widgets' };
export const FORK_REPO = { full_name: 'mallory/widgets', id: 2002, fork: true };

export function prEventPayload(headSha: string, baseRepo: unknown = BASE_REPO, number = 7): JsonValue {
  return { pull_request: { number, base: { sha: BASE_SHA, repo: baseRepo }, head: { sha: headSha, repo: FORK_REPO } } } as JsonValue;
}

/** GET /repos/acme/widgets/pulls/{n} response; override any field per test. */
export function pullRequestMetadata(
  options: { headSha: string; commits: number; number?: number; baseSha?: string; baseRepo?: unknown; headRepo?: unknown },
): JsonValue {
  return {
    number: options.number ?? 7,
    state: 'open',
    commits: options.commits,
    base: { sha: options.baseSha ?? BASE_SHA, repo: options.baseRepo === undefined ? BASE_REPO : options.baseRepo },
    head: { sha: options.headSha, repo: options.headRepo === undefined ? FORK_REPO : options.headRepo },
  } as JsonValue;
}

export interface HarnessOptions {
  eventName?: string;
  payload?: JsonValue;
  policy?: Record<string, unknown>;
  policyText?: string;
  commits?: GithubCommitDetail[];
  prCommits?: string[];
  dns?: Record<string, string[] | Error>;
  inputs?: Record<string, string>;
  extraRoutes?: MockRoute[];
  withAppCredentials?: boolean;
  defaultBranch?: string;
  workspacePolicy?: string;
  membershipState?: 'active' | 'pending' | 'absent' | 'forbidden';
}

export interface HarnessResult {
  exitCode: number;
  report: RunReport | null;
  stdout: string;
  calls: ReturnType<typeof createFetchMock>['calls'];
  reportJson: RunReport | null;
  summary: string;
  outputs: Record<string, string>;
}

export const basePolicy = {
  version: 1,
  policy: { enforcement: 'enforce' },
  signatures: { required: true },
  identity: {
    require_verified_github_identity: true,
    allowed_domains: ['acme.com'],
  },
  domain_verification: { required: false },
  github_membership: { required: false },
};

export async function runHarness(options: HarnessOptions = {}): Promise<HarnessResult> {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'commit-trust-harness-'));
  const eventName = options.eventName ?? 'pull_request';
  const commits = options.commits ?? [];
  const prShas = options.prCommits ?? commits.map((commit) => commit.sha);
  // The PR head is the last listed commit unless a test supplies its own payload.
  const headSha = prShas.at(-1) ?? HEAD_SHA;
  const payload = options.payload ?? prEventPayload(headSha);
  const policyText = options.policyText ?? stringify(options.policy ?? basePolicy);

  const eventPath = path.join(dir, 'event.json');
  const outputPath = path.join(dir, 'output.txt');
  const summaryPath = path.join(dir, 'summary.md');
  writeFileSync(eventPath, JSON.stringify(payload), 'utf8');
  writeFileSync(outputPath, '', 'utf8');
  writeFileSync(summaryPath, '', 'utf8');
  if (options.workspacePolicy !== undefined) {
    writeFileSync(path.join(dir, 'commit-trust.yml'), options.workspacePolicy, 'utf8');
  }

  const routes: MockRoute[] = [];
  routes.push(...(options.extraRoutes ?? []));
  routes.push({
    url: (url) => url.includes('/pulls/7/commits'),
    body: prShas.map((sha) => ({ sha })),
  });
  routes.push({
    url: (url) => url.endsWith('/repos/acme/widgets/pulls/7'),
    body: pullRequestMetadata({ headSha, commits: new Set(prShas).size }),
  });
  for (const commit of commits) {
    routes.push({
      url: (url) => url.includes(`/commits/${commit.sha}`),
      body: commit,
    });
  }
  routes.push({
    url: (url) => url.includes('/contents/') && url.includes('ref='),
    body: { type: 'file', encoding: 'base64', size: policyText.length, content: Buffer.from(policyText, 'utf8').toString('base64') },
  });
  if (options.defaultBranch) {
    routes.push({ url: (url) => /\/repos\/acme\/widgets$/.test(url), body: { default_branch: options.defaultBranch } });
  }
  if (options.withAppCredentials) {
    routes.push({
      method: 'POST',
      url: (url) => url.endsWith('/app/installations/999/access_tokens'),
      body: { token: ['ghs', 'installationTokenValue1234567890'].join('_'), expires_at: '2030-01-01T00:00:00Z' },
    });
    routes.push({
      url: (url) => url.includes('/orgs/acme/memberships/'),
      ...(options.membershipState === 'pending'
        ? { body: { state: 'pending', role: 'direct_member' } }
        : options.membershipState === 'absent'
          ? { status: 404, body: { message: 'Not Found' } }
          : options.membershipState === 'forbidden'
            ? { status: 403, body: { message: 'Forbidden' } }
            : { body: { state: 'active', role: 'member' } }),
    });
  }
  routes.push({
    method: 'POST',
    url: (url) => url.includes('/statuses/'),
    body: { state: 'success' },
  });

  const { fetchImpl, calls } = createFetchMock(routes);
  const resolver: DnsResolver = options.dns ? memoryResolver(options.dns) : memoryResolver({});

  const env: NodeJS.ProcessEnv = {
    GITHUB_EVENT_NAME: eventName,
    GITHUB_EVENT_PATH: eventPath,
    GITHUB_REPOSITORY: 'acme/widgets',
    GITHUB_REPOSITORY_ID: String(REPO_ID),
    GITHUB_WORKSPACE: dir,
    GITHUB_API_URL: 'https://api.github.test',
    GITHUB_REF: 'refs/pull/7/merge',
    GITHUB_SHA: HEAD_SHA,
    GITHUB_WORKFLOW: 'Commit Trust',
    GITHUB_RUN_ID: '1234',
    GITHUB_RUN_ATTEMPT: '1',
    GITHUB_ACTOR: 'alice',
    GITHUB_OUTPUT: outputPath,
    GITHUB_STEP_SUMMARY: summaryPath,
    'INPUT_GITHUB-TOKEN': GITHUB_TOKEN,
    'INPUT_POLICY-FILE': '.github/commit-trust.yml',
    'INPUT_REPORT-PATH': '_commit-trust',
    ...options.inputs,
  };
  if (options.withAppCredentials) {
    env['INPUT_GITHUB-APP-ID'] = '12345';
    env['INPUT_GITHUB-APP-INSTALLATION-ID'] = '999';
    env['INPUT_GITHUB-APP-PRIVATE-KEY'] = APP_PRIVATE_KEY;
  }

  let stdout = '';

  try {
    const deps: RunDependencies = {
      env,
      fetchImpl,
      dnsResolver: resolver,
      stdout: (chunk: string) => {
        stdout += chunk;
      },
    };
    const result = await runAction(deps);
    const reportFile = path.join(dir, '_commit-trust', 'commit-trust-report.json');
    const reportJson = existsSync(reportFile) ? (JSON.parse(readFileSync(reportFile, 'utf8')) as RunReport) : null;
    return {
      exitCode: result.exitCode,
      report: result.report,
      stdout,
      calls,
      reportJson,
      summary: existsSync(summaryPath) ? readFileSync(summaryPath, 'utf8') : '',
      outputs: parseOutputs(existsSync(outputPath) ? readFileSync(outputPath, 'utf8') : ''),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function parseOutputs(text: string): Record<string, string> {
  const outputs: Record<string, string> = {};
  const regex = /^([A-Za-z0-9_-]+)<<(ghadelimiter_[a-z0-9]+)\n([\s\S]*?)\n\2$/gm;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    const [, name, , value] = match;
    if (name && value !== undefined) outputs[name] = value;
  }
  return outputs;
}
