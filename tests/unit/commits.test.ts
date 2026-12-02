import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { GitHubClient } from '../../src/github/client.js';
import { discoverCommits, fetchCommitDetail } from '../../src/github/commits.js';
import { Redactor } from '../../src/redact.js';
import { Logger } from '../../src/logger.js';
import { createFetchMock, type MockRoute } from '../helpers/factories.js';
import { CommitTrustError } from '../../src/errors.js';
import type { JsonValue } from '../../src/lib/json.js';

const logger = new Logger(new Redactor(), false);
const BASE = 'https://api.github.test';

function github(fetchImpl: typeof fetch): GitHubClient {
  return new GitHubClient({
    token: 'token-value-123',
    apiBaseUrl: BASE,
    timeoutMs: 1000,
    maxRequests: 1000,
    retries: 0,
    logger,
    fetchImpl,
  });
}

const REPO_ID = 1001;
const BASE_REPO = { full_name: 'acme/widgets', id: REPO_ID, url: `${BASE}/repos/acme/widgets` };
const SAME_REPO_HEAD = { full_name: 'acme/widgets', id: REPO_ID, fork: false };
const FORK_REPO = { full_name: 'mallory/widgets', id: 2002, fork: true };
const baseSha = 'b'.repeat(40);
const headSha = 'c'.repeat(40);

const shaA = '1'.repeat(40);
const shaB = '2'.repeat(40);
const shaC = '3'.repeat(40);

function prPayload(number = 7, overrides: { baseRepo?: unknown; baseSha?: unknown; headSha?: unknown } = {}): JsonValue {
  return {
    pull_request: {
      number,
      base: { sha: 'baseSha' in overrides ? overrides.baseSha : baseSha, repo: 'baseRepo' in overrides ? overrides.baseRepo : BASE_REPO },
      head: { sha: 'headSha' in overrides ? overrides.headSha : headSha, repo: FORK_REPO },
    },
  } as JsonValue;
}

function prMeta(overrides: Record<string, unknown> = {}, number = 7): JsonValue {
  return {
    number,
    state: 'open',
    commits: 1,
    base: { sha: baseSha, repo: BASE_REPO },
    head: { sha: headSha, repo: FORK_REPO },
    ...overrides,
  } as JsonValue;
}

/** GET /pulls/{n}; successive requests get successive bodies (the last repeats) to simulate a moving head. */
function metaRoute(bodies: JsonValue[], number = 7): MockRoute {
  let requests = 0;
  return {
    url: (url) => url.endsWith(`/repos/acme/widgets/pulls/${number}`) && ++requests > 0,
    get body() {
      return { ...(bodies[Math.min(requests, bodies.length) - 1] as object), number };
    },
  };
}

function commitsRoute(shas: unknown[], number = 7): MockRoute {
  return { url: (url) => url.includes(`/pulls/${number}/commits`), body: shas.map((sha) => ({ sha })) };
}

function options(fetchImpl: typeof fetch, payload: JsonValue, eventName = 'pull_request', maxCommits = 100) {
  return {
    eventName,
    payload,
    owner: 'acme',
    repo: 'widgets',
    repositoryId: REPO_ID,
    client: github(fetchImpl),
    maxCommits,
    logger,
  };
}

function rejectsWith(code: string, reason?: string) {
  return (error: unknown) =>
    error instanceof CommitTrustError && error.code === code && (reason === undefined || error.details?.reason === reason);
}

describe('pull request commit discovery', () => {
  it('evaluates a valid same-repository PR and classifies it as not a fork', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ head: { sha: headSha, repo: SAME_REPO_HEAD } })]), commitsRoute([headSha])]);
    const result = await discoverCommits(options(fetchImpl, prPayload()));
    assert.deepEqual(result.shas, [headSha]);
    assert.equal(result.headSha, headSha);
    assert.deepEqual(result.pullRequestOrigin, { headRepository: 'acme/widgets', fork: false });
  });

  it('evaluates a valid fork PR and classifies it as a fork (report only)', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta()]), commitsRoute([headSha])]);
    const result = await discoverCommits(options(fetchImpl, prPayload()));
    assert.deepEqual(result.shas, [headSha]);
    assert.deepEqual(result.pullRequestOrigin, { headRepository: 'mallory/widgets', fork: true });
  });

  it('paginates the full list, tolerates duplicates when the distinct set is complete, and re-reads the PR', async () => {
    const { fetchImpl, calls } = createFetchMock([
      metaRoute([prMeta({ commits: 3 })]),
      {
        url: (url) => url.includes('/pulls/7/commits') && /[?&]page=1(?:&|$)/.test(url),
        body: [{ sha: shaA }, { sha: shaB }, { sha: shaA }],
        headers: { link: `<${BASE}/repos/acme/widgets/pulls/7/commits?per_page=100&page=2>; rel="next"` },
      },
      { url: (url) => url.includes('/pulls/7/commits') && /[?&]page=2(?:&|$)/.test(url), body: [{ sha: headSha }] },
    ]);
    const result = await discoverCommits(options(fetchImpl, prPayload()));
    assert.deepEqual(result.shas, [shaA, shaB, headSha]);
    assert.equal(result.source, 'pull_request_commits_api');
    assert.equal(result.baseSha, baseSha);
    assert.equal(result.pullRequestNumber, 7);
    assert.equal(calls.filter((call) => call.url.endsWith('/pulls/7')).length, 2);
  });

  it('fails closed when duplicates hide a missing commit', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 3 })]), commitsRoute([shaA, headSha, shaA])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'commit_count_mismatch'));
  });

  it('fails closed when the API returns fewer commits than the PR reports (missing commits)', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 2 })]), commitsRoute([headSha])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'commit_count_mismatch'));
  });

  it('fails closed when the API returns more commits than the PR reports', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 1 })]), commitsRoute([shaA, headSha])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'commit_count_mismatch'));
  });

  it('fails closed when the listed commits do not include the head', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta()]), commitsRoute([shaA])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'head_not_in_commit_set'));
  });

  it('refuses a PR beyond the 250-commit API limit before listing, even when max_commits allows it', async () => {
    const { fetchImpl, calls } = createFetchMock([metaRoute([prMeta({ commits: 251 })]), commitsRoute([headSha])]);
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, prPayload(), 'pull_request', 1000)),
      rejectsWith('COMMIT_LIMIT_EXCEEDED', 'github_api_limit'),
    );
    assert.equal(calls.some((call) => call.url.includes('/pulls/7/commits')), false);
  });

  it('accepts exactly 250 commits across pages', async () => {
    const shas = Array.from({ length: 250 }, (_value, index) => (index === 249 ? headSha : index.toString(16).padStart(40, '0')));
    const page = (n: number, slice: string[], next: boolean): MockRoute => ({
      url: (url) => url.includes('/pulls/7/commits') && new RegExp(`[?&]page=${n}(?:&|$)`).test(url),
      body: slice.map((sha) => ({ sha })),
      ...(next ? { headers: { link: `<${BASE}/repos/acme/widgets/pulls/7/commits?per_page=100&page=${n + 1}>; rel="next"` } } : {}),
    });
    const { fetchImpl } = createFetchMock([
      metaRoute([prMeta({ commits: 250 })]),
      page(1, shas.slice(0, 100), true),
      page(2, shas.slice(100, 200), true),
      page(3, shas.slice(200), false),
    ]);
    const result = await discoverCommits(options(fetchImpl, prPayload(), 'pull_request', 1000));
    assert.equal(result.shas.length, 250);
  });

  it('refuses to evaluate a partial set when max_commits is exceeded', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 2 })]), commitsRoute([shaA, headSha])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload(), 'pull_request', 1)), rejectsWith('COMMIT_LIMIT_EXCEEDED'));
  });

  it('refuses a pull request that reports no commits', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 0 })]), commitsRoute([])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'commit_count_missing'));
  });

  it('fails closed on a stale event head without listing commits', async () => {
    const { fetchImpl, calls } = createFetchMock([metaRoute([prMeta({ commits: 2, head: { sha: shaC, repo: FORK_REPO } })]), commitsRoute([headSha, shaC])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'stale_head'));
    assert.equal(calls.some((call) => call.url.includes('/pulls/7/commits')), false);
  });

  it('fails closed when the head changes while commits are being listed', async () => {
    const { fetchImpl } = createFetchMock([
      metaRoute([prMeta(), prMeta({ commits: 2, head: { sha: shaC, repo: FORK_REPO } })]),
      commitsRoute([headSha]),
    ]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'head_changed_during_discovery'));
  });

  it('fails closed when the event targets a different base repository', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta()]), commitsRoute([headSha])]);
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, prPayload(7, { baseRepo: { full_name: 'evil/widgets', id: REPO_ID } }))),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_mismatch'),
    );
  });

  it('fails closed when the API metadata names a different base repository', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ base: { sha: baseSha, repo: { full_name: 'evil/widgets', id: 9 } } })]), commitsRoute([headSha])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_mismatch'));
  });

  it('fails closed when the base repository is missing (event or API)', async () => {
    const event = createFetchMock([metaRoute([prMeta()]), commitsRoute([headSha])]);
    await assert.rejects(
      () => discoverCommits(options(event.fetchImpl, prPayload(7, { baseRepo: undefined }))),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_missing'),
    );
    const api = createFetchMock([metaRoute([prMeta({ base: { sha: baseSha } })]), commitsRoute([headSha])]);
    await assert.rejects(() => discoverCommits(options(api.fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_missing'));
  });

  it('fails closed on a repository ID mismatch even when the name matches', async () => {
    const { fetchImpl } = createFetchMock([
      metaRoute([prMeta({ base: { sha: baseSha, repo: { full_name: 'acme/widgets', id: 4242 } } })]),
      commitsRoute([headSha]),
    ]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_id_mismatch'));
  });

  it('fails closed on a malformed or abbreviated base SHA (event or API)', async () => {
    for (const value of ['abc1234', 'b'.repeat(39), null, 'main']) {
      const { fetchImpl } = createFetchMock([metaRoute([prMeta()]), commitsRoute([headSha])]);
      await assert.rejects(
        () => discoverCommits(options(fetchImpl, prPayload(7, { baseSha: value }))),
        rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_base_sha'),
        String(value),
      );
    }
    const api = createFetchMock([metaRoute([prMeta({ base: { sha: 'abc1234', repo: BASE_REPO } })]), commitsRoute([headSha])]);
    await assert.rejects(() => discoverCommits(options(api.fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_base_sha'));
  });

  it('fails closed on a malformed or abbreviated head SHA (event or API)', async () => {
    for (const value of ['c'.repeat(7), 'g'.repeat(40), null]) {
      const { fetchImpl } = createFetchMock([metaRoute([prMeta()]), commitsRoute([headSha])]);
      await assert.rejects(
        () => discoverCommits(options(fetchImpl, prPayload(7, { headSha: value }))),
        rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_head_sha'),
        String(value),
      );
    }
    const api = createFetchMock([metaRoute([prMeta({ head: { sha: 'c'.repeat(7), repo: FORK_REPO } })]), commitsRoute([headSha])]);
    await assert.rejects(() => discoverCommits(options(api.fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_head_sha'));
  });

  it('fails closed on a malformed commit SHA from the API instead of dropping it', async () => {
    for (const value of ['abc1234', null, 'z'.repeat(40)]) {
      const { fetchImpl } = createFetchMock([metaRoute([prMeta({ commits: 2 })]), commitsRoute([value, headSha])]);
      await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_api_sha'), String(value));
    }
  });

  it('fails closed when the pull request or fork is inaccessible', async () => {
    const { fetchImpl } = createFetchMock([{ url: (url) => url.endsWith('/pulls/7'), status: 404, body: { message: 'Not Found' } }]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, prPayload())), rejectsWith('API_NOT_FOUND'));
  });

  it('refuses pull_request_target outright', async () => {
    const { fetchImpl } = createFetchMock([]);
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, prPayload(), 'pull_request_target')),
      (error: unknown) => error instanceof CommitTrustError && error.code === 'UNSUPPORTED_EVENT' && /privileged/.test(error.message),
    );
  });
});

describe('explicit commit SHAs', () => {
  it('accepts full 40- and 64-character SHAs and deduplicates', async () => {
    const sha256 = 'd'.repeat(64);
    const { fetchImpl } = createFetchMock([]);
    const result = await discoverCommits({
      ...options(fetchImpl, null, 'workflow_dispatch'),
      commitShasInput: `${shaA}, ${sha256}, ${shaA}`,
    });
    assert.deepEqual(result.shas, [shaA, sha256]);
    assert.equal(result.source, 'commit_shas_input');
  });

  it('rejects abbreviated or malformed SHAs', async () => {
    const { fetchImpl } = createFetchMock([]);
    for (const value of ['abc1234', '1'.repeat(39), 'g'.repeat(40), '1'.repeat(41)]) {
      await assert.rejects(
        () => discoverCommits({ ...options(fetchImpl, null, 'workflow_dispatch'), commitShasInput: value }),
        (error: unknown) => error instanceof CommitTrustError && error.code === 'INPUT_INVALID',
        value,
      );
    }
  });

  it('rejects explicit SHAs on event-derived commit sets', async () => {
    for (const eventName of ['pull_request', 'pull_request_target', 'push', 'merge_group', 'workflow_run']) {
      const { fetchImpl } = createFetchMock([]);
      await assert.rejects(
        () => discoverCommits({ ...options(fetchImpl, prPayload(), eventName), commitShasInput: shaA }),
        (error: unknown) => error instanceof CommitTrustError && error.code !== 'INTERNAL_ERROR',
        eventName,
      );
    }
  });
});

describe('push commit discovery', () => {
  it('uses the compare API and fails if GitHub returns fewer commits than it reported', async () => {
    const { fetchImpl } = createFetchMock([
      {
        url: (url) => url.includes('/compare/') && url.includes('page=1'),
        body: { total_commits: 2, commits: [{ sha: shaA }, { sha: shaB }] },
      },
    ]);
    const payload: JsonValue = { before: 'a'.repeat(40), after: shaC, commits: [] };
    const result = await discoverCommits(options(fetchImpl, payload, 'push'));
    assert.deepEqual(result.shas, [shaA, shaB]);
    assert.equal(result.source, 'compare_api');

    const truncated = createFetchMock([{ url: (url) => url.includes('/compare/'), body: { total_commits: 5, commits: [{ sha: shaA }] } }]);
    await assert.rejects(
      () => discoverCommits(options(truncated.fetchImpl, payload, 'push')),
      (error: unknown) => error instanceof CommitTrustError && error.code === 'COMMIT_DISCOVERY_FAILED',
    );
  });

  it('fails closed on a malformed commit SHA from the compare API', async () => {
    const { fetchImpl } = createFetchMock([{ url: (url) => url.includes('/compare/'), body: { total_commits: 2, commits: [{ sha: shaA }, { sha: 'abc1234' }] } }]);
    const payload: JsonValue = { before: 'a'.repeat(40), after: shaC, commits: [] };
    await assert.rejects(() => discoverCommits(options(fetchImpl, payload, 'push')), rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_api_sha'));
  });

  it('refuses a truncated new-branch push instead of guessing', async () => {
    const { fetchImpl } = createFetchMock([]);
    const payload: JsonValue = {
      before: '0'.repeat(40),
      after: shaC,
      commits: Array.from({ length: 20 }, (_value, index) => ({ id: index.toString(16).padStart(40, '0') })),
    };
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, payload, 'push')),
      (error: unknown) => error instanceof CommitTrustError && error.code === 'COMMIT_DISCOVERY_FAILED',
    );
  });
});

describe('workflow_run discovery', () => {
  function runPayload(pullRequests: unknown[] = [], overrides: Record<string, unknown> = {}): JsonValue {
    return {
      workflow_run: { head_sha: headSha, event: 'pull_request', repository: { full_name: 'acme/widgets' }, pull_requests: pullRequests, ...overrides },
    } as JsonValue;
  }
  function runPr(number: number, overrides: { baseRepo?: unknown; head?: string } = {}) {
    return { number, head: { sha: overrides.head ?? headSha }, base: { sha: baseSha, repo: overrides.baseRepo ?? { id: REPO_ID, url: `${BASE}/repos/acme/widgets` } } };
  }
  const lookup = (body: unknown[]): MockRoute => ({ url: (url) => url.endsWith(`/commits/${headSha}/pulls`), body });

  it('uses the payload PR only when it targets this repository and the triggering head', async () => {
    const { fetchImpl, calls } = createFetchMock([metaRoute([prMeta()], 12), commitsRoute([headSha], 12)]);
    const result = await discoverCommits(options(fetchImpl, runPayload([runPr(12)]), 'workflow_run'));
    assert.equal(result.pullRequestNumber, 12);
    assert.deepEqual(result.shas, [headSha]);
    assert.equal(result.baseSha, baseSha);
    assert.equal(calls.some((call) => call.url.includes('/commits/') && call.url.endsWith('/pulls')), false);
  });

  it('ignores a payload PR from another repository and falls back to a validated lookup', async () => {
    const foreign = runPr(3, { baseRepo: { id: 777, url: `${BASE}/repos/evil/widgets` } });
    const { fetchImpl } = createFetchMock([
      lookup([{ ...runPr(12), state: 'open', base: { sha: baseSha, repo: BASE_REPO } }]),
      metaRoute([prMeta()], 12),
      commitsRoute([headSha], 12),
    ]);
    const result = await discoverCommits(options(fetchImpl, runPayload([foreign]), 'workflow_run'));
    assert.equal(result.pullRequestNumber, 12);
  });

  it('does not blindly select the first PR returned by the lookup', async () => {
    const { fetchImpl } = createFetchMock([
      lookup([
        { number: 5, state: 'closed', head: { sha: headSha }, base: { sha: baseSha, repo: BASE_REPO } },
        { number: 6, state: 'open', head: { sha: shaC }, base: { sha: baseSha, repo: BASE_REPO } },
        { number: 12, state: 'open', head: { sha: headSha }, base: { sha: baseSha, repo: BASE_REPO } },
      ]),
      metaRoute([prMeta()], 12),
      commitsRoute([headSha], 12),
    ]);
    const result = await discoverCommits(options(fetchImpl, runPayload(), 'workflow_run'));
    assert.equal(result.pullRequestNumber, 12);
  });

  it('fails closed on an ambiguous PR association (payload or lookup)', async () => {
    const payload = createFetchMock([]);
    await assert.rejects(
      () => discoverCommits(options(payload.fetchImpl, runPayload([runPr(12), runPr(13)]), 'workflow_run')),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'ambiguous_pull_request'),
    );
    const api = createFetchMock([
      lookup([
        { number: 12, state: 'open', head: { sha: headSha }, base: { sha: baseSha, repo: BASE_REPO } },
        { number: 13, state: 'open', head: { sha: headSha }, base: { sha: baseSha, repo: BASE_REPO } },
      ]),
    ]);
    await assert.rejects(() => discoverCommits(options(api.fetchImpl, runPayload(), 'workflow_run')), rejectsWith('COMMIT_DISCOVERY_FAILED', 'ambiguous_pull_request'));
  });

  it('fails closed when a PR-triggered run cannot be associated with a PR', async () => {
    const { fetchImpl } = createFetchMock([lookup([])]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, runPayload(), 'workflow_run')), rejectsWith('COMMIT_DISCOVERY_FAILED', 'pull_request_unresolved'));
  });

  it('keeps head-only evaluation for a push-triggered run with no PR', async () => {
    const { fetchImpl } = createFetchMock([lookup([])]);
    const result = await discoverCommits(options(fetchImpl, runPayload([], { event: 'push' }), 'workflow_run'));
    assert.equal(result.source, 'head_only');
    assert.deepEqual(result.shas, [headSha]);
  });

  it('fails closed when the PR head no longer matches the triggering run head', async () => {
    const { fetchImpl } = createFetchMock([metaRoute([prMeta({ head: { sha: shaC, repo: FORK_REPO } })], 12), commitsRoute([shaC], 12)]);
    await assert.rejects(() => discoverCommits(options(fetchImpl, runPayload([runPr(12)]), 'workflow_run')), rejectsWith('COMMIT_DISCOVERY_FAILED', 'stale_head'));
  });

  it('fails closed when the PR metadata targets another repository or ID', async () => {
    const { fetchImpl } = createFetchMock([
      metaRoute([prMeta({ base: { sha: baseSha, repo: { full_name: 'acme/widgets', id: 4242 } } })], 12),
      commitsRoute([headSha], 12),
    ]);
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, runPayload([runPr(12)]), 'workflow_run')),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_id_mismatch'),
    );
  });

  it('fails closed on a workflow_run from another repository or with a malformed head_sha', async () => {
    const { fetchImpl } = createFetchMock([]);
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, runPayload([], { repository: { full_name: 'evil/widgets' } }), 'workflow_run')),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_mismatch'),
    );
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, runPayload([], { repository: undefined }), 'workflow_run')),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'base_repository_mismatch'),
    );
    await assert.rejects(
      () => discoverCommits(options(fetchImpl, runPayload([], { head_sha: 'c'.repeat(7) }), 'workflow_run')),
      rejectsWith('COMMIT_DISCOVERY_FAILED', 'malformed_head_sha'),
    );
  });
});

describe('commit detail', () => {
  it('rejects a response whose SHA does not match the request', async () => {
    const { fetchImpl } = createFetchMock([{ url: (url) => url.includes('/commits/'), body: { sha: shaB } }]);
    await assert.rejects(
      () => fetchCommitDetail(github(fetchImpl), 'acme', 'widgets', shaA),
      (error: unknown) => error instanceof CommitTrustError && error.code === 'COMMIT_DISCOVERY_FAILED',
    );
  });
});
