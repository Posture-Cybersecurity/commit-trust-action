import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { GitHubClient } from '../../src/github/client.js';
import { Redactor } from '../../src/redact.js';
import { Logger } from '../../src/logger.js';
import { CommitTrustError } from '../../src/errors.js';

const quiet = () => new Logger(new Redactor(), false);

function client(fetchImpl: typeof fetch, options: Partial<ConstructorParameters<typeof GitHubClient>[0]> = {}): GitHubClient {
  return new GitHubClient({
    token: 'test-token-value',
    apiBaseUrl: 'https://api.github.test',
    timeoutMs: 2000,
    maxRequests: 50,
    retries: 2,
    logger: quiet(),
    sleepImpl: async () => undefined,
    fetchImpl,
    ...options,
  });
}

describe('GitHub client resilience', () => {
  it('retries transient 5xx failures and then succeeds', async () => {
    let attempts = 0;
    const fetchImpl = (async () => {
      attempts += 1;
      if (attempts === 1) return new Response('{"message":"boom"}', { status: 503, headers: { 'content-type': 'application/json' } });
      return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const response = await client(fetchImpl).get<{ ok: boolean }>('/repos/acme/widgets');
    assert.equal(response.data.ok, true);
    assert.equal(attempts, 2);
  });

  it('honours a retry-after header for 429 responses', async () => {
    const delays: number[] = [];
    let attempts = 0;
    const fetchImpl = (async () => {
      attempts += 1;
      if (attempts === 1) return new Response('{}', { status: 429, headers: { 'content-type': 'application/json', 'retry-after': '2' } });
      return new Response('{"ok":true}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const clientUnderTest = client(fetchImpl, {
      sleepImpl: async (ms) => {
        delays.push(ms);
      },
    });
    await clientUnderTest.get('/x');
    assert.equal(attempts, 2);
    assert.equal(delays[0], 2000);
  });

  it('refuses to continue once the API request budget is exhausted', async () => {
    let calls = 0;
    const fetchImpl = (async () => {
      calls += 1;
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    const clientUnderTest = client(fetchImpl, { maxRequests: 2 });
    await clientUnderTest.get('/a');
    await clientUnderTest.get('/b');
    await assert.rejects(() => clientUnderTest.get('/c'), (error: unknown) => error instanceof CommitTrustError && error.code === 'API_REQUEST_LIMIT_EXCEEDED');
    assert.equal(calls, 2);
  });

  it('maps authentication, permission, not-found and rate-limit failures explicitly', async () => {
    const cases: Array<[number, Record<string, string>, string]> = [
      [401, {}, 'AUTH_INVALID'],
      [403, { 'x-ratelimit-remaining': '0' }, 'API_UNAVAILABLE'],
      [403, {}, 'API_FORBIDDEN'],
      [404, {}, 'API_NOT_FOUND'],
      [422, {}, 'API_UNAVAILABLE'],
    ];
    for (const [status, headers, code] of cases) {
      const fetchImpl = (async () => new Response('{"message":"nope"}', { status, headers: { 'content-type': 'application/json', ...headers } })) as typeof fetch;
      await assert.rejects(
        () => client(fetchImpl, { retries: 0 }).get('/x'),
        (error: unknown) => error instanceof CommitTrustError && error.code === code,
        `${status} should map to ${code}`,
      );
    }
  });

  it('reports a secondary rate limit (403 with remaining quota) as unavailable, not as a permission failure (review finding I-2)', async () => {
    const cases: Array<[Record<string, string>, string]> = [
      [{ 'retry-after': '60', 'x-ratelimit-remaining': '4000' }, '{"message":"forbidden"}'],
      [{ 'x-ratelimit-remaining': '4000' }, '{"message":"You have exceeded a secondary rate limit. Please wait a few minutes before you try again."}'],
    ];
    for (const [headers, body] of cases) {
      const fetchImpl = (async () => new Response(body, { status: 403, headers: { 'content-type': 'application/json', ...headers } })) as typeof fetch;
      await assert.rejects(
        () => client(fetchImpl, { retries: 0 }).get('/x'),
        (error: unknown) =>
          error instanceof CommitTrustError && error.code === 'API_UNAVAILABLE' && /secondary rate limit/.test(error.message) && /not a permissions problem/.test(error.message),
      );
    }
  });

  it('times out a hanging request', async () => {
    const fetchImpl = ((_url: string, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          const error = new Error('aborted');
          error.name = 'AbortError';
          reject(error);
        });
      })) as unknown as typeof fetch;
    await assert.rejects(
      () => client(fetchImpl, { timeoutMs: 25, retries: 0 }).get('/slow'),
      (error: unknown) => error instanceof CommitTrustError && error.code === 'TIMEOUT',
    );
  });

  it('sends the token only in the Authorization header, never in the URL', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;
    await client(fetchImpl).get('/repos/acme/widgets');
    assert.ok(!calls[0]?.url.includes('test-token-value'));
    assert.equal((calls[0]?.init?.headers as Record<string, string>).authorization, 'Bearer test-token-value');
  });

  it('parses pagination Link headers', () => {
    assert.equal(
      GitHubClient.parseNextLink('<https://api.github.test/repos/a/b/pulls/1/commits?page=2>; rel="next", <https://api.github.test/x?page=5>; rel="last"'),
      'https://api.github.test/repos/a/b/pulls/1/commits?page=2',
    );
    assert.equal(GitHubClient.parseNextLink('<https://x?page=2>; rel="last"'), null);
    assert.equal(GitHubClient.parseNextLink(null), null);
  });

  it('lowers but never raises the budget after policy resolution', () => {
    const c = client((async () => new Response('{}')) as unknown as typeof fetch, { maxRequests: 500 });
    c.constrainRequests(40);
    assert.equal(c.remainingBudget, 40);
    c.constrainRequests(1000);
    assert.equal(c.remainingBudget, 40);
  });
});
