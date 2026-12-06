import { normalizePolicy } from '../../src/config/policy.js';
import type { CommitTrustPolicy } from '../../src/config/types.js';
import type { GithubCommitDetail } from '../../src/github/commits.js';
import type { DnsResolver } from '../../src/domain/dns.js';

type DeepPartial = { [key: string]: unknown };

function isObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function merge(base: Record<string, unknown>, override: Record<string, unknown>): Record<string, unknown> {
  const output: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(override)) {
    if (isObject(value) && isObject(output[key])) {
      output[key] = merge(output[key] as Record<string, unknown>, value);
    } else {
      output[key] = value;
    }
  }
  return output;
}

export function rawPolicy(overrides: DeepPartial = {}): Record<string, unknown> {
  const base: Record<string, unknown> = {
    version: 1,
    policy: { enforcement: 'audit' },
    signatures: { required: true, accepted_types: ['ssh', 'gpg', 'smime'] },
    identity: {
      require_verified_github_identity: true,
      verify_author: true,
      verify_committer: true,
      verify_signer: true,
      allowed_domains: ['acme.com'],
      allowed_emails: [],
      allowed_github_users: [],
    },
    domain_verification: {
      required: false,
      challenges: {},
      allow_subdomains: false,
    },
    github_membership: { required: false },
    exceptions: { allowed_bots: [], allowed_emails: [] },
    pull_requests: { verify_all_commits: true, include_merge_commits: true },
  };
  return merge(base, overrides);
}

export function makePolicy(overrides: DeepPartial = {}): CommitTrustPolicy {
  return normalizePolicy(rawPolicy(overrides));
}

export function makeDomainPolicy(challenges: Record<string, string>, overrides: DeepPartial = {}): CommitTrustPolicy {
  return makePolicy(
    merge(
      {
        identity: { allowed_domains: Object.keys(challenges) },
        domain_verification: { required: true, challenges },
      },
      overrides,
    ),
  );
}

export function rawDomainPolicy(challenges: Record<string, string>, overrides: DeepPartial = {}): Record<string, unknown> {
  return merge(
    {
      version: 1,
      policy: { enforcement: 'enforce' },
      signatures: { required: true },
      identity: { allowed_domains: Object.keys(challenges) },
      domain_verification: { required: true, challenges },
      github_membership: { required: false },
    },
    overrides,
  ) as Record<string, unknown>;
}

export function commitDetail(overrides: Partial<GithubCommitDetail> & { message?: string } = {}): GithubCommitDetail {
  const verification =
    overrides.commit?.verification === undefined
      ? {
          verified: true,
          reason: 'valid',
          signature: '-----BEGIN SSH SIGNATURE-----\nAAAAB3NzaC1yc2E\n-----END SSH SIGNATURE-----',
          payload: 'tree 1234\nauthor Alice <alice@acme.com> 1700000000 +0000\ncommitter Alice <alice@acme.com> 1700000000 +0000\n\nmessage\n',
          verified_at: '2024-01-01T00:00:00Z',
        }
      : overrides.commit?.verification ?? null;

  return {
    sha: overrides.sha ?? 'a'.repeat(40),
    html_url: overrides.html_url ?? 'https://github.example/acme/widgets/commit/aaaa',
    commit: {
      message: overrides.commit?.message ?? overrides.message ?? 'Test commit',
      author: overrides.commit?.author ?? { name: 'Alice', email: 'alice@acme.com', date: '2024-01-01T00:00:00Z' },
      committer: overrides.commit?.committer ?? { name: 'Alice', email: 'alice@acme.com', date: '2024-01-01T00:00:00Z' },
      verification,
    },
    author: overrides.author === undefined ? { login: 'alice', id: 1, type: 'User' } : overrides.author,
    committer: overrides.committer === undefined ? { login: 'alice', id: 1, type: 'User' } : overrides.committer,
    parents: overrides.parents ?? [{ sha: 'f'.repeat(40) }],
  };
}

export function memoryResolver(records: Record<string, string[] | Error>): DnsResolver & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async resolveTxt(name: string) {
      calls.push(name);
      const key = Object.keys(records).find((candidate) => candidate.toLowerCase() === name.toLowerCase());
      const value = key ? records[key] : Object.assign(new Error('queryTxt ENODATA'), { code: 'ENODATA' });
      if (value instanceof Error) throw value;
      return (value ?? []).map((record) => [record]);
    },
  };
}

export interface MockRoute {
  method?: string;
  url: (url: string) => boolean;
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
}

export interface FetchCall {
  url: string;
  method: string;
  body: string | undefined;
  headers: Record<string, string>;
}

export function createFetchMock(routes: MockRoute[]): { fetchImpl: typeof fetch; calls: FetchCall[] } {
  const calls: FetchCall[] = [];
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();
    calls.push({
      url,
      method,
      body: typeof init?.body === 'string' ? init.body : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
    });
    const route = routes.find((candidate) => (!candidate.method || candidate.method === method) && candidate.url(url));
    if (!route) {
      return new Response(JSON.stringify({ message: 'unmocked route' }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    }
    const body = route.body === undefined ? '' : typeof route.body === 'string' ? route.body : JSON.stringify(route.body);
    return new Response(body, {
      status: route.status ?? 200,
      headers: { 'content-type': 'application/json', ...(route.headers ?? {}) },
    });
  }) as typeof fetch;
  return { fetchImpl, calls };
}
