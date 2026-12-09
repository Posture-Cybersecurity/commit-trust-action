import { CommitTrustError, errorMessage } from '../errors.js';
import type { Logger } from '../logger.js';

export interface GitHubResponse<T> {
  status: number;
  headers: Headers;
  data: T;
}

export interface GitHubRequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  accept?: string;
  body?: unknown;
  allowStatus?: number[];
  /** Do not count against the request budget (used for the final status post). */
  budgetExempt?: boolean;
  timeoutMs?: number;
  retries?: number;
  /** Permit retrying a non-GET request. Only use for genuinely idempotent writes. */
  idempotent?: boolean;
}

export interface GitHubClientOptions {
  token: string;
  apiBaseUrl?: string;
  userAgent?: string;
  timeoutMs: number;
  maxRequests: number;
  retries: number;
  logger: Logger;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
}

const DEFAULT_API = 'https://api.github.com';
const RETRIABLE_STATUS = new Set([429, 500, 502, 503, 504]);

export class GitHubClient {
  private requests = 0;
  private readonly fetchImpl: typeof fetch;
  private readonly sleepImpl: (ms: number) => Promise<void>;
  private readonly apiBaseUrl: string;
  private readonly token: string;

  constructor(private readonly options: GitHubClientOptions) {
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.sleepImpl = options.sleepImpl ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.apiBaseUrl = (options.apiBaseUrl ?? DEFAULT_API).replace(/\/$/, '');
    this.token = options.token;
  }

  get requestCount(): number {
    return this.requests;
  }

  get remainingBudget(): number {
    return Math.max(0, this.options.maxRequests - this.requests);
  }

  /** Lower the request budget once the policy is known. Never raises it. */
  constrainRequests(maxRequests: number): void {
    if (!Number.isInteger(maxRequests) || maxRequests < 1) return;
    this.options.maxRequests = Math.min(this.options.maxRequests, maxRequests);
  }

  async get<T>(path: string, options: GitHubRequestOptions = {}): Promise<GitHubResponse<T>> {
    return this.request<T>(path, { ...options, method: 'GET' });
  }

  async post<T>(path: string, body: unknown, options: GitHubRequestOptions = {}): Promise<GitHubResponse<T>> {
    return this.request<T>(path, { ...options, method: 'POST', body });
  }

  async request<T>(path: string, options: GitHubRequestOptions = {}): Promise<GitHubResponse<T>> {
    const method = options.method ?? 'GET';
    const budgetExempt = options.budgetExempt === true;
    const retries = options.retries ?? this.options.retries;
    const retryable = method === 'GET' || options.idempotent === true;
    const url = path.startsWith('http') ? path : `${this.apiBaseUrl}${path}`;
    this.assertTrustedOrigin(url);

    let attempt = 0;
    let lastError: unknown;

    for (;;) {
      if (!budgetExempt) {
        if (this.requests >= this.options.maxRequests) {
          throw new CommitTrustError(
            'API_REQUEST_LIMIT_EXCEEDED',
            `GitHub API request limit reached (${this.options.maxRequests}). Refusing to continue with an incomplete verification.`,
          );
        }
        this.requests += 1;
      }

      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? this.options.timeoutMs);
      const startedAt = Date.now();
      try {
        const response = await this.fetchImpl(url, {
          method,
          signal: controller.signal,
          headers: this.headers(options.accept, options.body !== undefined),
          body: options.body === undefined ? undefined : JSON.stringify(options.body),
        });
        const text = await response.text();
        this.options.logger.debug(`GitHub API ${method} ${redactPath(path)} -> ${response.status}`, {
          durationMs: Date.now() - startedAt,
          remaining: response.headers.get('x-ratelimit-remaining'),
        });

        if (response.ok || (options.allowStatus ?? []).includes(response.status)) {
          return { status: response.status, headers: response.headers, data: parseBody<T>(text, response) };
        }

        if (RETRIABLE_STATUS.has(response.status) && retryable && attempt < retries) {
          const delay = retryDelay(response, attempt);
          this.options.logger.warning(`Transient GitHub API failure (${response.status}); retrying in ${delay}ms`, { path: redactPath(path) });
          await this.sleepImpl(delay);
          attempt += 1;
          continue;
        }

        if (response.status === 401) {
          throw new CommitTrustError('AUTH_INVALID', 'GitHub rejected the authentication token (401). Check github-token or GitHub App credentials.');
        }
        if (response.status === 403 || response.status === 429) {
          // GitHub's secondary rate limit is a 403 with retry-after or a "secondary rate limit" message while x-ratelimit-remaining is non-zero.
          const secondary = response.headers.has('retry-after') || /rate limit/i.test(text);
          const rateLimited = response.headers.get('x-ratelimit-remaining') === '0' || response.status === 429 || secondary;
          throw new CommitTrustError(
            rateLimited ? 'API_UNAVAILABLE' : 'API_FORBIDDEN',
            rateLimited
              ? `GitHub API rate limit ${secondary ? '(secondary rate limit) ' : ''}reached; verification is unavailable (status ${response.status}). This is not a permissions problem; re-run the job later.`
              : `GitHub API denied the request (403). The token lacks a required permission or the resource is restricted.`,
            { details: { path: redactPath(path), documentation: response.headers.get('x-accepted-github-permissions') ?? undefined } },
          );
        }
        if (response.status === 404) {
          throw new CommitTrustError('API_NOT_FOUND', `GitHub resource not found (404): ${redactPath(path)}`, {
            details: { path: redactPath(path) },
          });
        }
        throw new CommitTrustError('API_UNAVAILABLE', `GitHub API returned ${response.status} for ${redactPath(path)}`, {
          details: { status: response.status },
        });
      } catch (error) {
        if (error instanceof CommitTrustError) throw error;
        lastError = error;
        const aborted = error instanceof Error && error.name === 'AbortError';
        if (aborted) {
          throw new CommitTrustError('TIMEOUT', `GitHub API request timed out after ${options.timeoutMs ?? this.options.timeoutMs}ms`, {
            details: { path: redactPath(path) },
          });
        }
        if (retryable && attempt < retries) {
          const delay = 500 * 2 ** attempt;
          this.options.logger.warning(`GitHub API request failed (${errorMessage(error)}); retrying in ${delay}ms`, { path: redactPath(path) });
          await this.sleepImpl(delay);
          attempt += 1;
          continue;
        }
      } finally {
        clearTimeout(timeout);
      }

      throw new CommitTrustError('API_UNAVAILABLE', `GitHub API request failed: ${errorMessage(lastError)}`, {
        details: { path: redactPath(path) },
        cause: lastError,
      });
    }
  }

  /** Parse a Link header into absolute URLs. Exported behaviour is covered by tests. */
  static parseNextLink(linkHeader: string | null): string | null {
    if (!linkHeader) return null;
    for (const part of linkHeader.split(',')) {
      const match = /<([^>]+)>\s*;\s*rel="?next"?/.exec(part.trim());
      if (match?.[1]) return match[1];
    }
    return null;
  }

  private assertTrustedOrigin(url: string): void {
    let target: URL;
    let api: URL;
    try {
      target = new URL(url);
      api = new URL(this.apiBaseUrl);
    } catch {
      throw new CommitTrustError('API_UNAVAILABLE', 'GitHub API URL is malformed; refusing to send credentials');
    }
    if (target.origin !== api.origin || target.username || target.password) {
      throw new CommitTrustError(
        'API_UNAVAILABLE',
        `Refusing to send GitHub credentials to an untrusted origin (${target.origin})`,
      );
    }
  }

  private headers(accept: string | undefined, hasBody: boolean): Record<string, string> {
    const headers: Record<string, string> = {
      accept: accept ?? 'application/vnd.github+json',
      'x-github-api-version': '2022-11-28',
      'user-agent': this.options.userAgent ?? 'commit-trust-action',
    };
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    if (hasBody) headers['content-type'] = 'application/json';
    return headers;
  }
}

function parseBody<T>(text: string, response: Response): T {
  if (text.trim() === '') return undefined as T;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('json')) {
    try {
      return JSON.parse(text) as T;
    } catch {
      throw new CommitTrustError('API_UNAVAILABLE', 'GitHub API returned malformed JSON');
    }
  }
  return text as unknown as T;
}

function retryDelay(response: Response, attempt: number): number {
  const retryAfter = response.headers.get('retry-after');
  if (retryAfter) {
    const seconds = Number(retryAfter);
    if (Number.isFinite(seconds)) return Math.min(Math.max(seconds * 1000, 1000), 30_000);
    const date = Date.parse(retryAfter);
    if (Number.isFinite(date)) return Math.min(Math.max(date - Date.now(), 1000), 30_000);
  }
  const reset = response.headers.get('x-ratelimit-reset');
  if (reset && response.headers.get('x-ratelimit-remaining') === '0') {
    const resetAt = Number(reset) * 1000;
    if (Number.isFinite(resetAt)) return Math.min(Math.max(resetAt - Date.now() + 1000, 1000), 30_000);
  }
  return 500 * 2 ** attempt;
}

function redactPath(path: string): string {
  return path.replace(/[?&](token|access_token|key|private_key)=[^&]*/gi, '$1=[REDACTED]');
}
