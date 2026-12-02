import { CommitTrustError, errorMessage } from '../errors.js';
import type { Logger } from '../logger.js';
import { asArray, asObject, asString, getPath, isFullSha, isZeroSha, type JsonValue } from '../lib/json.js';
import { GitHubClient } from './client.js';

export interface CommitDiscoveryResult {
  shas: string[];
  source: 'pull_request_commits_api' | 'compare_api' | 'event_payload' | 'commit_shas_input' | 'head_only';
  baseSha: string | null;
  headSha: string | null;
  pullRequestNumber: number | null;
  notes: string[];
  excluded: Array<{ sha: string; reason: string }>;
  /** Informational only (PSA3-B05-GAP1); never used for a trust decision. */
  pullRequestOrigin?: { headRepository: string | null; fork: boolean | null };
}

export interface CommitDiscoveryOptions {
  eventName: string;
  payload: JsonValue;
  owner: string;
  repo: string;
  /** GITHUB_REPOSITORY_ID when available; checked against the PR base repository. */
  repositoryId?: number | null;
  client: GitHubClient;
  maxCommits: number;
  logger: Logger;
  commitShasInput?: string;
  dispatchBase?: string | null;
  dispatchHead?: string | null;
}

const PER_PAGE = 100;

function dedupe(shas: string[]): string[] {
  const seen = new Set<string>();
  const output: string[] = [];
  for (const sha of shas) {
    const normalized = sha.toLowerCase();
    if (!isFullSha(normalized)) continue;
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    output.push(normalized);
  }
  return output;
}

function parseShaList(input: string | undefined): string[] {
  if (!input) return [];
  const parts = input
    .split(/[\s,;]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  const invalid = parts.filter((part) => !isFullSha(part));
  if (invalid.length > 0) {
    throw new CommitTrustError('INPUT_INVALID', `commit-shas contains values that are not full 40- or 64-character hex SHAs: ${invalid.join(', ')}`);
  }
  return parts;
}

function getPullRequestNumber(payload: JsonValue): number | null {
  const direct = getPath(payload, 'pull_request', 'number');
  if (typeof direct === 'number') return direct;
  const workflowRun = getPath(payload, 'workflow_run', 'pull_requests');
  const array = asArray(workflowRun);
  if (array && array.length > 0) {
    const number = asObject(array[0])?.number;
    if (typeof number === 'number') return number;
  }
  return null;
}

async function listPullRequestCommits(options: CommitDiscoveryOptions, prNumber: number): Promise<string[]> {
  const { client, owner, repo, maxCommits } = options;
  const shas: string[] = [];
  let page = 1;
  let next: string | null =
    `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}/commits?per_page=${PER_PAGE}&page=1`;

  while (next) {
    const response = await client.get<JsonValue[]>(next, { accept: 'application/vnd.github+json' });
    const commits = asArray(response.data) ?? [];
    for (const commit of commits) shas.push(requireApiSha(asObject(commit)?.sha, `pull request ${prNumber} commits`));
    if (shas.length > maxCommits) {
      throw new CommitTrustError(
        'COMMIT_LIMIT_EXCEEDED',
        `Pull request ${prNumber} has more than ${maxCommits} commits. Commit Trust refuses to evaluate a partial commit set; raise limits.max_commits or split the pull request.`,
        { details: { maxCommits } },
      );
    }
    next = GitHubClient.parseNextLink(response.headers.get('link'));
    page += 1;
    if (page > 1000) throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', 'Pull request commit pagination did not terminate');
  }

  if (commitsLength(shas) === 0) {
    throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', `Pull request ${prNumber} reported no commits; refusing to report a vacuous success.`);
  }
  return shas;
}

function commitsLength(shas: string[]): number {
  return shas.length;
}

/** GitHub's pull request commits endpoint never returns more than this many commits. */
export const PR_COMMITS_API_LIMIT = 250;

function requireApiSha(value: JsonValue | undefined, source: string): string {
  const sha = asString(value);
  if (!sha || !isFullSha(sha)) {
    throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', `GitHub returned a missing or malformed commit SHA from the ${source} API; refusing to drop it and evaluate a partial set.`, {
      details: { reason: 'malformed_api_sha' },
    });
  }
  return sha;
}

function identityError(reason: string, message: string): CommitTrustError {
  return new CommitTrustError('COMMIT_DISCOVERY_FAILED', message, { details: { reason } });
}

function isRepo(fullName: string | null, owner: string, repo: string): boolean {
  return Boolean(fullName) && fullName?.toLowerCase() === `${owner}/${repo}`.toLowerCase();
}

/** Validate that a repository object names this repository (full_name or API url), and its ID when known. */
function assertBaseRepository(repoObj: JsonValue | undefined, options: CommitDiscoveryOptions, where: string): void {
  const base = asObject(repoObj);
  if (!base) throw identityError('base_repository_missing', `${where} has no base repository; cannot confirm it belongs to ${options.owner}/${options.repo}.`);
  const fullName = asString(base.full_name);
  const url = asString(base.url);
  const nameMatches = fullName
    ? isRepo(fullName, options.owner, options.repo)
    : Boolean(url && url.toLowerCase().endsWith(`/repos/${options.owner}/${options.repo}`.toLowerCase()));
  if (!nameMatches) {
    throw identityError('base_repository_mismatch', `${where} targets ${fullName ?? url ?? 'an unknown repository'}, not ${options.owner}/${options.repo}.`);
  }
  if (options.repositoryId != null && base.id !== options.repositoryId) {
    throw identityError('base_repository_id_mismatch', `${where} base repository ID does not match GITHUB_REPOSITORY_ID for ${options.owner}/${options.repo}.`);
  }
}

interface PullRequestState {
  baseSha: string;
  headSha: string;
  commits: number;
  headRepository: string | null;
  fork: boolean | null;
}

async function readPullRequest(options: CommitDiscoveryOptions, prNumber: number): Promise<PullRequestState> {
  const { client, owner, repo } = options;
  const response = await client.get<JsonValue>(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/pulls/${prNumber}`, {
    accept: 'application/vnd.github+json',
  });
  const pr = asObject(response.data);
  if (!pr || pr.number !== prNumber) throw identityError('pull_request_mismatch', `GitHub returned metadata that does not match pull request ${prNumber}.`);
  assertBaseRepository(getPath(pr, 'base', 'repo'), options, `Pull request ${prNumber}`);
  const baseSha = asString(getPath(pr, 'base', 'sha'));
  const headSha = asString(getPath(pr, 'head', 'sha'));
  if (!baseSha || !isFullSha(baseSha)) throw identityError('malformed_base_sha', `Pull request ${prNumber} has a missing or malformed base SHA.`);
  if (!headSha || !isFullSha(headSha)) throw identityError('malformed_head_sha', `Pull request ${prNumber} has a missing or malformed head SHA.`);
  const commits = pr.commits;
  if (typeof commits !== 'number' || !Number.isInteger(commits) || commits < 1) {
    throw identityError('commit_count_missing', `Pull request ${prNumber} did not report a valid commit count; completeness cannot be verified.`);
  }
  const headRepo = asObject(getPath(pr, 'head', 'repo'));
  return {
    baseSha: baseSha.toLowerCase(),
    headSha: headSha.toLowerCase(),
    commits,
    headRepository: asString(headRepo?.full_name),
    fork: typeof headRepo?.fork === 'boolean' ? headRepo.fork : null,
  };
}

/**
 * Return the complete commit set of a pull request whose current head is
 * `expectedHead`. The PR metadata is read before and after listing commits so
 * a head that moves during discovery fails closed instead of mixing sets.
 */
async function validatedPullRequestCommits(
  options: CommitDiscoveryOptions,
  prNumber: number,
  expectedHead: string,
): Promise<{ shas: string[]; state: PullRequestState }> {
  const head = expectedHead.toLowerCase();
  const before = await readPullRequest(options, prNumber);
  if (before.headSha !== head) {
    throw identityError(
      'stale_head',
      `Pull request ${prNumber} head is now ${before.headSha}, but this run was triggered for ${head}. Refusing to evaluate or report on a different commit set; the run for the current head evaluates it.`,
    );
  }
  if (before.commits > PR_COMMITS_API_LIMIT) {
    throw new CommitTrustError(
      'COMMIT_LIMIT_EXCEEDED',
      `Pull request ${prNumber} has ${before.commits} commits, but GitHub's pull request commits API returns at most ${PR_COMMITS_API_LIMIT}. The complete set cannot be retrieved, so Commit Trust refuses to evaluate it; split the pull request.`,
      { details: { reason: 'github_api_limit', commits: before.commits, apiLimit: PR_COMMITS_API_LIMIT } },
    );
  }
  if (before.commits > options.maxCommits) {
    throw new CommitTrustError(
      'COMMIT_LIMIT_EXCEEDED',
      `Pull request ${prNumber} has ${before.commits} commits, more than max_commits=${options.maxCommits}. Commit Trust refuses to evaluate a partial commit set; raise limits.max_commits or split the pull request.`,
      { details: { maxCommits: options.maxCommits } },
    );
  }
  const shas = dedupe(await listPullRequestCommits(options, prNumber));
  if (shas.length !== before.commits) {
    throw identityError(
      'commit_count_mismatch',
      `Pull request ${prNumber} reports ${before.commits} commits but the commits API returned ${shas.length} distinct commits. Refusing to evaluate an incomplete or inconsistent set.`,
    );
  }
  if (!shas.includes(head)) {
    throw identityError('head_not_in_commit_set', `The commit list for pull request ${prNumber} does not contain its head ${head}.`);
  }
  const after = await readPullRequest(options, prNumber);
  if (after.headSha !== before.headSha || after.commits !== before.commits) {
    throw identityError(
      'head_changed_during_discovery',
      `Pull request ${prNumber} changed while its commits were being listed (head ${before.headSha} -> ${after.headSha}). Refusing to evaluate a set that may mix two heads.`,
    );
  }
  return { shas, state: before };
}

function pullRequestCandidate(pr: JsonValue | undefined, options: CommitDiscoveryOptions, headSha: string): number | null {
  const obj = asObject(pr);
  if (!obj || typeof obj.number !== 'number') return null;
  if (asString(getPath(obj, 'head', 'sha'))?.toLowerCase() !== headSha) return null;
  try {
    assertBaseRepository(getPath(obj, 'base', 'repo'), options, `Pull request ${obj.number}`);
  } catch {
    return null;
  }
  return obj.number;
}

function single(candidates: number[], where: string): number | null {
  const unique = [...new Set(candidates)];
  if (unique.length > 1) {
    throw identityError('ambiguous_pull_request', `${where} matches more than one pull request (${unique.join(', ')}); refusing to guess which commit set to verify.`);
  }
  return unique[0] ?? null;
}

interface CompareResponse {
  total_commits?: number;
  commits?: JsonValue[];
}

async function listCompareCommits(options: CommitDiscoveryOptions, before: string, after: string): Promise<string[]> {
  const { client, owner, repo, maxCommits } = options;
  const shas: string[] = [];
  let page = 1;
  let total: number | null = null;
  let next: string | null =
    `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/compare/${encodeURIComponent(before)}...${encodeURIComponent(after)}?per_page=${PER_PAGE}&page=1`;

  while (next) {
    const response = await client.get<CompareResponse>(next, { accept: 'application/vnd.github+json' });
    total = typeof response.data?.total_commits === 'number' ? response.data.total_commits : total;
    if (total !== null && total > maxCommits) {
      throw new CommitTrustError(
        'COMMIT_LIMIT_EXCEEDED',
        `The commit range contains ${total} commits, which exceeds max_commits=${maxCommits}. Refusing to evaluate a partial set.`,
        { details: { total, maxCommits } },
      );
    }
    for (const commit of asArray(response.data?.commits) ?? []) shas.push(requireApiSha(asObject(commit)?.sha, 'compare'));
    next = GitHubClient.parseNextLink(response.headers.get('link'));
    page += 1;
    if (page > 1000) throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', 'Compare pagination did not terminate');
  }

  if (total !== null && shas.length < total) {
    throw new CommitTrustError(
      'COMMIT_DISCOVERY_FAILED',
      `GitHub reported ${total} commits in the range but only ${shas.length} were returned. Refusing to evaluate an incomplete set.`,
    );
  }
  return shas;
}

/**
 * Resolve the exact commit set for this run. Every path either returns a
 * complete list or throws; a partial list is never silently accepted.
 */
export async function discoverCommits(options: CommitDiscoveryOptions): Promise<CommitDiscoveryResult> {
  const { eventName, payload, client, owner, repo, logger } = options;
  const notes: string[] = [];

  if (eventName === 'pull_request_target') {
    throw new CommitTrustError(
      'UNSUPPORTED_EVENT',
      'pull_request_target is intentionally unsupported: it runs in a privileged context with a repository-write token. Use pull_request for the untrusted stage and workflow_run for the privileged gate.',
    );
  }

  const explicit = parseShaList(options.commitShasInput);
  if (explicit.length > 0) {
    const manualEvents = new Set(['workflow_dispatch', 'schedule', 'repository_dispatch']);
    if (!manualEvents.has(eventName)) {
      throw new CommitTrustError(
        'INPUT_INVALID',
        `commit-shas is not supported for ${eventName} events because it can omit commits from the event-derived set. Use it only with workflow_dispatch, schedule or repository_dispatch.`,
      );
    }
    if (explicit.length > options.maxCommits) {
      throw new CommitTrustError('COMMIT_LIMIT_EXCEEDED', `commit-shas contains ${explicit.length} commits, exceeding max_commits=${options.maxCommits}`);
    }
    return {
      shas: dedupe(explicit),
      source: 'commit_shas_input',
      baseSha: options.dispatchBase ?? null,
      headSha: options.dispatchHead ?? null,
      pullRequestNumber: getPullRequestNumber(payload),
      notes,
      excluded: [],
    };
  }

  if (eventName === 'pull_request') {
    const prNumber = getPullRequestNumber(payload);
    if (!prNumber) throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', 'pull_request event is missing pull_request.number');
    assertBaseRepository(getPath(payload, 'pull_request', 'base', 'repo'), options, `The pull_request event for #${prNumber}`);
    const baseSha = asString(getPath(payload, 'pull_request', 'base', 'sha'));
    const headSha = asString(getPath(payload, 'pull_request', 'head', 'sha'));
    if (!baseSha || !isFullSha(baseSha)) throw identityError('malformed_base_sha', 'pull_request event has a missing or malformed base SHA.');
    if (!headSha || !isFullSha(headSha)) throw identityError('malformed_head_sha', 'pull_request event has a missing or malformed head SHA.');
    const { shas, state } = await validatedPullRequestCommits(options, prNumber, headSha);
    logger.debug('Discovered pull request commits', { prNumber, count: shas.length });
    return {
      shas,
      source: 'pull_request_commits_api',
      baseSha,
      headSha: state.headSha,
      pullRequestNumber: prNumber,
      notes: ['Commit set came from the pull request commits API, not from the checked-out git history.'],
      excluded: [],
      pullRequestOrigin: { headRepository: state.headRepository, fork: state.fork },
    };
  }

  if (eventName === 'workflow_run') {
    const rawHead = asString(getPath(payload, 'workflow_run', 'head_sha'));
    if (!rawHead || !isFullSha(rawHead)) throw identityError('malformed_head_sha', 'workflow_run event has a missing or malformed head_sha.');
    const headSha = rawHead.toLowerCase();
    const runRepository = asString(getPath(payload, 'workflow_run', 'repository', 'full_name'));
    if (!isRepo(runRepository, owner, repo)) {
      throw identityError('base_repository_mismatch', `workflow_run belongs to ${runRepository ?? 'an unknown repository'}, not ${owner}/${repo}.`);
    }
    // Only PRs that target this repository and whose head is the triggering commit count.
    let prNumber = single(
      (asArray(getPath(payload, 'workflow_run', 'pull_requests')) ?? [])
        .map((pr) => pullRequestCandidate(pr, options, headSha))
        .filter((n): n is number => n !== null),
      'workflow_run.pull_requests',
    );
    if (!prNumber) {
      const response = await client.get<JsonValue[]>(
        `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(headSha)}/pulls`,
        { accept: 'application/vnd.github+json' },
      );
      prNumber = single(
        (asArray(response.data) ?? [])
          .filter((pr) => asObject(pr)?.state === 'open')
          .map((pr) => pullRequestCandidate(pr, options, headSha))
          .filter((n): n is number => n !== null),
        `Head commit ${headSha}`,
      );
      if (prNumber) notes.push('Pull request resolved from the head commit because workflow_run did not include it.');
    }
    if (prNumber) {
      const { shas, state } = await validatedPullRequestCommits(options, prNumber, headSha);
      return {
        shas,
        source: 'pull_request_commits_api',
        baseSha: state.baseSha,
        headSha,
        pullRequestNumber: prNumber,
        notes,
        excluded: [],
        pullRequestOrigin: { headRepository: state.headRepository, fork: state.fork },
      };
    }
    const triggeringEvent = asString(getPath(payload, 'workflow_run', 'event'));
    if (triggeringEvent === 'pull_request' || triggeringEvent === 'pull_request_target') {
      throw identityError(
        'pull_request_unresolved',
        `workflow_run was triggered by ${triggeringEvent} but exactly one open pull request in ${owner}/${repo} with head ${headSha} could not be identified. Refusing to fall back to the head commit alone.`,
      );
    }
    notes.push('No pull request was found; evaluating the workflow_run head commit only.');
    return {
      shas: [headSha.toLowerCase()],
      source: 'head_only',
      baseSha: null,
      headSha,
      pullRequestNumber: null,
      notes,
      excluded: [],
    };
  }

  if (eventName === 'push') {
    const before = asString(getPath(payload, 'before'));
    const after = asString(getPath(payload, 'after'));
    if (!after || !isFullSha(after)) {
      throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', 'push event is missing a valid after SHA');
    }
    if (before && isFullSha(before) && !isZeroSha(before)) {
      const shas = await listCompareCommits(options, before, after);
      return { shas: dedupe(shas), source: 'compare_api', baseSha: before, headSha: after, pullRequestNumber: null, notes, excluded: [] };
    }

    const payloadCommits = asArray(getPath(payload, 'commits')) ?? [];
    const eventShas = payloadCommits
      .map((commit) => asString(asObject(commit)?.id))
      .filter((sha): sha is string => Boolean(sha && isFullSha(sha)));
    if (eventShas.length >= 20) {
      throw new CommitTrustError(
        'COMMIT_DISCOVERY_FAILED',
        'This push created a branch and GitHub truncated the commit list at 20. Pass the full commit range explicitly via commit-shas, or push through a pull request.',
      );
    }
    if (eventShas.length > 0) {
      notes.push('New branch push: commit set came from the event payload.');
      return { shas: dedupe(eventShas), source: 'event_payload', baseSha: null, headSha: after, pullRequestNumber: null, notes, excluded: [] };
    }
    notes.push('Push event contained no commit list; evaluating the pushed head commit only.');
    return { shas: [after.toLowerCase()], source: 'head_only', baseSha: null, headSha: after, pullRequestNumber: null, notes, excluded: [] };
  }

  if (eventName === 'merge_group') {
    const baseSha = asString(getPath(payload, 'merge_group', 'base_sha'));
    const headSha = asString(getPath(payload, 'merge_group', 'head_sha'));
    if (!baseSha || !headSha || !isFullSha(baseSha) || !isFullSha(headSha)) {
      throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', 'merge_group event is missing base_sha or head_sha');
    }
    const shas = await listCompareCommits(options, baseSha, headSha);
    return { shas: dedupe(shas), source: 'compare_api', baseSha, headSha, pullRequestNumber: null, notes, excluded: [] };
  }

  if (eventName === 'workflow_dispatch' || eventName === 'schedule' || eventName === 'repository_dispatch') {
    const base = options.dispatchBase ?? null;
    const head = options.dispatchHead ?? null;
    if (base && head && isFullSha(base) && isFullSha(head)) {
      const shas = await listCompareCommits(options, base, head);
      return { shas: dedupe(shas), source: 'compare_api', baseSha: base, headSha: head, pullRequestNumber: null, notes, excluded: [] };
    }
    if (head && isFullSha(head)) {
      return { shas: [head.toLowerCase()], source: 'head_only', baseSha: null, headSha: head, pullRequestNumber: null, notes, excluded: [] };
    }
    throw new CommitTrustError(
      'COMMIT_DISCOVERY_FAILED',
      `${eventName} requires commit-shas or base/head dispatch inputs; refusing to guess which commits to verify.`,
    );
  }

  throw new CommitTrustError(
    'UNSUPPORTED_EVENT',
    `Event ${eventName} is not supported for automatic commit discovery. Pass commit-shas explicitly, or use pull_request, push, merge_group or workflow_dispatch.`,
  );
}

export interface GithubCommitDetail {
  sha: string;
  node_id?: string;
  html_url?: string;
  commit: {
    message: string;
    author: { name: string | null; email: string | null; date: string | null } | null;
    committer: { name: string | null; email: string | null; date: string | null } | null;
    verification?: {
      verified: boolean;
      reason: string;
      signature: string | null;
      payload: string | null;
      verified_at: string | null;
    } | null;
  };
  author: { login?: string; id?: number; type?: string; html_url?: string } | null;
  committer: { login?: string; id?: number; type?: string; html_url?: string } | null;
  parents: Array<{ sha: string }>;
}

export async function fetchCommitDetail(client: GitHubClient, owner: string, repo: string, sha: string): Promise<GithubCommitDetail> {
  const response = await client.get<GithubCommitDetail>(
    `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(sha)}`,
    { accept: 'application/vnd.github+json' },
  );
  if (!response.data || typeof response.data !== 'object' || response.data.sha !== sha) {
    throw new CommitTrustError('COMMIT_DISCOVERY_FAILED', `GitHub returned commit data that does not match the requested SHA ${sha}`);
  }
  return response.data;
}

export async function fetchCommitDetails(
  client: GitHubClient,
  owner: string,
  repo: string,
  shas: string[],
  concurrency: number,
): Promise<{ details: Map<string, GithubCommitDetail>; errors: Map<string, string> }> {
  const details = new Map<string, GithubCommitDetail>();
  const errors = new Map<string, string>();
  const queue = [...shas];
  const workers = Array.from({ length: Math.min(Math.max(concurrency, 1), 8) }, async () => {
    for (;;) {
      const sha = queue.shift();
      if (!sha) return;
      try {
        details.set(sha, await fetchCommitDetail(client, owner, repo, sha));
      } catch (error) {
        errors.set(sha, errorMessage(error));
      }
    }
  });
  await Promise.all(workers);
  return { details, errors };
}
