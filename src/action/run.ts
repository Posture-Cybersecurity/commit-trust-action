import { appendFileSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { CommitTrustError, errorMessage } from '../errors.js';
import { Redactor } from '../redact.js';
import { escapeWorkflowData, Logger } from '../logger.js';
import { parseInputs, appCredentialState, type RawInputs } from './inputs.js';
import { asString, getPath, isFullSha, isZeroSha, parseJson, type JsonValue } from '../lib/json.js';
import { GitHubClient } from '../github/client.js';
import { createInstallationClient } from '../github/app.js';
import { MembershipChecker } from '../github/membership.js';
import { TeamAuthorizer } from '../github/team.js';
import { discoverCommits, fetchCommitDetails, type CommitDiscoveryResult, type GithubCommitDetail } from '../github/commits.js';
import { loadPolicy } from '../config/load.js';
import type { CommitTrustPolicy, LoadedPolicy } from '../config/types.js';
import { engineSelection, summarize } from '../policy/engine.js';
import { DomainVerifier } from '../domain/verify.js';
import { createDnsResolver, type DnsResolver } from '../domain/dns.js';
import { evaluateCommit } from '../verify/evaluate.js';
import { buildRunReport, renderSummaryMarkdown, writeErrorReport, writeReports, type RunContext, type RunReport } from '../report/report.js';
import type { CommitReport } from '../types.js';
import { failedRequiredFor } from '../policy/engine.js';

export interface RunDependencies {
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  dnsResolver?: DnsResolver;
  sleepImpl?: (ms: number) => Promise<void>;
  /** Sink for logs and workflow commands. Defaults to stdout. */
  stdout?: (text: string) => void;
}

export interface RunResult {
  exitCode: number;
  report: RunReport | null;
}

function requireRepository(env: NodeJS.ProcessEnv): { owner: string; name: string; slug: string } {
  const slug = env.GITHUB_REPOSITORY ?? '';
  const match = /^([A-Za-z0-9_.-]{1,100})\/([A-Za-z0-9_.-]{1,100})$/.exec(slug);
  if (!match?.[1] || !match[2]) {
    throw new CommitTrustError('INPUT_INVALID', 'GITHUB_REPOSITORY is missing or malformed; Commit Trust must run inside GitHub Actions');
  }
  return { owner: match[1], name: match[2], slug };
}

function repositoryIdFrom(env: NodeJS.ProcessEnv): number | null {
  const raw = env.GITHUB_REPOSITORY_ID;
  if (raw === undefined || raw === '') return null;
  if (!/^[1-9][0-9]{0,15}$/.test(raw)) throw new CommitTrustError('INPUT_INVALID', 'GITHUB_REPOSITORY_ID is malformed');
  return Number(raw);
}

function readEventPayload(env: NodeJS.ProcessEnv): JsonValue {
  const eventPath = env.GITHUB_EVENT_PATH;
  if (!eventPath) return null;
  try {
    return parseJson(readFileSync(eventPath, 'utf8'), 'the GitHub event payload');
  } catch (error) {
    throw new CommitTrustError('INPUT_INVALID', `Could not read the GitHub event payload: ${errorMessage(error)}`, { cause: error });
  }
}

function buildContext(
  env: NodeJS.ProcessEnv,
  repository: { owner: string; name: string; slug: string },
  eventName: string,
  discovery: CommitDiscoveryResult | null,
): RunContext {
  return {
    repository: repository.slug,
    repositoryOwner: repository.owner,
    repositoryName: repository.name,
    eventName,
    ref: env.GITHUB_REF ?? null,
    sha: env.GITHUB_SHA ?? null,
    workflow: env.GITHUB_WORKFLOW ?? null,
    runId: env.GITHUB_RUN_ID ?? null,
    runAttempt: env.GITHUB_RUN_ATTEMPT ?? null,
    actor: env.GITHUB_ACTOR ?? null,
    pullRequestNumber: discovery?.pullRequestNumber ?? null,
    baseSha: discovery?.baseSha ?? null,
    headSha: discovery?.headSha ?? null,
    commitDiscovery: discovery ? `${discovery.source} (${discovery.shas.length} commits)` : '',
    excludedCommits: discovery?.excluded ?? [],
    ...(discovery?.pullRequestOrigin ? { pullRequestOrigin: discovery.pullRequestOrigin } : {}),
  };
}

function writeOutput(name: string, value: string, env: NodeJS.ProcessEnv, write: (text: string) => void): void {
  const file = env.GITHUB_OUTPUT;
  if (!file) {
    write(`::debug::output ${name}=${escapeWorkflowData(value)}\n`);
    return;
  }
  const delimiter = `ghadelimiter_${Math.random().toString(36).slice(2)}`;
  appendFileSync(file, `${name}<<${delimiter}\n${value}\n${delimiter}\n`, 'utf8');
}

function writeStepSummary(markdown: string, env: NodeJS.ProcessEnv): void {
  const file = env.GITHUB_STEP_SUMMARY;
  if (!file) return;
  const maxLength = 900_000;
  const content = markdown.length > maxLength ? `${markdown.slice(0, maxLength)}\n\n_Summary truncated._\n` : markdown;
  appendFileSync(file, `${content}\n`, 'utf8');
}

function unavailableCommitReport(sha: string, message: string, policy: CommitTrustPolicy): CommitReport {
  const checks = [
    {
      id: 'commit.fetch',
      engine: 'signature' as const,
      subject: sha,
      status: 'unavailable' as const,
      code: 'COMMIT_FETCH_FAILED',
      failureKey: 'verification_unavailable',
      message: `Commit data could not be retrieved: ${message}`,
    },
  ];
  return {
    sha,
    shortSha: sha.slice(0, 12),
    url: null,
    subject: '',
    parents: [],
    isMergeCommit: false,
    author: { name: null, email: null, date: null, actor: { login: null, id: null, type: null } },
    committer: { name: null, email: null, date: null, actor: { login: null, id: null, type: null } },
    signature: {
      category: 'VERIFICATION_UNAVAILABLE',
      verified: false,
      githubReason: null,
      type: 'unknown',
      typeSource: 'unavailable',
      verifiedAt: null,
      signedAuthorEmail: null,
      source: 'unavailable',
      notes: ['Commit data unavailable.'],
    },
    identity: { author: null, committer: null, signer: null },
    domains: [],
    membership: [],
    checks,
    failedRequired: failedRequiredFor(checks, policy),
    outcome: 'failed',
  };
}

export async function runAction(deps: RunDependencies = {}): Promise<RunResult> {
  const env = deps.env ?? process.env;
  const write = deps.stdout ?? ((text: string) => process.stdout.write(text));
  const startedAt = Date.now();
  const redactor = new Redactor();

  // Mask raw secrets with GitHub's log command before anything else is printed.
  for (const value of [env['INPUT_GITHUB-TOKEN'], env.GITHUB_TOKEN, env['INPUT_GITHUB-APP-PRIVATE-KEY']]) {
    if (value) {
      redactor.register(value);
      Logger.mask(value, write);
    }
  }

  const logger = new Logger(redactor, String(env.INPUT_DEBUG ?? '').toLowerCase() === 'true', write);
  const eventName = env.GITHUB_EVENT_NAME ?? '';
  const repository = requireRepository(env);
  const warnings: string[] = [];
  const errors: Array<{ code: string; message: string }> = [];
  let inputs: RawInputs | null = null;
  let loaded: LoadedPolicy | null = null;
  let discovery: CommitDiscoveryResult | null = null;
  let context = buildContext(env, repository, eventName, null);
  let enforcement: 'audit' | 'enforce' = 'audit';
  let reportPath = '_commit-trust';

  try {
    inputs = parseInputs(env);
    logger.setDebug(inputs.debug);
    reportPath = inputs.reportPath;

    if (eventName === 'pull_request_target') {
      throw new CommitTrustError(
        'UNSUPPORTED_EVENT',
        'pull_request_target is intentionally unsupported: it runs in a privileged context with a repository-write token. Use pull_request for the untrusted stage and workflow_run for the privileged gate.',
      );
    }

    const payload = readEventPayload(env);
    const isPullRequestEvent = eventName === 'pull_request' || eventName === 'pull_request_target';
    const pushBase = eventName === 'push' ? asString(getPath(payload, 'before')) : null;
    const baseSha = isPullRequestEvent
      ? asString(getPath(payload, 'pull_request', 'base', 'sha'))
      : eventName === 'merge_group'
        ? asString(getPath(payload, 'merge_group', 'base_sha'))
        : pushBase && isFullSha(pushBase) && !isZeroSha(pushBase)
          ? pushBase
          : null;

    logger.info('Commit Trust starting', {
      version: env.GITHUB_ACTION_REF ?? 'unknown',
      event: eventName,
      repository: repository.slug,
    });

    const needsRemotePolicy = inputs.policySource !== 'file';
    if (!inputs.githubToken && (needsRemotePolicy || isPullRequestEvent)) {
      throw new CommitTrustError(
        'CREDENTIALS_MISSING',
        'github-token is required to read commit verification data. Pass secrets.GITHUB_TOKEN or a token with contents:read and pull-requests:read.',
      );
    }

    const client = new GitHubClient({
      token: inputs.githubToken,
      apiBaseUrl: env.GITHUB_API_URL,
      userAgent: 'commit-trust-action',
      timeoutMs: inputs.apiTimeoutMs ?? 15_000,
      // Policy limits may lower this after the policy is read.
      maxRequests: inputs.maxApiRequests ?? 5000,
      retries: inputs.retries ?? 2,
      logger,
      fetchImpl: deps.fetchImpl,
      sleepImpl: deps.sleepImpl,
    });

    const needsDefaultBranch = inputs.policySource === 'base-ref' && !isPullRequestEvent && !(eventName === 'push' && baseSha);
    let defaultBranch: string | null = null;
    if (needsDefaultBranch) {
      const repoResponse = await client.get<{ default_branch?: string }>(
        `/repos/${encodeURIComponent(repository.owner)}/${encodeURIComponent(repository.name)}`,
      );
      defaultBranch = repoResponse.data?.default_branch ?? null;
      if (!defaultBranch) throw new CommitTrustError('CONFIG_NOT_FOUND', 'Could not resolve the repository default branch for the trusted policy');
    }

    loaded = await loadPolicy(
      {
        policyFile: inputs.policyFile,
        policySource: inputs.policySource,
        eventName,
        isPullRequestEvent,
        baseSha,
        repositoryOwner: repository.owner,
        repositoryName: repository.name,
        workspacePath: env.GITHUB_WORKSPACE ?? process.cwd(),
        defaultBranch,
        readFile: (absolutePath) => readFileSync(absolutePath, 'utf8'),
      },
      inputs.githubToken ? client : null,
    );

    const policy = loaded.policy;
    enforcement = inputs.enforcement ?? policy.policy.enforcement;
    // The enforcement input can turn an audit policy into an enforcing run, which policy validation cannot see (review finding R4-1).
    if (enforcement === 'enforce' && !policy.pullRequests.includeMergeCommits) {
      throw new CommitTrustError(
        'CONFIG_INVALID',
        'pull_requests.include_merge_commits cannot be false when the run enforces: a skipped merge commit could carry unverified changes',
      );
    }
    const limits = {
      maxCommits: inputs.maxCommits ?? policy.limits.maxCommits,
      maxApiRequests: inputs.maxApiRequests ?? policy.limits.maxApiRequests,
      apiTimeoutMs: inputs.apiTimeoutMs ?? policy.limits.apiTimeoutMs,
      dnsTimeoutMs: inputs.dnsTimeoutMs ?? policy.limits.dnsTimeoutMs,
    };
    client.constrainRequests(limits.maxApiRequests);
    warnings.push(...loaded.metadata.warnings);
    if (!loaded.metadata.trustedForPullRequests && isPullRequestEvent) {
      throw new CommitTrustError('CONFIG_UNSAFE_SOURCE', 'The resolved policy source is not trusted for pull requests; refusing to proceed');
    }

    const selection = engineSelection(inputs.engines);
    if (selection.delegated.length > 0) {
      warnings.push(
        `Engines delegated in this run: ${selection.delegated.join(', ')}. Required delegated engines make the result "partial" and are treated as a failure in enforce mode.`,
      );
    }

    discovery = await discoverCommits({
      eventName,
      payload,
      owner: repository.owner,
      repo: repository.name,
      repositoryId: repositoryIdFrom(env),
      client,
      maxCommits: limits.maxCommits,
      logger,
      commitShasInput: inputs.commitShas ?? undefined,
      dispatchBase: asString(getPath(payload, 'inputs', 'base')),
      dispatchHead: asString(getPath(payload, 'inputs', 'head')),
    });
    context = buildContext(env, repository, eventName, discovery);
    warnings.push(...discovery.notes);

    // ---- Fetch commit details ----
    const { details, errors: fetchErrors } = await fetchCommitDetails(
      client,
      repository.owner,
      repository.name,
      discovery.shas,
      policy.limits.concurrency,
    );

    // ---- Membership client (customer-owned GitHub App) ----
    let membershipClient: GitHubClient | null = null;
    let membershipUnavailableReason: string | undefined;
    const teamAuthorization = policy.developerAuthorization.required && policy.developerAuthorization.model === 'github_team';
    const membershipNeeded = (policy.githubMembership.required || teamAuthorization) && selection.executed.includes('membership');
    const credentials = appCredentialState(inputs);
    if (membershipNeeded && !credentials.complete) {
      membershipUnavailableReason = `GitHub App credentials are missing (${credentials.missing.join(', ')}). Membership cannot be verified.`;
      warnings.push(membershipUnavailableReason);
    } else if (membershipNeeded && credentials.complete && inputs.appId && inputs.appInstallationId && inputs.appPrivateKey) {
      try {
        const installation = await createInstallationClient(
          { appId: inputs.appId, installationId: inputs.appInstallationId, privateKey: inputs.appPrivateKey },
          {
            apiBaseUrl: env.GITHUB_API_URL,
            timeoutMs: limits.apiTimeoutMs,
            maxRequests: appRequestBudget(policy, details.values(), limits.maxApiRequests, inputs.retries ?? policy.limits.retries),
            retries: inputs.retries ?? policy.limits.retries,
            logger,
            redactor,
            fetchImpl: deps.fetchImpl,
          },
        );
        membershipClient = installation.client;
      } catch (error) {
        membershipUnavailableReason = `GitHub App authentication failed: ${errorMessage(error)}. Membership cannot be verified.`;
        warnings.push(membershipUnavailableReason);
        logger.warning('GitHub App authentication failed; membership will be reported unavailable', { reason: errorMessage(error) });
      }
    }

    const membership = new MembershipChecker({
      client: membershipClient,
      policy,
      logger,
      unavailableReason: membershipUnavailableReason,
    });
    const teamAuthorizer =
      teamAuthorization && policy.developerAuthorization.githubTeam.organization && policy.developerAuthorization.githubTeam.team
        ? new TeamAuthorizer({
            client: membershipClient,
            organization: policy.developerAuthorization.githubTeam.organization,
            team: policy.developerAuthorization.githubTeam.team,
            logger,
            unavailableReason: membershipUnavailableReason,
          })
        : null;
    const domainVerifier = new DomainVerifier({
      resolver: deps.dnsResolver ?? createDnsResolver(limits.dnsTimeoutMs),
      policy,
      logger,
    });

    const evaluated: CommitReport[] = [];
    const excluded = [...discovery.excluded];
    for (const sha of discovery.shas) {
      if (Date.now() - startedAt > inputs.overallTimeoutMs) {
        throw new CommitTrustError('TIMEOUT', `Overall processing timeout of ${inputs.overallTimeoutMs}ms was exceeded`);
      }
      const detail: GithubCommitDetail | undefined = details.get(sha);
      if (!detail) {
        evaluated.push(unavailableCommitReport(sha, fetchErrors.get(sha) ?? 'unknown error', policy));
        continue;
      }
      if (detail.parents.length > 1 && !policy.pullRequests.includeMergeCommits) {
        excluded.push({ sha, reason: 'merge commit excluded by policy (pull_requests.include_merge_commits=false)' });
        continue;
      }
      evaluated.push(
        await evaluateCommit({
          detail,
          policy,
          selection,
          domainVerifier,
          membership,
          membershipUnavailableReason,
          teamAuthorizer,
        }),
      );
    }
    discovery.excluded = excluded;
    context = buildContext(env, repository, eventName, discovery);

    const summary = summarize({
      commits: evaluated,
      policy,
      selection,
      excludedCount: excluded.length,
      runError: false,
    });

    if (summary.result === 'partial') {
      warnings.push(
        `Required engines were delegated (${summary.delegatedEngines.join(', ')}). This run is partial: another stage must complete those checks and branch protection must cover it.`,
      );
    }
    if (summary.result === 'failed' && enforcement === 'audit') {
      warnings.push('Audit mode: violations were reported but the job exits successfully. Dependent jobs are not blocked.');
    }
    if (summary.notEnforcedChecks > 0) {
      warnings.push(
        `Not enforced: ${summary.notEnforcedChecks} check(s) did not meet the policy but are set to "warn" or "ignore" in failure_policy, so they did not fail this run.`,
      );
    }
    if (excluded.length > 0) warnings.push(`${excluded.length} commit(s) were excluded: ${excluded.map((entry) => entry.sha.slice(0, 12)).join(', ')}`);

    const report = buildRunReport({
      context,
      policyMetadata: loaded.metadata,
      enforcement,
      selection,
      limits,
      commits: evaluated,
      summary,
      warnings,
      errors,
      durationMs: Date.now() - startedAt,
      policy,
    });
    redactReportSecrets(report, redactor);
    const written = writeReports(report, inputs.reportFormat, inputs.reportPath, env.GITHUB_WORKSPACE);
    logger.info('Commit Trust result', {
      result: summary.result,
      commits: summary.commits,
      failedCommits: summary.failedCommits,
      requiredFailures: summary.requiredFailures,
      report: written.jsonPath,
    });
    writeStepSummary(renderSummaryMarkdown(report), env);

    const exitCode = exitCodeFor(summary.result, enforcement);
    writeOutput('result', summary.result, env, write);
    writeOutput('verified', String(summary.result === 'passed'), env, write);
    writeOutput('failed', String(summary.result === 'failed' || summary.result === 'error'), env, write);
    writeOutput('total-commits', String(summary.commits), env, write);
    writeOutput('verified-commits', String(summary.verifiedCommits), env, write);
    writeOutput('failed-commits', String(summary.failedCommits), env, write);
    writeOutput('skipped-checks', String(summary.checks.skipped + summary.checks.delegated), env, write);
    writeOutput('report-path', written.jsonPath, env, write);

    // A status is only meaningful on a commit whose own commit set was evaluated here.
    const statusTargetEvaluated = Boolean(discovery.headSha && discovery.shas.includes(discovery.headSha.toLowerCase()));
    if (inputs.postStatus && discovery.headSha && !statusTargetEvaluated) {
      logger.warning('Not posting a commit status: the head commit is not part of the evaluated commit set', { headSha: discovery.headSha });
    }
    if (inputs.postStatus && discovery.headSha && isFullSha(discovery.headSha) && statusTargetEvaluated) {
      await postCommitStatus({
        client,
        owner: repository.owner,
        repo: repository.name,
        sha: discovery.headSha,
        state: summary.result === 'passed' ? 'success' : summary.result === 'partial' ? 'failure' : 'failure',
        context: inputs.statusContext,
        description:
          summary.result === 'passed'
            ? `Commit Trust passed (${summary.commits} commits)${summary.notEnforcedChecks > 0 ? `, ${summary.notEnforcedChecks} check(s) not enforced` : ''}`
            : `Commit Trust ${summary.result}: ${summary.requiredFailures} required failure(s)`,
        logger,
      });
    }

    if (exitCode !== 0) {
      write(
        `::error::${escapeWorkflowData(
          `Commit Trust ${summary.result}: ${summary.requiredFailures} required check failure(s) across ${summary.failedCommits} commit(s). See the job summary and ${written.jsonPath}.`,
        )}\n`,
      );
    } else if (summary.result === 'failed') {
      write(`::warning::Commit Trust found violations but is running in audit mode.\n`);
    } else if (summary.result === 'partial') {
      write(`::warning::Commit Trust completed only a partial verification (delegated engines).\n`);
    } else if (summary.notEnforcedChecks > 0) {
      write(
        `::warning::${escapeWorkflowData(`Commit Trust passed for ${summary.commits} commit(s), but ${summary.notEnforcedChecks} check(s) set to "warn" or "ignore" were not enforced.`)}\n`,
      );
    } else {
      write(`::notice::Commit Trust passed for ${summary.commits} commit(s).\n`);
    }

    return { exitCode, report };
  } catch (error) {
    const code = error instanceof CommitTrustError ? error.code : 'INTERNAL_ERROR';
    const message = redactor.redact(errorMessage(error));
    logger.error(`Commit Trust failed to run: ${message}`, { code });
    errors.push({ code, message });

    try {
      writeErrorReport({
        context,
        policyMetadata: loaded?.metadata ?? null,
        enforcement,
        error: { code, message },
        format: inputs?.reportFormat ?? 'json',
        directory: reportPath,
        durationMs: Date.now() - startedAt,
        workspacePath: env.GITHUB_WORKSPACE,
        redact: (text) => redactor.redact(text),
      });
    } catch (reportError) {
      logger.error(`Could not write the error report: ${errorMessage(reportError)}`);
    }
    writeOutput('result', 'error', env, write);
    writeOutput('verified', 'false', env, write);
    writeOutput('failed', 'true', env, write);
    writeOutput('total-commits', '0', env, write);
    writeOutput('verified-commits', '0', env, write);
    writeOutput('failed-commits', '0', env, write);
    writeOutput('skipped-checks', '0', env, write);
    writeOutput('report-path', path.join(env.GITHUB_WORKSPACE ?? process.cwd(), reportPath, 'commit-trust-report.json'), env, write);
    try {
      writeStepSummary(`## Commit Trust — 🛑 ERROR\n\n**${code}** — ${message}\n`, env);
    } catch {
      /* the summary is best-effort */
    }
    return { exitCode: 1, report: null };
  }
}

/**
 * Request budget for the GitHub App client. It covers every planned membership
 * and team lookup for the distinct accounts in this run, with room for each to
 * be retried. It is never below the v0.1.0 fixed budget of 50 and never above
 * limits.max_api_requests. Exceeding it still fails closed.
 */
export function appRequestBudget(
  policy: CommitTrustPolicy,
  details: Iterable<GithubCommitDetail>,
  maxApiRequests: number,
  retries: number,
): number {
  const logins = new Set<string>();
  for (const detail of details) {
    if (policy.identity.verifyAuthor && detail.author?.login) logins.add(detail.author.login.toLowerCase());
    // The signer role uses the committer's account.
    if ((policy.identity.verifyCommitter || policy.identity.verifySigner) && detail.committer?.login) logins.add(detail.committer.login.toLowerCase());
  }
  const team = policy.developerAuthorization.required && policy.developerAuthorization.model === 'github_team' ? 1 : 0;
  const perLogin = (policy.githubMembership.required ? 1 + policy.githubMembership.teams.length : 0) + team;
  const planned = logins.size * perLogin + team;
  return Math.min(maxApiRequests, Math.max(50, planned * (1 + Math.max(0, retries))));
}

export function exitCodeFor(result: RunReport['summary']['result'], enforcement: 'audit' | 'enforce'): number {
  if (result === 'error') return 1;
  if (result === 'passed') return 0;
  if (enforcement === 'enforce') return 1;
  return 0;
}

function redactReportSecrets(report: RunReport, redactor: Redactor): void {
  // Defensive pass: redaction happens before serialisation in normal flow; this
  // guards against a future field that accidentally carries a secret.
  const walk = (value: unknown): void => {
    if (!value || typeof value !== 'object') return;
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (typeof item === 'string') {
        (value as Record<string, unknown>)[key] = redactor.redact(item);
      } else {
        walk(item);
      }
    }
  };
  walk(report);
}

async function postCommitStatus(input: {
  client: GitHubClient;
  owner: string;
  repo: string;
  sha: string;
  state: 'success' | 'failure';
  context: string;
  description: string;
  logger: Logger;
}): Promise<void> {
  try {
    await input.client.post(
      `/repos/${encodeURIComponent(input.owner)}/${encodeURIComponent(input.repo)}/statuses/${encodeURIComponent(input.sha)}`,
      {
        state: input.state,
        context: input.context,
        description: input.description.slice(0, 140),
      },
      { budgetExempt: true },
    );
    input.logger.info(`Posted commit status ${input.context}=${input.state}`, { sha: input.sha.slice(0, 12) });
  } catch (error) {
    input.logger.warning(`Could not post the commit status: ${errorMessage(error)}`);
  }
}
