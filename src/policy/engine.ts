import type { CommitTrustPolicy, EngineSelection } from '../config/types.js';
import type { CheckCounts, CheckResult, CommitReport, EngineId, RunSummary } from '../types.js';
import { ENGINE_IDS } from '../types.js';

export function isFailure(check: CheckResult, policy: CommitTrustPolicy): boolean {
  if (check.status === 'failed') return true;
  if (check.status !== 'unavailable') return false;
  const action = check.failureKey ? policy.failurePolicy[check.failureKey] : 'fail';
  return (action ?? 'fail') === 'fail';
}

/** A check that did not meet the policy but did not fail the run because its failure action is "warn" or "ignore". */
export function isNotEnforced(check: CheckResult, policy: CommitTrustPolicy): boolean {
  if (check.status === 'warned') return true;
  if (check.status === 'unavailable') return !isFailure(check, policy);
  // "ignore" is reported as skipped with its failure key kept; other skips carry no key, or one that cannot be "ignore" (verification_unavailable).
  return check.status === 'skipped' && check.failureKey !== undefined && policy.failurePolicy[check.failureKey] === 'ignore';
}

export function countChecks(checks: CheckResult[]): CheckCounts {
  const counts: CheckCounts = { passed: 0, failed: 0, warned: 0, skipped: 0, delegated: 0, unavailable: 0 };
  for (const check of checks) counts[check.status] += 1;
  return counts;
}

export function failedRequiredFor(checks: CheckResult[], policy: CommitTrustPolicy): number {
  return checks.filter((check) => isFailure(check, policy)).length;
}

export function requiredEngines(policy: CommitTrustPolicy): EngineId[] {
  const required: EngineId[] = [];
  if (policy.signatures.required) required.push('signature');
  if (policy.identity.verifyAuthor || policy.identity.verifyCommitter || policy.identity.verifySigner) {
    if (policy.identity.requireVerifiedGithubIdentity || policy.identity.requireGithubAccount) required.push('identity');
  }
  if (policy.domainVerification.required) required.push('domain');
  if (policy.githubMembership.required) required.push('membership');
  if (policy.developerAuthorization.required) {
    // Authorisation reads identities from the identity engine; Model C also needs the App client of the membership engine.
    if (!required.includes('identity')) required.push('identity');
    if (policy.developerAuthorization.model === 'github_team' && !required.includes('membership')) required.push('membership');
  }
  return required;
}

export interface SummaryInput {
  commits: CommitReport[];
  policy: CommitTrustPolicy;
  selection: EngineSelection;
  excludedCount: number;
  runError: boolean;
}

export function summarize(input: SummaryInput): RunSummary {
  const checks = input.commits.flatMap((commit) => commit.checks);
  const counts = countChecks(checks);
  const requiredFailures = input.commits.reduce((total, commit) => total + commit.failedRequired, 0);
  const failedCommits = input.commits.filter((commit) => commit.failedRequired > 0).length;
  const delegated = input.selection.delegated;
  const requiredDelegated = delegated.filter((engine) => requiredEngines(input.policy).includes(engine));

  let result: RunSummary['result'];
  if (input.runError) {
    result = 'error';
  } else if (requiredFailures > 0) {
    result = 'failed';
  } else if (requiredDelegated.length > 0) {
    result = 'partial';
  } else if (input.commits.length === 0) {
    result = 'error';
  } else {
    result = 'passed';
  }

  return {
    result,
    commits: input.commits.length,
    verifiedCommits: input.commits.filter((commit) => commit.failedRequired === 0).length,
    failedCommits,
    checks: counts,
    requiredFailures,
    notEnforcedChecks: checks.filter((check) => isNotEnforced(check, input.policy)).length,
    delegatedEngines: requiredDelegated,
  };
}

export function engineSelection(executed: EngineId[]): EngineSelection {
  const set = new Set(executed);
  return {
    executed: ENGINE_IDS.filter((engine) => set.has(engine)),
    delegated: ENGINE_IDS.filter((engine) => !set.has(engine)),
  };
}
