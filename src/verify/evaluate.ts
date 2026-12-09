import type { CommitTrustPolicy, EngineSelection } from '../config/types.js';
import type { GithubCommitDetail } from '../github/commits.js';
import type { MembershipChecker } from '../github/membership.js';
import type { TeamAuthorizer } from '../github/team.js';
import { evaluateDeveloperAuthorization } from '../identity/authorization.js';
import type { DomainVerifier } from '../domain/verify.js';
import { evaluateSignature } from '../signature/evaluate.js';
import { botExceptionFor, evaluateIdentity } from '../identity/evaluate.js';
import { matchAllowedDomain } from '../lib/domain.js';
import { failedRequiredFor } from '../policy/engine.js';
import type {
  CheckResult,
  CommitIdentity,
  CommitReport,
  DomainEvaluation,
  EngineId,
  GitHubActor,
  IdentityEvaluation,
  MembershipEvaluation,
} from '../types.js';

function toActor(value: GithubCommitDetail['author']): GitHubActor | null {
  if (!value || typeof value.login !== 'string') return null;
  return {
    login: value.login,
    id: typeof value.id === 'number' ? value.id : null,
    type: typeof value.type === 'string' ? value.type : null,
    htmlUrl: typeof value.html_url === 'string' ? value.html_url : null,
  };
}

function toIdentity(
  person: { name?: string | null; email?: string | null; date?: string | null } | null | undefined,
  actor: GitHubActor | null,
): CommitIdentity {
  return {
    name: person?.name ?? null,
    email: person?.email ?? null,
    date: person?.date ?? null,
    actor: actor ?? { login: null, id: null, type: null },
  };
}

function delegatedCheck(engine: EngineId, subject: string): CheckResult {
  return {
    id: `engine.${engine}.delegated`,
    engine,
    subject,
    status: 'delegated',
    code: 'ENGINE_DELEGATED',
    message: `The ${engine} engine was not selected for this run. Its checks are delegated to another verification stage.`,
  };
}

export interface EvaluateCommitOptions {
  detail: GithubCommitDetail;
  policy: CommitTrustPolicy;
  selection: EngineSelection;
  domainVerifier: DomainVerifier;
  membership: MembershipChecker;
  /** When membership is required but no App credentials exist. */
  membershipUnavailableReason?: string;
  /** Model C team lookups; null when the github_team model is not configured. */
  teamAuthorizer?: TeamAuthorizer | null;
}

export async function evaluateCommit(options: EvaluateCommitOptions): Promise<CommitReport> {
  const { detail, policy, selection } = options;
  const subject = detail.sha;
  const author = toIdentity(detail.commit.author, toActor(detail.author));
  const committer = toIdentity(detail.commit.committer, toActor(detail.committer));
  const checks: CheckResult[] = [];
  const executed = new Set(selection.executed);

  // ---- Signature engine ----
  let signature;
  if (executed.has('signature')) {
    const evaluation = evaluateSignature(detail.commit.verification ?? null, policy, subject);
    signature = evaluation.result;
    checks.push(...evaluation.checks);
  } else {
    signature = {
      category: 'VERIFICATION_UNAVAILABLE' as const,
      verified: false,
      githubReason: null,
      type: 'unknown' as const,
      typeSource: 'unavailable' as const,
      verifiedAt: null,
      signedAuthorEmail: null,
      source: 'unavailable' as const,
      notes: ['Signature engine delegated.'],
    };
    checks.push(delegatedCheck('signature', subject));
  }

  // ---- Identity engine ----
  const identities: { author: IdentityEvaluation | null; committer: IdentityEvaluation | null; signer: IdentityEvaluation | null } = {
    author: null,
    committer: null,
    signer: null,
  };
  if (executed.has('identity')) {
    if (policy.identity.verifyAuthor) {
      identities.author = evaluateIdentity({ role: 'author', identity: author, actor: author.actor.login ? author.actor : null, policy, subject });
      checks.push(...identities.author.checks);
    }
    if (policy.identity.verifyCommitter) {
      identities.committer = evaluateIdentity({
        role: 'committer',
        identity: committer,
        actor: committer.actor.login ? committer.actor : null,
        policy,
        subject,
      });
      checks.push(...identities.committer.checks);
    }
    if (policy.identity.verifySigner) {
      // GitHub's commit verification binds the signature to the committer
      // email, not to the author line in the signed payload. The payload's
      // author line is attacker-controlled metadata and is retained only as an
      // observation; it must never establish the signer's identity.
      const signerEmail = committer.email;
      const signerActor = signerEmail && committer.actor.login ? committer.actor : null;
      identities.signer = evaluateIdentity({
        role: 'signer',
        identity: { name: null, email: signerEmail, date: null, actor: signerActor ?? { login: null, id: null, type: null } },
        actor: signerActor,
        policy,
        subject,
      });
      checks.push(...identities.signer.checks);
    }
  } else {
    checks.push(delegatedCheck('identity', subject));
  }

  // ---- Domain engine ----
  const domains: DomainEvaluation[] = [];
  if (executed.has('domain')) {
    if (!policy.domainVerification.required) {
      checks.push({
        id: 'domain.required',
        engine: 'domain',
        subject,
        status: 'skipped',
        code: 'DOMAIN_VERIFICATION_NOT_REQUIRED',
        message: 'DNS domain verification is disabled by policy.',
      });
    } else {
      const needed = new Map<string, Set<string>>();
      for (const role of ['author', 'committer', 'signer'] as const) {
        const evaluation = identities[role];
        if (!evaluation?.emailDomain) continue;
        const matched = matchAllowedDomain(evaluation.emailDomain, policy.identity.allowedDomains, policy.domainVerification.allowSubdomains);
        if (!matched) continue;
        // The identity is allowed by the base domain, but DNS proof must be for
        // the exact email domain. A parent-domain TXT record never proves
        // control of an arbitrary subdomain.
        const domainToVerify = evaluation.emailDomain;
        const set = needed.get(domainToVerify) ?? new Set<string>();
        set.add(`${role}:${evaluation.email ?? ''}`);
        needed.set(domainToVerify, set);
      }
      for (const domain of policy.domainVerification.requiredDomains) {
        if (!needed.has(domain)) needed.set(domain, new Set(['policy:required_domains']));
      }

      if (needed.size === 0) {
        checks.push({
          id: 'domain.applicable',
          engine: 'domain',
          subject,
          status: 'skipped',
          code: 'NO_DOMAIN_TO_VERIFY',
          message: 'No evaluated identity used an allowed email domain, so no DNS challenge applies to this commit.',
        });
      }

      for (const [domain, users] of needed) {
        const evaluation = await options.domainVerifier.verify(domain, [...users].sort());
        domains.push(evaluation);
        checks.push(domainCheck(evaluation, policy, subject));
      }
    }
  } else {
    checks.push(delegatedCheck('domain', subject));
  }

  // ---- Membership engine ----
  const membership: MembershipEvaluation[] = [];
  if (executed.has('membership')) {
    if (!policy.githubMembership.required) {
      checks.push({
        id: 'membership.required',
        engine: 'membership',
        subject,
        status: 'skipped',
        code: 'MEMBERSHIP_NOT_REQUIRED',
        message: 'GitHub organisation membership is not required by policy.',
      });
    } else {
      const logins = new Set<string>();
      for (const role of ['author', 'committer', 'signer'] as const) {
        const evaluation = identities[role];
        if (!evaluation) continue;
        if (!policy.identity.verifyAuthor && role === 'author') continue;
        if (!policy.identity.verifyCommitter && role === 'committer') continue;
        if (!policy.identity.verifySigner && role === 'signer') continue;
        if (botExceptionFor(evaluation.githubLogin ? { login: evaluation.githubLogin, id: evaluation.githubId, type: 'Bot' } : null, policy)) {
          checks.push({
            id: `membership.${role}.bot_exception`,
            engine: 'membership',
            subject,
            status: 'skipped',
            code: 'MEMBERSHIP_BOT_EXCEPTION',
            message: `Membership is not evaluated for ${evaluation.githubLogin} because it is an explicitly configured bot exception.`,
          });
          continue;
        }
        if (evaluation.githubLogin) logins.add(evaluation.githubLogin);
      }

      if (logins.size === 0) {
        checks.push({
          id: 'membership.applicable',
          engine: 'membership',
          subject,
          status: 'unavailable',
          code: 'NO_ACCOUNT_TO_CHECK',
          failureKey: 'membership_unavailable',
          message: 'No GitHub account was linked to the checked roles; membership cannot be asserted.',
        });
      }

      for (const login of logins) {
        const evaluation = await options.membership.check(login);
        membership.push(evaluation);
        checks.push(membershipCheck(evaluation, policy, subject));
      }
    }
  } else {
    checks.push(delegatedCheck('membership', subject));
  }

  // ---- Developer authorisation (independent, cumulative control) ----
  const authorization = policy.developerAuthorization;
  const authorizationEngine: EngineId = authorization.model === 'github_team' ? 'membership' : 'identity';
  if (authorization.required && executed.has('identity') && executed.has(authorizationEngine)) {
    for (const role of ['author', 'committer', 'signer'] as const) {
      const evaluation = identities[role];
      if (evaluation) checks.push(await evaluateDeveloperAuthorization(evaluation, policy, subject, options.teamAuthorizer ?? null));
    }
  }

  const report: CommitReport = {
    sha: detail.sha,
    shortSha: detail.sha.slice(0, 12),
    url: detail.html_url ?? null,
    subject: summarizeMessage(detail.commit.message),
    parents: Array.isArray(detail.parents) ? detail.parents.map((parent) => parent.sha) : [],
    isMergeCommit: Array.isArray(detail.parents) && detail.parents.length > 1,
    author,
    committer,
    signature,
    identity: identities,
    domains,
    membership,
    checks,
    failedRequired: 0,
    outcome: 'passed',
  };
  report.failedRequired = failedRequiredFor(checks, policy);
  report.outcome = report.failedRequired > 0 ? 'failed' : 'passed';
  return report;
}

function domainCheck(evaluation: DomainEvaluation, policy: CommitTrustPolicy, subject: string): CheckResult {
  const base = {
    id: `domain.${evaluation.domain}`,
    engine: 'domain' as const,
    subject,
    detail: {
      domain: evaluation.domain,
      recordName: evaluation.recordName,
      observedValues: evaluation.observedValues,
      expectedValueDigest: evaluation.expectedValueDigest,
    },
  };
  switch (evaluation.status) {
    case 'DOMAIN_VERIFIED':
      return { ...base, status: 'passed', code: 'DOMAIN_VERIFIED', message: evaluation.message };
    case 'DNS_LOOKUP_FAILED':
    case 'VERIFICATION_UNAVAILABLE':
      return {
        ...base,
        status: 'unavailable',
        code: evaluation.status,
        failureKey: 'verification_unavailable',
        message: evaluation.message,
      };
    default:
      return {
        ...base,
        status: failureStatus(policy, 'unverified_domain'),
        code: evaluation.status,
        failureKey: 'unverified_domain',
        message: evaluation.message,
      };
  }
}

function membershipCheck(evaluation: MembershipEvaluation, policy: CommitTrustPolicy, subject: string): CheckResult {
  const base = {
    id: `membership.${evaluation.login.toLowerCase()}`,
    engine: 'membership' as const,
    subject,
    detail: {
      organization: evaluation.organization,
      login: evaluation.login,
      state: evaluation.state,
      role: evaluation.role,
      teams: evaluation.teams.map((team) => ({ slug: team.slug, state: team.state })),
    },
  };
  if (evaluation.status === 'MEMBERSHIP_VERIFIED' || evaluation.status === 'TEAM_MEMBERSHIP_VERIFIED') {
    return { ...base, status: 'passed', code: evaluation.status, message: evaluation.message };
  }
  if (evaluation.status === 'MEMBERSHIP_UNAVAILABLE') {
    return {
      ...base,
      status: 'unavailable',
      code: evaluation.status,
      failureKey: 'membership_unavailable',
      message: evaluation.message,
    };
  }
  return {
    ...base,
    status: failureStatus(policy, 'non_member'),
    code: evaluation.status,
    failureKey: 'non_member',
    message: evaluation.message,
  };
}

function failureStatus(policy: CommitTrustPolicy, key: string): 'failed' | 'warned' | 'skipped' {
  const action = policy.failurePolicy[key] ?? 'fail';
  if (action === 'fail') return 'failed';
  if (action === 'warn') return 'warned';
  return 'skipped';
}

function summarizeMessage(message: string | null | undefined): string {
  if (!message) return '';
  const firstLine = message.split('\n')[0] ?? '';
  return firstLine.length > 200 ? `${firstLine.slice(0, 197)}...` : firstLine;
}
