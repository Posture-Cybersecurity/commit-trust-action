import Ajv, { type ErrorObject, type ValidateFunction } from 'ajv';
import schema from '../../schema/commit-trust.schema.json';
import { CommitTrustError } from '../errors.js';
import { parseDomain } from '../lib/domain.js';
import { parseEmail } from '../lib/email.js';
import { requiredEngines } from '../policy/engine.js';
import type { CommitTrustPolicy, FailureAction, NormalizedBotException, NormalizedEmailException } from './types.js';

const ajv = new Ajv({ allErrors: true, strict: false, allowUnionTypes: true });
const validateFn: ValidateFunction = ajv.compile(schema);

interface RawObject {
  [key: string]: unknown;
}

function obj(value: unknown): RawObject | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as RawObject;
}

function bool(value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function int(value: unknown, fallback: number): number {
  return typeof value === 'number' && Number.isInteger(value) ? value : fallback;
}

function str(value: unknown, fallback: string): string {
  return typeof value === 'string' ? value : fallback;
}

function strArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string');
}

const FAILURE_DEFAULTS: Record<string, FailureAction> = {
  unsigned_commit: 'fail',
  invalid_signature: 'fail',
  unverified_email: 'fail',
  unapproved_domain: 'fail',
  unverified_domain: 'fail',
  non_member: 'fail',
  membership_unavailable: 'fail',
  verification_unavailable: 'fail',
  unauthorized_developer: 'fail',
  developer_authorization_unavailable: 'fail',
};

const IMPERSONATION_RISK = 'a commit without a GitHub-verified signature could pass as an authorised developer by using their email';
/** Failure actions that must stay "fail" while developer authorisation is required, with the risk a weaker action opens. */
const AUTHORIZATION_FAIL_ONLY: ReadonlyArray<[string, string]> = [
  ['unauthorized_developer', 'an unauthorised developer would pass'],
  ['developer_authorization_unavailable', 'a developer whose authorisation could not be checked would pass'],
  ['unsigned_commit', IMPERSONATION_RISK],
  ['invalid_signature', IMPERSONATION_RISK],
  ['unverified_email', IMPERSONATION_RISK],
  ['verification_unavailable', IMPERSONATION_RISK],
];

export function formatSchemaErrors(errors: ErrorObject[] | null | undefined): string[] {
  if (!errors) return [];
  return errors.map((error) => {
    const location = error.instancePath === '' ? '(root)' : error.instancePath;
    const extra = error.params && typeof error.params === 'object' ? ` ${JSON.stringify(error.params)}` : '';
    return `${location}${extra}: ${error.message ?? 'invalid value'}`;
  });
}

export function normalizeDomain(value: string): string {
  return value.trim().toLowerCase().replace(/\.$/, '');
}

export function normalizeEmail(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * Validate a parsed YAML document against the published JSON Schema and apply
 * defaults. Returns a fully normalised policy; throws CONFIG_INVALID on any
 * unknown or invalid property.
 */
export function normalizePolicy(raw: unknown): CommitTrustPolicy {
  if (!validateFn(raw)) {
    const errors = formatSchemaErrors(validateFn.errors);
    throw new CommitTrustError('CONFIG_INVALID', `Policy failed schema validation: ${errors.join('; ')}`, {
      details: { errors },
    });
  }

  const root = obj(raw) as RawObject;
  const policy = obj(root.policy) ?? {};
  const signatures = obj(root.signatures) ?? {};
  const identity = obj(root.identity) ?? {};
  const domain = obj(root.domain_verification) ?? {};
  const challenge = obj(domain.challenge) ?? {};
  const membership = obj(root.github_membership) ?? {};
  const authorization = obj(root.developer_authorization) ?? {};
  const authorizationAllowlist = obj(authorization.allowlist) ?? {};
  const authorizationTeam = obj(authorization.github_team) ?? {};
  const exceptions = obj(root.exceptions) ?? {};
  const pullRequests = obj(root.pull_requests) ?? {};
  const failurePolicyRaw = obj(root.failure_policy) ?? {};
  const limits = obj(root.limits) ?? {};
  const reporting = obj(root.reporting) ?? {};

  const failurePolicy: Record<string, FailureAction> = { ...FAILURE_DEFAULTS };
  for (const key of Object.keys(FAILURE_DEFAULTS)) {
    const value = failurePolicyRaw[key];
    if (value === 'fail' || value === 'warn' || value === 'ignore') failurePolicy[key] = value;
  }

  const challenges = new Map<string, string>();
  const rawChallenges = obj(domain.challenges) ?? {};
  const valuePrefix = str(challenge.value_prefix, 'commit-trust-verification');
  for (const [domainKey, tokenValue] of Object.entries(rawChallenges)) {
    if (typeof tokenValue !== 'string') continue;
    let canonicalKey: string;
    try {
      canonicalKey = parseDomain(domainKey).ascii;
    } catch (error) {
      throw new CommitTrustError('CONFIG_INVALID', `domain_verification.challenges key "${domainKey}" is not a valid domain: ${(error as Error).message}`, {
        cause: error,
      });
    }
    if (challenges.has(canonicalKey)) {
      throw new CommitTrustError(
        'CONFIG_INVALID',
        `domain_verification.challenges contains duplicate entries after domain normalisation: ${canonicalKey}`,
      );
    }
    challenges.set(canonicalKey, tokenValue.startsWith(`${valuePrefix}=`) ? tokenValue.slice(valuePrefix.length + 1) : tokenValue);
  }

  const allowedBots: NormalizedBotException[] = [];
  for (const entry of Array.isArray(exceptions.allowed_bots) ? exceptions.allowed_bots : []) {
    if (typeof entry === 'string') {
      allowedBots.push({ login: entry, reason: null });
    } else {
      const record = obj(entry);
      if (record && typeof record.login === 'string') {
        allowedBots.push({ login: record.login, reason: typeof record.reason === 'string' ? record.reason : null });
      }
    }
  }

  const allowedEmailExceptions: NormalizedEmailException[] = [];
  for (const entry of Array.isArray(exceptions.allowed_emails) ? exceptions.allowed_emails : []) {
    if (typeof entry === 'string') {
      allowedEmailExceptions.push({ email: normalizeEmail(entry), reason: null });
    } else {
      const record = obj(entry);
      if (record && typeof record.email === 'string') {
        allowedEmailExceptions.push({
          email: normalizeEmail(record.email),
          reason: typeof record.reason === 'string' ? record.reason : null,
        });
      }
    }
  }

  const normalized: CommitTrustPolicy = {
    version: 1,
    policy: {
      enforcement: policy.enforcement === 'enforce' ? 'enforce' : 'audit',
    },
    signatures: {
      required: bool(signatures.required, true),
      requireGithubVerified: true,
      acceptedTypes: (strArray(signatures.accepted_types).length > 0
        ? strArray(signatures.accepted_types)
        : ['ssh', 'gpg', 'smime']) as Array<'ssh' | 'gpg' | 'smime'>,
      requireKnownType: bool(signatures.require_known_type, false),
    },
    identity: {
      requireVerifiedGithubIdentity: bool(identity.require_verified_github_identity, true),
      requireGithubAccount: bool(identity.require_github_account, false),
      verifyAuthor: bool(identity.verify_author, true),
      verifyCommitter: bool(identity.verify_committer, true),
      verifySigner: bool(identity.verify_signer, true),
      allowedDomains: unique(strArray(identity.allowed_domains).map(normalizeDomain)),
      allowedEmails: unique(strArray(identity.allowed_emails).map(normalizeEmail)),
      allowedGithubUsers: unique(strArray(identity.allowed_github_users)),
    },
    domainVerification: {
      required: bool(domain.required, false),
      method: 'dns_txt',
      recordPrefix: str(challenge.record_prefix, '_commit-trust'),
      valuePrefix,
      challenges,
      requiredDomains: unique(strArray(domain.required_domains).map(normalizeDomain)),
      allowSubdomains: bool(domain.allow_subdomains, false),
    },
    githubMembership: {
      required: bool(membership.required, false),
      organization: typeof membership.organization === 'string' ? membership.organization : null,
      teams: unique(strArray(membership.teams)),
      requireActiveState: bool(membership.require_active_state, true),
    },
    developerAuthorization: {
      required: bool(authorization.required, false),
      model: authorization.model === 'allowlist' || authorization.model === 'github_team' ? authorization.model : null,
      allowlist: {
        githubUsers: unique(strArray(authorizationAllowlist.github_users).map((login) => login.toLowerCase())),
        emails: unique(strArray(authorizationAllowlist.emails).map(canonicalAllowlistEmail)),
      },
      githubTeam: {
        organization: typeof authorizationTeam.organization === 'string' ? authorizationTeam.organization : null,
        team: typeof authorizationTeam.team === 'string' ? authorizationTeam.team : null,
      },
    },
    exceptions: {
      allowedBots,
      allowedEmails: allowedEmailExceptions,
    },
    pullRequests: {
      verifyAllCommits: true,
      // A merge commit can carry arbitrary changes, so it is evaluated unless the policy opts out (only allowed in audit mode with no required engine).
      includeMergeCommits: bool(pullRequests.include_merge_commits, true),
    },
    failurePolicy,
    limits: {
      maxCommits: int(limits.max_commits, 100),
      maxApiRequests: int(limits.max_api_requests, 300),
      apiTimeoutMs: int(limits.api_timeout_ms, 10_000),
      dnsTimeoutMs: int(limits.dns_timeout_ms, 5_000),
      retries: int(limits.retries, 2),
      concurrency: int(limits.concurrency, 4),
    },
    reporting: {
      redactEmails: bool(reporting.redact_emails, false),
    },
  };

  assertSemantics(normalized);
  return normalized;
}

function unique(values: string[]): string[] {
  return [...new Set(values)];
}

/**
 * Canonical form used on both sides of a developer-allowlist email match. An
 * entry the strict commit-email parser would reject can never match, so it is
 * a configuration error rather than a silently dead entry.
 */
export function canonicalAllowlistEmail(value: string): string {
  try {
    return parseEmail(value.trim()).address.toLowerCase();
  } catch (error) {
    throw new CommitTrustError('CONFIG_INVALID', `developer_authorization.allowlist.emails entry "${value}" is not a valid email address: ${(error as Error).message}`, {
      cause: error,
    });
  }
}

/**
 * Security invariants that the JSON Schema cannot express. These are hard
 * configuration errors, never warnings: a policy that cannot fail closed is
 * not a policy.
 */
function assertSemantics(policy: CommitTrustPolicy): void {
  const problems: string[] = [];

  if (policy.signatures.required && !policy.signatures.requireGithubVerified) {
    problems.push('signatures.require_github_verified must be true: Commit Trust relies on GitHub verification');
  }

  if (policy.signatures.required && policy.signatures.acceptedTypes.length === 0) {
    problems.push('signatures.accepted_types cannot be empty when signatures are required');
  }

  if (policy.domainVerification.required && policy.domainVerification.challenges.size === 0 && policy.domainVerification.requiredDomains.length === 0) {
    problems.push(
      'domain_verification.required is true but no challenges or required_domains are configured; run `commit-trust domain setup` first',
    );
  }

  for (const domain of policy.domainVerification.requiredDomains) {
    if (!policy.domainVerification.challenges.has(domain)) {
      problems.push(`domain_verification.required_domains includes ${domain} but no challenge is configured`);
    }
  }

  for (const domain of policy.domainVerification.challenges.keys()) {
    if (policy.identity.allowedDomains.length > 0 && !policy.identity.allowedDomains.includes(domain)) {
      // Not fatal: a challenge may exist before the domain is allowed.
      continue;
    }
  }

  if (policy.githubMembership.required) {
    if (!policy.githubMembership.organization) {
      problems.push('github_membership.organization is required when github_membership.required is true');
    }
  }

  if (policy.githubMembership.organization && !/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(policy.githubMembership.organization)) {
    problems.push('github_membership.organization is not a valid GitHub login');
  }

  if (policy.failurePolicy.verification_unavailable === 'ignore') {
    problems.push('failure_policy.verification_unavailable cannot be "ignore": an unavailable verification must never be silently dropped');
  }
  if (policy.failurePolicy.membership_unavailable === 'ignore') {
    problems.push('failure_policy.membership_unavailable cannot be "ignore": an unavailable membership check must never be silently dropped');
  }

  if (policy.domainVerification.required && !policy.identity.allowedDomains.length && !policy.domainVerification.requiredDomains.length) {
    problems.push('domain_verification.required is true but identity.allowed_domains is empty; nothing would be verified');
  }

  if (
    policy.domainVerification.required &&
    !policy.identity.verifyAuthor &&
    !policy.identity.verifyCommitter &&
    !policy.identity.verifySigner &&
    policy.domainVerification.requiredDomains.length === 0
  ) {
    problems.push('domain_verification.required is true but no identity role is evaluated and no required_domains are configured');
  }

  if (policy.githubMembership.required && !policy.githubMembership.requireActiveState) {
    problems.push('github_membership.require_active_state must remain true when membership is required');
  }

  if (
    policy.githubMembership.required &&
    !policy.identity.verifyAuthor &&
    !policy.identity.verifyCommitter &&
    !policy.identity.verifySigner
  ) {
    problems.push('github_membership.required is true but no identity role is evaluated; membership would not be asserted');
  }

  const ignored = (key: string): boolean => policy.failurePolicy[key] === 'ignore';
  if (policy.signatures.required && (ignored('unsigned_commit') || ignored('invalid_signature') || ignored('unverified_email'))) {
    problems.push('signature failure actions cannot be "ignore" when signatures.required is true');
  }
  if (
    (policy.identity.requireVerifiedGithubIdentity || policy.identity.requireGithubAccount) &&
    (ignored('unverified_email') || ignored('unapproved_domain'))
  ) {
    problems.push('identity failure actions cannot be "ignore" when the identity engine is required');
  }
  if (policy.domainVerification.required && ignored('unverified_domain')) {
    problems.push('unverified_domain cannot be "ignore" when domain_verification.required is true');
  }
  if (policy.githubMembership.required && ignored('non_member')) {
    problems.push('non_member cannot be "ignore" when github_membership.required is true');
  }

  const auth = policy.developerAuthorization;
  if (auth.required) {
    if (!auth.model) {
      problems.push('developer_authorization.model must be "allowlist" or "github_team" when developer_authorization.required is true');
    }
    if (auth.model === 'allowlist' && auth.allowlist.githubUsers.length === 0 && auth.allowlist.emails.length === 0) {
      problems.push('developer_authorization.allowlist must list at least one github_users or emails entry; an empty allowlist would authorise nobody');
    }
    if (auth.model === 'github_team') {
      if (!auth.githubTeam.organization) problems.push('developer_authorization.github_team.organization is required for the github_team model');
      if (!auth.githubTeam.team) problems.push('developer_authorization.github_team.team is required for the github_team model');
      const membershipOrg = policy.githubMembership.organization;
      if (membershipOrg && auth.githubTeam.organization && membershipOrg.toLowerCase() !== auth.githubTeam.organization.toLowerCase()) {
        problems.push(
          `developer_authorization.github_team.organization (${auth.githubTeam.organization}) must match github_membership.organization (${membershipOrg})`,
        );
      }
    }
    if (!policy.identity.verifyAuthor && !policy.identity.verifyCommitter && !policy.identity.verifySigner) {
      problems.push('developer_authorization.required is true but no identity role is evaluated; authorisation would not be asserted');
    }
    // A "warn" or "ignore" here lets an unauthorised developer pass, either directly or by impersonating an authorised developer's email.
    for (const [key, risk] of AUTHORIZATION_FAIL_ONLY) {
      const action = policy.failurePolicy[key] ?? 'fail';
      if (action !== 'fail') {
        problems.push(`failure_policy.${key} is "${action}" but must be "fail" when developer_authorization.required is true: ${risk}`);
      }
    }
    // Without a GitHub-verified signature, anyone can put an authorised developer's email in a commit and GitHub links it to that account.
    if (!policy.signatures.required) {
      problems.push('developer_authorization.required needs signatures.required: true; without a verified signature the linked account can be impersonated');
    }
    // GitHub's own committer account signs every web, Update branch and squash commit, so allowlisting it would authorise anyone with write access.
    if (auth.allowlist.githubUsers.includes('web-flow')) {
      problems.push('developer_authorization.allowlist.github_users cannot include web-flow: GitHub commits as web-flow on behalf of anyone with write access');
    }
    // Only the committer email is bound by the signature; the author email is never authenticated.
    if (!policy.identity.verifyCommitter && !policy.identity.verifySigner) {
      problems.push('developer_authorization.required needs identity.verify_committer or identity.verify_signer; the author alone can be impersonated');
    }
  }

  // Any identity, domain or signature rule can fail a run in enforce mode, not only required engines (review finding R4-1).
  if (!policy.pullRequests.includeMergeCommits && (policy.policy.enforcement === 'enforce' || requiredEngines(policy).length > 0)) {
    problems.push(
      'pull_requests.include_merge_commits cannot be false in enforce mode or while any check is required: a skipped merge commit could carry unverified changes',
    );
  }

  if (problems.length > 0) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy is not secure or complete: ${problems.join('; ')}`, {
      details: { problems },
    });
  }
}
