import type { EngineId } from '../types.js';

export type EnforcementMode = 'audit' | 'enforce';
export type FailureAction = 'fail' | 'warn' | 'ignore';
export type DeveloperAuthorizationModel = 'allowlist' | 'github_team';

export interface PolicyMetadata {
  /** Path inside the repository. */
  path: string;
  /** How the policy was resolved: base-ref, file, ref:<ref>, repo:<owner>/<repo>@<ref>. */
  source: string;
  /** Repository the policy came from. */
  repository: string;
  /** Immutable commit SHA the policy was read from, when resolvable. */
  sha: string | null;
  /** SHA-256 of the policy text, for audit correlation. */
  digest: string;
  /** True when the source is administrator-controlled and safe for untrusted PRs. */
  trustedForPullRequests: boolean;
  warnings: string[];
}

export interface NormalizedBotException {
  login: string;
  reason: string | null;
}

export interface NormalizedEmailException {
  email: string;
  reason: string | null;
}

export interface CommitTrustPolicy {
  version: 1;
  policy: {
    enforcement: EnforcementMode;
  };
  signatures: {
    required: boolean;
    requireGithubVerified: true;
    acceptedTypes: Array<'ssh' | 'gpg' | 'smime'>;
    requireKnownType: boolean;
  };
  identity: {
    requireVerifiedGithubIdentity: boolean;
    requireGithubAccount: boolean;
    verifyAuthor: boolean;
    verifyCommitter: boolean;
    verifySigner: boolean;
    allowedDomains: string[];
    allowedEmails: string[];
    allowedGithubUsers: string[];
  };
  domainVerification: {
    required: boolean;
    method: 'dns_txt';
    recordPrefix: string;
    valuePrefix: string;
    challenges: Map<string, string>;
    requiredDomains: string[];
    allowSubdomains: boolean;
  };
  githubMembership: {
    required: boolean;
    organization: string | null;
    teams: string[];
    requireActiveState: boolean;
  };
  /**
   * Independent, mandatory developer-authorisation control. When required, it
   * is evaluated in addition to (never instead of) identity allowlists.
   */
  developerAuthorization: {
    required: boolean;
    model: DeveloperAuthorizationModel | null;
    allowlist: {
      /** Lowercased GitHub logins. */
      githubUsers: string[];
      /** Canonical lowercased email addresses. */
      emails: string[];
    };
    githubTeam: {
      organization: string | null;
      team: string | null;
    };
  };
  exceptions: {
    allowedBots: NormalizedBotException[];
    allowedEmails: NormalizedEmailException[];
  };
  pullRequests: {
    verifyAllCommits: true;
    includeMergeCommits: boolean;
  };
  failurePolicy: Record<string, FailureAction>;
  limits: {
    maxCommits: number;
    maxApiRequests: number;
    apiTimeoutMs: number;
    dnsTimeoutMs: number;
    retries: number;
    concurrency: number;
  };
  reporting: {
    redactEmails: boolean;
  };
}

export interface LoadedPolicy {
  policy: CommitTrustPolicy;
  metadata: PolicyMetadata;
  raw: unknown;
  text: string;
}

export interface PolicyLoadContext {
  /** Value of the action's policy-file input. */
  policyFile: string;
  /** Value of the action's policy-source input. */
  policySource: string;
  eventName: string;
  isPullRequestEvent: boolean;
  /** Base SHA for pull_request / merge_group / push, when available. */
  baseSha: string | null;
  repositoryOwner: string;
  repositoryName: string;
  workspacePath: string;
  defaultBranch: string | null;
  readFile: (absolutePath: string) => string;
}

export interface EngineSelection {
  executed: EngineId[];
  delegated: EngineId[];
}
