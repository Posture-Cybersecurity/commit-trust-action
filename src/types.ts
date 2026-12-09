export type EngineId = 'signature' | 'identity' | 'domain' | 'membership';

export const ENGINE_IDS: readonly EngineId[] = ['signature', 'identity', 'domain', 'membership'];

export type CheckStatus = 'passed' | 'failed' | 'warned' | 'skipped' | 'delegated' | 'unavailable';

export type SignatureCategory =
  | 'VERIFIED'
  | 'UNSIGNED'
  | 'INVALID_SIGNATURE'
  | 'UNKNOWN_SIGNING_KEY'
  | 'UNVERIFIED_EMAIL'
  | 'UNSUPPORTED_SIGNATURE'
  | 'EXPIRED_SIGNING_KEY'
  | 'VERIFICATION_UNAVAILABLE';

export type SignatureType = 'ssh' | 'gpg' | 'smime' | 'unknown';

export type DomainStatus =
  | 'DOMAIN_VERIFIED'
  | 'DOMAIN_NOT_VERIFIED'
  | 'DNS_RECORD_MISSING'
  | 'DNS_RECORD_MISMATCH'
  | 'DNS_LOOKUP_FAILED'
  | 'DOMAIN_CONFIGURATION_INVALID'
  | 'VERIFICATION_UNAVAILABLE';

export type MembershipStatus =
  | 'MEMBERSHIP_VERIFIED'
  | 'NOT_A_MEMBER'
  | 'MEMBERSHIP_PENDING'
  | 'TEAM_MEMBERSHIP_VERIFIED'
  | 'TEAM_MEMBERSHIP_PENDING'
  | 'NOT_A_TEAM_MEMBER'
  | 'MEMBERSHIP_UNAVAILABLE'
  | 'MEMBERSHIP_CONFIGURATION_INVALID';

export interface CheckResult {
  id: string;
  engine: EngineId;
  subject: string;
  status: CheckStatus;
  code: string;
  message: string;
  /** Key into failure_policy when this check can fail. */
  failureKey?: string;
  detail?: Record<string, unknown>;
}

export interface SignatureResult {
  category: SignatureCategory;
  verified: boolean;
  githubReason: string | null;
  type: SignatureType;
  typeSource: 'signature_envelope' | 'unavailable';
  verifiedAt: string | null;
  signedAuthorEmail: string | null;
  source: 'github_rest' | 'unavailable';
  notes: string[];
}

export interface GitHubActor {
  login: string | null;
  id: number | null;
  type: string | null;
  htmlUrl?: string | null;
}

export interface CommitIdentity {
  name: string | null;
  email: string | null;
  date: string | null;
  actor: GitHubActor;
}

export interface IdentityEvaluation {
  role: 'author' | 'committer' | 'signer';
  name: string | null;
  email: string | null;
  emailDomain: string | null;
  emailValid: boolean;
  githubLogin: string | null;
  githubId: number | null;
  githubAccountLinked: boolean;
  approved: boolean | null;
  matchedBy: string | null;
  checks: CheckResult[];
}

export interface DomainEvaluation {
  domain: string;
  status: DomainStatus;
  recordName: string;
  expectedValueDigest: string | null;
  observedValues: string[];
  recordPresent: boolean;
  source: 'dns' | 'unavailable';
  message: string;
  usedBy: string[];
}

export interface TeamEvaluation {
  slug: string;
  state: 'active' | 'pending' | 'absent' | 'unavailable';
  status: MembershipStatus;
  message: string;
}

export interface MembershipEvaluation {
  login: string;
  organization: string;
  status: MembershipStatus;
  state: 'active' | 'pending' | 'absent' | 'unavailable';
  role: string | null;
  teams: TeamEvaluation[];
  message: string;
  required: boolean;
}

export interface CommitReport {
  sha: string;
  shortSha: string;
  url: string | null;
  subject: string;
  parents: string[];
  isMergeCommit: boolean;
  author: CommitIdentity;
  committer: CommitIdentity;
  signature: SignatureResult;
  identity: {
    author: IdentityEvaluation | null;
    committer: IdentityEvaluation | null;
    signer: IdentityEvaluation | null;
  };
  domains: DomainEvaluation[];
  membership: MembershipEvaluation[];
  checks: CheckResult[];
  failedRequired: number;
  outcome: 'passed' | 'failed';
}

export interface CheckCounts {
  passed: number;
  failed: number;
  warned: number;
  skipped: number;
  delegated: number;
  unavailable: number;
}

export interface RunSummary {
  result: 'passed' | 'failed' | 'partial' | 'error';
  commits: number;
  verifiedCommits: number;
  failedCommits: number;
  checks: CheckCounts;
  requiredFailures: number;
  /** Checks that did not meet the policy but did not fail the run because failure_policy says "warn" or "ignore". */
  notEnforcedChecks: number;
  delegatedEngines: EngineId[];
}
