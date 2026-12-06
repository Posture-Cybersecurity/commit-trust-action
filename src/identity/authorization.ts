import type { CommitTrustPolicy, FailureAction } from '../config/types.js';
import { canonicalAllowlistEmail } from '../config/policy.js';
import type { TeamAuthorizer } from '../github/team.js';
import type { CheckResult, IdentityEvaluation } from '../types.js';

function statusFor(action: FailureAction | undefined): 'failed' | 'warned' | 'skipped' {
  if ((action ?? 'fail') === 'fail') return 'failed';
  return action === 'warn' ? 'warned' : 'skipped';
}

/**
 * Developer authorisation for one identity role. This is a separate mandatory
 * check: identity allowlists, domain approval and email exceptions are not
 * consulted, so none of them can satisfy it.
 */
export async function evaluateDeveloperAuthorization(
  evaluation: IdentityEvaluation,
  policy: CommitTrustPolicy,
  subject: string,
  teamAuthorizer: TeamAuthorizer | null,
): Promise<CheckResult> {
  const auth = policy.developerAuthorization;
  const role = evaluation.role;
  const engine = auth.model === 'github_team' ? ('membership' as const) : ('identity' as const);
  const base = { id: `authorization.${role}`, engine, subject };
  const failed = (code: string, message: string, detail?: Record<string, unknown>): CheckResult => ({
    ...base,
    status: statusFor(policy.failurePolicy.unauthorized_developer),
    code,
    failureKey: 'unauthorized_developer',
    message,
    detail,
  });

  // matchedBy is only "allowed_bot" when GitHub reported type Bot for a configured [bot] login, which a user account cannot have.
  // The author line is never authenticated, so an allowed bot author is skipped; the signature-bound roles below still need an authorised human.
  if (evaluation.matchedBy === 'allowed_bot' && role === 'author') {
    return {
      ...base,
      status: 'skipped',
      code: 'DEVELOPER_AUTHORIZATION_BOT_EXCEPTION',
      message: `${evaluation.githubLogin} is an allowed bot author; the committer must still be an authorised developer.`,
    };
  }

  const login = evaluation.githubLogin;
  if (!login) {
    return failed(
      'DEVELOPER_IDENTITY_UNVERIFIED',
      `The ${role} is not linked by GitHub to an account (unverified or unknown email), so it cannot be an authorised developer.`,
    );
  }

  // Bots and GitHub's web-flow account commit on behalf of whoever drives them, so they never stand in for an authorised developer.
  // GitHub user logins cannot contain "[", so a "[bot]" suffix is always a GitHub App bot account.
  if (role !== 'author' && (login.toLowerCase().endsWith('[bot]') || login.toLowerCase() === 'web-flow')) {
    return failed(
      'AUTOMATION_NOT_A_DEVELOPER',
      `The ${role} is ${login}, an automated account. Developer authorisation needs an authorised developer to commit and sign the change; an allowed bot does not substitute for one.`,
      { login },
    );
  }

  if (auth.model === 'allowlist') {
    if (auth.allowlist.githubUsers.includes(login.toLowerCase())) {
      return { ...base, status: 'passed', code: 'DEVELOPER_AUTHORIZED', message: `${login} is on the developer allowlist.`, detail: { model: 'allowlist', matchedBy: 'github_user', login } };
    }
    const email = canonicalEmail(evaluation);
    if (email && auth.allowlist.emails.includes(email)) {
      // GitHub links a commit email to an account only when that account has verified it.
      return {
        ...base,
        status: 'passed',
        code: 'DEVELOPER_AUTHORIZED',
        message: `The ${role} email is on the developer allowlist and GitHub linked it to ${login}.`,
        detail: { model: 'allowlist', matchedBy: 'email', login },
      };
    }
    return failed('DEVELOPER_NOT_AUTHORIZED', `${login} (${role}) is not on the developer allowlist.`, { model: 'allowlist', login });
  }

  if (auth.model === 'github_team' && teamAuthorizer) {
    const team = await teamAuthorizer.check(login);
    const detail = { model: 'github_team', login, organization: team.organization, team: team.team, teamId: team.teamId, state: team.state };
    if (team.status === 'TEAM_AUTHORIZED') return { ...base, status: 'passed', code: 'DEVELOPER_AUTHORIZED', message: team.message, detail };
    if (team.status === 'TEAM_AUTHORIZATION_UNAVAILABLE') {
      return { ...base, status: 'unavailable', code: 'DEVELOPER_AUTHORIZATION_UNAVAILABLE', failureKey: 'developer_authorization_unavailable', message: team.message, detail };
    }
    return failed(team.status, team.message, detail);
  }

  return {
    ...base,
    status: 'unavailable',
    code: 'DEVELOPER_AUTHORIZATION_UNAVAILABLE',
    failureKey: 'developer_authorization_unavailable',
    message: 'Developer authorisation is required but could not be evaluated.',
  };
}

function canonicalEmail(evaluation: IdentityEvaluation): string | null {
  if (!evaluation.emailValid || !evaluation.email) return null;
  try {
    return canonicalAllowlistEmail(evaluation.email);
  } catch {
    return null;
  }
}
