import { CommitTrustError, errorMessage } from '../errors.js';
import type { Logger } from '../logger.js';
import type { GitHubClient } from './client.js';

export type TeamAuthorizationStatus = 'TEAM_AUTHORIZED' | 'NOT_A_TEAM_MEMBER' | 'TEAM_MEMBERSHIP_PENDING' | 'TEAM_AUTHORIZATION_UNAVAILABLE';

export interface TeamAuthorizationEvaluation {
  login: string;
  organization: string;
  team: string;
  /** Numeric team id GitHub returned for the configured slug, when the team was resolved. */
  teamId: number | null;
  status: TeamAuthorizationStatus;
  state: 'active' | 'pending' | 'absent' | 'unavailable';
  message: string;
}

interface TeamResponse {
  id?: unknown;
  slug?: unknown;
  organization?: { login?: unknown } | null;
}

interface TeamMembershipResponse {
  state?: unknown;
}

type TeamResolution = { ok: true; id: number } | { ok: false; message: string };

export interface TeamAuthorizerOptions {
  client: GitHubClient | null;
  organization: string;
  team: string;
  logger: Logger;
  unavailableReason?: string;
}

/**
 * Model C: is a GitHub account an active member of one designated team?
 *
 * Only a 200 response with state "active", for a team first confirmed to
 * exist under the configured organisation, authorises. Every error, missing
 * permission, unexpected shape or ambiguous 404 is "unavailable", never
 * membership.
 *
 * Lookups are cached in memory for one run only (never persisted), so removing
 * someone from the team takes effect on the next run or re-run.
 */
export class TeamAuthorizer {
  private team: Promise<TeamResolution> | null = null;
  private readonly members = new Map<string, Promise<TeamAuthorizationEvaluation>>();

  constructor(private readonly options: TeamAuthorizerOptions) {}

  check(login: string): Promise<TeamAuthorizationEvaluation> {
    const key = login.toLowerCase();
    let pending = this.members.get(key);
    if (!pending) {
      // Cache the promise, not the result, so concurrent checks for one login share a request.
      pending = this.evaluate(login);
      this.members.set(key, pending);
    }
    return pending;
  }

  private async evaluate(login: string): Promise<TeamAuthorizationEvaluation> {
    const { client, organization, team } = this.options;
    const base: TeamAuthorizationEvaluation = {
      login,
      organization,
      team,
      teamId: null,
      status: 'TEAM_AUTHORIZATION_UNAVAILABLE',
      state: 'unavailable',
      message: '',
    };

    if (!client) {
      return {
        ...base,
        message:
          this.options.unavailableReason ??
          'GitHub App credentials are not configured, so team membership cannot be verified. Configure github-app-id, github-app-installation-id and github-app-private-key.',
      };
    }

    this.team ??= this.resolveTeam(client);
    const resolved = await this.team;
    if (!resolved.ok) return { ...base, message: resolved.message };

    try {
      const response = await client.get<TeamMembershipResponse>(
        `/orgs/${encodeURIComponent(organization)}/teams/${encodeURIComponent(team)}/memberships/${encodeURIComponent(login)}`,
        { allowStatus: [404] },
      );
      // The team itself was resolved above, so a 404 here can only mean the user has no team membership.
      if (response.status === 404) {
        return {
          ...base,
          teamId: resolved.id,
          status: 'NOT_A_TEAM_MEMBER',
          state: 'absent',
          message: `${login} is not a member of team ${organization}/${team}.`,
        };
      }
      const state = response.data?.state;
      if (state === 'active') {
        this.options.logger.debug('Team membership verified', { login, organization, team });
        return {
          ...base,
          teamId: resolved.id,
          status: 'TEAM_AUTHORIZED',
          state: 'active',
          message: `${login} is an active member of team ${organization}/${team}.`,
        };
      }
      if (state === 'pending') {
        return {
          ...base,
          teamId: resolved.id,
          status: 'TEAM_MEMBERSHIP_PENDING',
          state: 'pending',
          message: `${login} has a pending invitation to team ${organization}/${team}; pending is not active membership.`,
        };
      }
      return { ...base, teamId: resolved.id, message: `Team membership for ${login} returned an unrecognised state; authorisation is not verified.` };
    } catch (error) {
      return { ...base, teamId: resolved.id, message: `Team membership lookup for ${login} could not be completed: ${describe(error)}` };
    }
  }

  private async resolveTeam(client: GitHubClient): Promise<TeamResolution> {
    const { organization, team } = this.options;
    try {
      const response = await client.get<TeamResponse>(`/orgs/${encodeURIComponent(organization)}/teams/${encodeURIComponent(team)}`, {
        allowStatus: [404],
      });
      if (response.status === 404) {
        return {
          ok: false,
          message: `Team ${organization}/${team} was not found or is not visible to the GitHub App. Check the team slug and that the App is installed on ${organization}.`,
        };
      }
      const data = response.data;
      const ownerLogin = typeof data?.organization?.login === 'string' ? data.organization.login : null;
      // Defence in depth: never accept a team GitHub reports under another organisation or slug.
      if (!ownerLogin || ownerLogin.toLowerCase() !== organization.toLowerCase() || data?.slug !== team || typeof data?.id !== 'number') {
        return {
          ok: false,
          message: `GitHub returned a team that does not match ${organization}/${team}; authorisation is not verified.`,
        };
      }
      return { ok: true, id: data.id };
    } catch (error) {
      return { ok: false, message: `Team ${organization}/${team} could not be resolved: ${describe(error)}` };
    }
  }
}

function describe(error: unknown): string {
  if (error instanceof CommitTrustError && error.code === 'API_FORBIDDEN') {
    return 'access denied (403). The GitHub App needs the Organization permission "Members: read" and must be installed on the organisation.';
  }
  return errorMessage(error);
}
