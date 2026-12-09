import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { GitHubClient } from '../../src/github/client.js';
import { TeamAuthorizer } from '../../src/github/team.js';
import { evaluateCommit } from '../../src/verify/evaluate.js';
import { engineSelection, requiredEngines } from '../../src/policy/engine.js';
import { isCommitTrustError } from '../../src/errors.js';
import { Logger } from '../../src/logger.js';
import { Redactor } from '../../src/redact.js';
import type { CommitTrustPolicy } from '../../src/config/types.js';
import type { GithubCommitDetail } from '../../src/github/commits.js';
import type { DomainVerifier } from '../../src/domain/verify.js';
import type { MembershipChecker } from '../../src/github/membership.js';
import { commitDetail, createFetchMock, makePolicy, rawPolicy, type MockRoute } from '../helpers/factories.js';
import { normalizePolicy } from '../../src/config/policy.js';
import { appRequestBudget } from '../../src/action/run.js';

const logger = new Logger(new Redactor(), false);
const ORG = 'acme';
const TEAM = 'commit-trusted-developers';
const teamUrl = `/orgs/${ORG}/teams/${TEAM}`;
const teamBody = { id: 42, slug: TEAM, organization: { login: 'Acme', id: 7 } };

function client(routes: MockRoute[], retries = 0, sleeps: number[] = []): { github: GitHubClient; calls: ReturnType<typeof createFetchMock>['calls'] } {
  const { fetchImpl, calls } = createFetchMock(routes);
  const github = new GitHubClient({
    token: 'installation-token-value',
    apiBaseUrl: 'https://api.github.test',
    timeoutMs: 1000,
    maxRequests: 50,
    retries,
    logger,
    fetchImpl,
    sleepImpl: async (ms) => {
      sleeps.push(ms);
    },
  });
  return { github, calls };
}

const teamRoute: MockRoute = { url: (url) => url.endsWith(teamUrl), body: teamBody };
const memberRoute = (login: string, response: Omit<MockRoute, 'url'>): MockRoute => ({
  url: (url) => url.endsWith(`${teamUrl}/memberships/${login}`),
  ...response,
});
const authorizer = (github: GitHubClient | null, reason?: string): TeamAuthorizer =>
  new TeamAuthorizer({ client: github, organization: ORG, team: TEAM, logger, unavailableReason: reason });

function person(login: string, email: string, type = 'User'): Pick<GithubCommitDetail, 'author' | 'committer'> & { commit: GithubCommitDetail['commit'] } {
  return {
    author: { login, id: 1, type },
    committer: { login, id: 1, type },
    commit: {
      message: 'change',
      author: { name: login, email, date: null },
      committer: { name: login, email, date: null },
      verification: commitDetail().commit.verification,
    },
  };
}

async function evaluate(policy: CommitTrustPolicy, detail: GithubCommitDetail, teamAuthorizer: TeamAuthorizer | null = null) {
  return evaluateCommit({
    detail,
    policy,
    selection: engineSelection(['signature', 'identity', 'domain', 'membership']),
    domainVerifier: {} as DomainVerifier,
    membership: {} as MembershipChecker,
    teamAuthorizer,
  });
}

const authChecks = (report: Awaited<ReturnType<typeof evaluate>>) => report.checks.filter((check) => check.id.startsWith('authorization.'));

function expectConfigError(raw: unknown, pattern: RegExp): void {
  assert.throws(
    () => normalizePolicy(raw),
    (error: unknown) => isCommitTrustError(error) && error.code === 'CONFIG_INVALID' && pattern.test(error.message),
  );
}

const allowlistPolicy = (allowlist: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
  makePolicy({ developer_authorization: { required: true, model: 'allowlist', allowlist }, ...extra });
const teamPolicy = (extra: Record<string, unknown> = {}) =>
  makePolicy({ developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG, team: TEAM } }, ...extra });

describe('developer authorisation policy', () => {
  it('keeps v0.1.0 policies unchanged: not required and no authorisation checks', async () => {
    const policy = makePolicy();
    assert.equal(policy.developerAuthorization.required, false);
    assert.equal(policy.failurePolicy.unauthorized_developer, 'fail');
    assert.deepEqual(requiredEngines(policy), ['signature', 'identity']);
    const report = await evaluate(policy, commitDetail());
    assert.equal(authChecks(report).length, 0);
    assert.equal(report.outcome, 'passed');
  });

  it('normalises allowlist entries deterministically', () => {
    const policy = allowlistPolicy({ github_users: ['Alice', 'alice-2'], emails: ['Bob@ACME.com'] });
    assert.deepEqual(policy.developerAuthorization.allowlist.githubUsers, ['alice', 'alice-2']);
    assert.deepEqual(policy.developerAuthorization.allowlist.emails, ['bob@acme.com']);
  });

  it('rejects incomplete, ambiguous or weakened configurations', () => {
    expectConfigError(rawPolicy({ developer_authorization: { required: true } }), /model must be/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'allowlist' } }), /authorise nobody/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'allowlist', allowlist: { emails: ['a..b@acme.com'] } } }), /not a valid email/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'github_team', github_team: { team: TEAM } } }), /organization is required/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG } } }), /team is required/);
    expectConfigError(
      rawPolicy({
        github_membership: { required: true, organization: 'other-org' },
        developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG, team: TEAM } },
      }),
      /must match github_membership.organization/,
    );
    expectConfigError(
      rawPolicy({
        identity: { verify_author: false, verify_committer: false, verify_signer: false },
        developer_authorization: { required: true, model: 'allowlist', allowlist: { github_users: ['alice'] } },
      }),
      /no identity role is evaluated/,
    );
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'everyone' } }), /schema validation/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG, team: 'Bad Slug' } } }), /schema validation/);
    expectConfigError(rawPolicy({ developer_authorization: { required: true, allowed_everyone: true } }), /schema validation/);
  });

  it('rejects configurations where an authorised developer can be impersonated (review finding M-1)', () => {
    const allowlist = { required: true, model: 'allowlist', allowlist: { github_users: ['alice'] } };
    expectConfigError(rawPolicy({ signatures: { required: false }, developer_authorization: allowlist }), /needs signatures.required: true/);
    expectConfigError(
      rawPolicy({ identity: { verify_author: true, verify_committer: false, verify_signer: false }, developer_authorization: allowlist }),
      /needs identity.verify_committer or identity.verify_signer/,
    );
    assert.equal(makePolicy({ identity: { verify_committer: false }, developer_authorization: allowlist }).identity.verifySigner, true);
    assert.equal(makePolicy({ identity: { verify_signer: false }, developer_authorization: allowlist }).identity.verifyCommitter, true);
  });

  it('requires "fail" for every authorisation and signature failure action (review finding CT-1)', () => {
    const allowlist = { required: true, model: 'allowlist', allowlist: { github_users: ['alice'] } };
    const keys = ['unauthorized_developer', 'developer_authorization_unavailable', 'unsigned_commit', 'invalid_signature', 'unverified_email', 'verification_unavailable'];
    for (const key of keys) {
      for (const action of ['warn', 'ignore']) {
        expectConfigError(
          rawPolicy({ failure_policy: { [key]: action }, developer_authorization: allowlist }),
          new RegExp(`failure_policy\\.${key} is "${action}" but must be "fail" when developer_authorization\\.required is true`),
        );
      }
    }
    // Valid: every action explicitly "fail".
    const explicit = makePolicy({ failure_policy: Object.fromEntries(keys.map((key) => [key, 'fail'])), developer_authorization: allowlist });
    assert.ok(keys.every((key) => explicit.failurePolicy[key] === 'fail'));
    // Unchanged for v0.1.0 policies: without developer authorisation, signature actions may still be "warn".
    for (const key of ['unsigned_commit', 'invalid_signature', 'unverified_email', 'verification_unavailable']) {
      assert.equal(makePolicy({ failure_policy: { [key]: 'warn' } }).failurePolicy[key], 'warn');
    }
    // Audit mode stays available for a staged rollout: violations are reported as failed, not passed.
    assert.equal(makePolicy({ policy: { enforcement: 'audit' }, developer_authorization: allowlist }).policy.enforcement, 'audit');
    expectConfigError(rawPolicy({ developer_authorization: { ...allowlist, allowlist: { github_users: ['alice', 'Web-Flow'] } } }), /cannot include web-flow/);
  });

  it('evaluates merge commits by default and refuses to skip them while a check is enforced (review finding H-1)', () => {
    assert.equal(normalizePolicy({ version: 1 }).pullRequests.includeMergeCommits, true);
    expectConfigError(rawPolicy({ pull_requests: { verify_all_commits: true, include_merge_commits: false } }), /include_merge_commits cannot be false/);
    const nothingEnforced = normalizePolicy({
      version: 1,
      signatures: { required: false },
      identity: { require_verified_github_identity: false, require_github_account: false },
      pull_requests: { include_merge_commits: false },
    });
    assert.equal(nothingEnforced.pullRequests.includeMergeCommits, false);
    // Review finding R4-1: enforce mode alone is enough, even with no required engine.
    expectConfigError(
      {
        version: 1,
        policy: { enforcement: 'enforce' },
        signatures: { required: false },
        identity: { require_verified_github_identity: false, require_github_account: false, allowed_domains: ['acme.com'] },
        pull_requests: { include_merge_commits: false },
      },
      /include_merge_commits cannot be false/,
    );
  });

  it('accepts a case-only organisation difference from github_membership and requires the needed engines', () => {
    const policy = teamPolicy({ github_membership: { required: true, organization: 'ACME' } });
    assert.deepEqual(requiredEngines(policy), ['signature', 'identity', 'membership']);
    assert.deepEqual(requiredEngines(teamPolicy({ identity: { require_verified_github_identity: false } })), ['signature', 'identity', 'membership']);
  });
});

describe('Model B: explicit developer allowlist', () => {
  it('authorises a listed GitHub username (case-insensitive) for every role', async () => {
    const report = await evaluate(allowlistPolicy({ github_users: ['ALICE'] }), commitDetail());
    const checks = authChecks(report);
    assert.deepEqual(checks.map((check) => check.id), ['authorization.author', 'authorization.committer', 'authorization.signer']);
    assert.ok(checks.every((check) => check.status === 'passed' && check.code === 'DEVELOPER_AUTHORIZED' && check.engine === 'identity'));
    assert.equal(report.outcome, 'passed');
  });

  it('rejects an unlisted username even though the domain is approved', async () => {
    const report = await evaluate(allowlistPolicy({ github_users: ['bob'] }), commitDetail());
    assert.equal(report.outcome, 'failed');
    assert.ok(report.checks.some((check) => check.id === 'identity.author.allowed' && check.status === 'passed' && check.code === 'IDENTITY_DOMAIN_ALLOWED'));
    assert.ok(authChecks(report).every((check) => check.status === 'failed' && check.code === 'DEVELOPER_NOT_AUTHORIZED'));
  });

  it('authorises a listed email only when GitHub linked it to an account', async () => {
    const policy = allowlistPolicy({ emails: ['Bob@Acme.com'] });
    const linked = await evaluate(policy, commitDetail(person('bob', 'bob@acme.com')));
    assert.equal(linked.outcome, 'passed');
    assert.equal(authChecks(linked)[0]?.detail?.matchedBy, 'email');

    const unlinked = commitDetail({ ...person('bob', 'bob@acme.com'), author: null, committer: null });
    const report = await evaluate(policy, unlinked);
    assert.equal(report.outcome, 'failed');
    assert.ok(authChecks(report).every((check) => check.code === 'DEVELOPER_IDENTITY_UNVERIFIED' && check.status === 'failed'));
  });

  it('rejects an unlisted email', async () => {
    const report = await evaluate(allowlistPolicy({ emails: ['bob@acme.com'] }), commitDetail(person('carol', 'carol@acme.com')));
    assert.ok(authChecks(report).every((check) => check.code === 'DEVELOPER_NOT_AUTHORIZED'));
  });

  it('is not satisfied by identity allowlists or email exceptions', async () => {
    const policy = allowlistPolicy(
      { github_users: ['someone-else'] },
      {
        identity: { allowed_emails: ['alice@acme.com'], allowed_github_users: ['alice'] },
        exceptions: { allowed_emails: [{ email: 'alice@acme.com', reason: 'contractor' }] },
      },
    );
    const report = await evaluate(policy, commitDetail());
    assert.equal(report.outcome, 'failed');
    assert.equal(authChecks(report).filter((check) => check.status === 'failed').length, 3);
  });

  it('evaluates author and committer independently', async () => {
    const detail = commitDetail({
      ...person('alice', 'alice@acme.com'),
      committer: { login: 'mallory', id: 9, type: 'User' },
      commit: { ...person('alice', 'alice@acme.com').commit, committer: { name: 'Mallory', email: 'mallory@acme.com', date: null } },
    });
    const report = await evaluate(allowlistPolicy({ github_users: ['alice'] }), detail);
    const byId = Object.fromEntries(authChecks(report).map((check) => [check.id, check.status]));
    assert.deepEqual(byId, { 'authorization.author': 'passed', 'authorization.committer': 'failed', 'authorization.signer': 'failed' });
  });

  describe('bots never substitute for an authorised developer (review finding CT-2)', () => {
    const DEPENDABOT_EMAIL = '49699333+dependabot[bot]@users.noreply.github.com';
    const policy = allowlistPolicy({ github_users: ['alice'] }, { exceptions: { allowed_bots: ['dependabot[bot]'] } });
    const botAuthored = (committerLogin: string, committerEmail: string) =>
      commitDetail({
        ...person('dependabot[bot]', DEPENDABOT_EMAIL, 'Bot'),
        committer: { login: committerLogin, id: 9, type: 'User' },
        commit: { ...person('dependabot[bot]', DEPENDABOT_EMAIL, 'Bot').commit, committer: { name: committerLogin, email: committerEmail, date: null } },
      });
    const byId = (report: Awaited<ReturnType<typeof evaluate>>) => Object.fromEntries(authChecks(report).map((check) => [check.id, `${check.status}:${check.code}`]));

    it('fails an all-bot commit even though the bot is an allowed exception', async () => {
      const report = await evaluate(policy, commitDetail(person('dependabot[bot]', DEPENDABOT_EMAIL, 'Bot')));
      assert.equal(report.outcome, 'failed');
      assert.deepEqual(byId(report), {
        'authorization.author': 'skipped:DEVELOPER_AUTHORIZATION_BOT_EXCEPTION',
        'authorization.committer': 'failed:AUTOMATION_NOT_A_DEVELOPER',
        'authorization.signer': 'failed:AUTOMATION_NOT_A_DEVELOPER',
      });
    });

    it('passes approved automation: a bot-authored change committed and signed by an authorised developer', async () => {
      const report = await evaluate(policy, botAuthored('alice', 'alice@acme.com'));
      assert.equal(report.outcome, 'passed');
      assert.deepEqual(byId(report), {
        'authorization.author': 'skipped:DEVELOPER_AUTHORIZATION_BOT_EXCEPTION',
        'authorization.committer': 'passed:DEVELOPER_AUTHORIZED',
        'authorization.signer': 'passed:DEVELOPER_AUTHORIZED',
      });
    });

    it('fails a bot-authored change committed by an unauthorised human', async () => {
      const report = await evaluate(policy, botAuthored('mallory', 'mallory@acme.com'));
      assert.equal(report.outcome, 'failed');
      assert.equal(byId(report)['authorization.committer'], 'failed:DEVELOPER_NOT_AUTHORIZED');
    });

    it('fails a human account using a bot name (GitHub reports type User)', async () => {
      const report = await evaluate(policy, commitDetail(person('dependabot[bot]', 'x@acme.com', 'User')));
      assert.ok(authChecks(report).every((check) => check.status === 'failed'));
    });

    it('fails a bot or web-flow committer even when listed as a developer or a team member, without a team lookup', async () => {
      // A bot login cannot be listed as a developer at all: the schema accepts only GitHub user logins.
      expectConfigError(rawPolicy({ developer_authorization: { required: true, model: 'allowlist', allowlist: { github_users: ['renovate[bot]'] } } }), /schema validation/);

      const { github, calls } = client([teamRoute, memberRoute('web-flow', { body: { state: 'active' } })]);
      const webFlow = commitDetail({
        ...person('alice', 'alice@acme.com'),
        committer: { login: 'web-flow', id: 19864447, type: 'User' },
        commit: { ...person('alice', 'alice@acme.com').commit, committer: { name: 'GitHub', email: 'noreply@github.com', date: null } },
      });
      const team = await evaluate(teamPolicy(), webFlow, authorizer(github));
      assert.equal(byId(team)['authorization.committer'], 'failed:AUTOMATION_NOT_A_DEVELOPER');
      assert.ok(!calls.some((call) => call.url.includes('/memberships/web-flow')));
    });
  });

  it('matches a mixed-case GitHub login on the commit against a lower-case allowlist (review finding L-2)', async () => {
    const report = await evaluate(allowlistPolicy({ github_users: ['alice'] }), commitDetail(person('Alice', 'alice@acme.com')));
    assert.equal(report.outcome, 'passed');
  });
});

describe('Model C: GitHub Team authorisation', () => {
  it('authorises an active team member after confirming the team belongs to the organisation', async () => {
    const { github, calls } = client([teamRoute, memberRoute('alice', { body: { state: 'active', role: 'member' } })]);
    const result = await authorizer(github).check('alice');
    assert.equal(result.status, 'TEAM_AUTHORIZED');
    assert.equal(result.teamId, 42);
    assert.deepEqual(calls.map((call) => new URL(call.url).pathname), [teamUrl, `${teamUrl}/memberships/alice`]);
  });

  it('rejects an organisation member who is not on the team, or was removed from it (404)', async () => {
    const { github } = client([teamRoute, memberRoute('bob', { status: 404, body: { message: 'Not Found' } })]);
    const result = await authorizer(github).check('bob');
    assert.equal(result.status, 'NOT_A_TEAM_MEMBER');
    assert.equal(result.state, 'absent');
  });

  it('does not treat a pending team invitation as membership', async () => {
    const { github } = client([teamRoute, memberRoute('carol', { body: { state: 'pending', role: 'member' } })]);
    assert.equal((await authorizer(github).check('carol')).status, 'TEAM_MEMBERSHIP_PENDING');
  });

  it('fails closed on a wrong team slug (team lookup 404) without querying membership', async () => {
    const { github, calls } = client([{ url: (url) => url.endsWith(teamUrl), status: 404, body: { message: 'Not Found' } }]);
    const result = await authorizer(github).check('alice');
    assert.equal(result.status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    assert.match(result.message, /not found or is not visible/);
    assert.equal(calls.length, 1);
  });

  it('refuses a team GitHub reports under another organisation or slug', async () => {
    for (const body of [
      { ...teamBody, organization: { login: 'acme-evil', id: 8 } },
      { ...teamBody, organization: null },
      { ...teamBody, slug: 'commit-trusted-developers-2' },
      { ...teamBody, id: '42' },
    ]) {
      const { github } = client([{ url: (url) => url.endsWith(teamUrl), body }, memberRoute('alice', { body: { state: 'active' } })]);
      assert.equal((await authorizer(github).check('alice')).status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    }
  });

  it('reports missing credentials and missing App permission as unavailable, never membership', async () => {
    const none = await authorizer(null, 'GitHub App credentials are missing').check('alice');
    assert.equal(none.status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    assert.match(none.message, /missing/);

    const { github } = client([{ url: (url) => url.endsWith(teamUrl), status: 403, body: { message: 'Resource not accessible by integration' } }]);
    const denied = await authorizer(github).check('alice');
    assert.equal(denied.status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    assert.match(denied.message, /Members: read/);

    const { github: memberDenied } = client([teamRoute, memberRoute('alice', { status: 403, body: { message: 'Forbidden' } })]);
    assert.equal((await authorizer(memberDenied).check('alice')).status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
  });

  it('treats 429, rate-limited 403 and 5xx responses as unavailable', async () => {
    const responses: Array<Omit<MockRoute, 'url'>> = [
      { status: 429, body: { message: 'secondary rate limit' }, headers: { 'retry-after': '1' } },
      { status: 403, body: { message: 'API rate limit exceeded' }, headers: { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1' } },
      { status: 500, body: { message: 'boom' } },
      { status: 502, body: '' },
      { status: 503, body: '' },
    ];
    for (const response of responses) {
      const { github } = client([teamRoute, memberRoute('alice', response)]);
      const result = await authorizer(github).check('alice');
      assert.equal(result.status, 'TEAM_AUTHORIZATION_UNAVAILABLE', `status ${response.status}`);
    }
    // Review finding I-2: a secondary rate limit is a 403 with quota remaining; it must not be reported as a missing permission.
    const secondary = { status: 403, body: { message: 'You have exceeded a secondary rate limit.' }, headers: { 'retry-after': '60', 'x-ratelimit-remaining': '4000' } };
    const { github } = client([teamRoute, memberRoute('alice', secondary)]);
    const result = await authorizer(github).check('alice');
    assert.equal(result.status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    assert.match(result.message, /secondary rate limit/);
    assert.doesNotMatch(result.message, /Members: read/);
  });

  it('recovers from a transient failure through the bounded client retry', async () => {
    let attempts = 0;
    const sleeps: number[] = [];
    const flaky: MockRoute = {
      url: (url) => {
        if (!url.endsWith(`${teamUrl}/memberships/alice`)) return false;
        attempts += 1;
        return attempts === 1;
      },
      status: 503,
      body: '',
    };
    const { github } = client([flaky, teamRoute, memberRoute('alice', { body: { state: 'active' } })], 2, sleeps);
    assert.equal((await authorizer(github).check('alice')).status, 'TEAM_AUTHORIZED');
    assert.equal(sleeps.length, 1);
  });

  it('treats an unrecognised membership state or an exhausted request budget as unavailable', async () => {
    const { github } = client([teamRoute, memberRoute('alice', { body: { state: 'maintainer' } })]);
    assert.equal((await authorizer(github).check('alice')).status, 'TEAM_AUTHORIZATION_UNAVAILABLE');

    const { fetchImpl } = createFetchMock([teamRoute, memberRoute('alice', { body: { state: 'active' } })]);
    const tiny = new GitHubClient({ token: 't', apiBaseUrl: 'https://api.github.test', timeoutMs: 1000, maxRequests: 1, retries: 0, logger, fetchImpl });
    const result = await authorizer(tiny).check('alice');
    assert.equal(result.status, 'TEAM_AUTHORIZATION_UNAVAILABLE');
    assert.match(result.message, /request limit/);
  });

  it('deduplicates lookups within a run: one team lookup, one request per login, including concurrent checks', async () => {
    const { github, calls } = client([
      teamRoute,
      memberRoute('alice', { body: { state: 'active' } }),
      memberRoute('bob', { status: 404, body: { message: 'Not Found' } }),
    ]);
    const team = authorizer(github);
    await Promise.all([team.check('alice'), team.check('ALICE'), team.check('bob'), team.check('alice')]);
    await team.check('Bob');
    const paths = calls.map((call) => new URL(call.url).pathname);
    assert.equal(paths.filter((p) => p === teamUrl).length, 1);
    assert.equal(paths.filter((p) => p.endsWith('/memberships/alice')).length, 1);
    assert.equal(paths.filter((p) => p.endsWith('/memberships/bob')).length, 1);
  });

  it('applies removal from the team on the next run: nothing is cached across runs', async () => {
    let onTeam = true;
    const routes: MockRoute[] = [
      teamRoute,
      { url: (url) => url.endsWith(`${teamUrl}/memberships/alice`) && onTeam, body: { state: 'active' } },
      { url: (url) => url.endsWith(`${teamUrl}/memberships/alice`) && !onTeam, status: 404, body: { message: 'Not Found' } },
    ];
    const { github } = client(routes);
    assert.equal((await authorizer(github).check('alice')).status, 'TEAM_AUTHORIZED');
    onTeam = false;
    assert.equal((await authorizer(github).check('alice')).status, 'NOT_A_TEAM_MEMBER');
  });

  it('counts a child-team member as GitHub reports it (active membership of the parent team)', async () => {
    // GitHub: "Team members will include the members of child teams." Commit Trust trusts that answer and adds no direct-only filter.
    const { github } = client([teamRoute, memberRoute('dana', { body: { state: 'active', role: 'member' } })]);
    assert.equal((await authorizer(github).check('dana')).status, 'TEAM_AUTHORIZED');
  });

  it('maps team results onto commit checks: authorised, rejected and unavailable', async () => {
    const policy = teamPolicy();
    const { github } = client([
      teamRoute,
      memberRoute('alice', { body: { state: 'active' } }),
      memberRoute('bob', { status: 404, body: { message: 'Not Found' } }),
      memberRoute('erin', { status: 500, body: { message: 'boom' } }),
    ]);
    const team = authorizer(github);
    const ok = await evaluate(policy, commitDetail(), team);
    assert.ok(authChecks(ok).every((check) => check.status === 'passed' && check.engine === 'membership'));
    const no = await evaluate(policy, commitDetail(person('bob', 'bob@acme.com')), team);
    assert.ok(authChecks(no).every((check) => check.status === 'failed' && check.code === 'NOT_A_TEAM_MEMBER'));
    const down = await evaluate(policy, commitDetail(person('erin', 'erin@acme.com')), team);
    assert.ok(authChecks(down).every((check) => check.status === 'unavailable' && check.failureKey === 'developer_authorization_unavailable'));
    assert.equal(down.outcome, 'failed');
    const missing = await evaluate(policy, commitDetail(), null);
    assert.equal(missing.outcome, 'failed');
  });

  it('fails an unlinked identity without calling the API', async () => {
    const { github, calls } = client([teamRoute]);
    const report = await evaluate(teamPolicy(), commitDetail({ author: null, committer: null }), authorizer(github));
    assert.ok(authChecks(report).every((check) => check.code === 'DEVELOPER_IDENTITY_UNVERIFIED' && check.status === 'failed'));
    assert.equal(calls.length, 0);
  });
});

describe('GitHub App request budget', () => {
  const person = (login: string, committer = login) =>
    commitDetail({ author: { login, id: 1, type: 'User' }, committer: { login: committer, id: 2, type: 'User' } });
  const both = makePolicy({
    github_membership: { required: true, organization: ORG },
    developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG, team: TEAM } },
  });

  it('keeps the v0.1.0 budget of 50 for small runs and policies without the feature', () => {
    assert.equal(appRequestBudget(makePolicy(), [person('alice')], 300, 2), 50);
    assert.equal(appRequestBudget(both, [person('alice')], 300, 2), 50);
    assert.equal(appRequestBudget(both, [person('alice')], 20, 2), 20);
  });

  it('counts each distinct account once, case-insensitively, with retry headroom', () => {
    const details = Array.from({ length: 30 }, (_, i) => person(`dev${i}`, i % 2 ? `DEV${i}` : 'ci-bot'));
    // 30 authors + ci-bot = 31 accounts; 2 lookups each + 1 team resolution = 63; x3 for two retries.
    assert.equal(appRequestBudget(both, details, 300, 2), 189);
    assert.equal(appRequestBudget(both, details, 100, 2), 100);
    assert.equal(appRequestBudget(both, details, 300, 0), 63);
  });

  it('only counts roles the policy evaluates and lookups the policy requires', () => {
    const details = Array.from({ length: 40 }, (_, i) => person(`a${i}`, `c${i}`));
    const committersOnly = makePolicy({ identity: { verify_author: false }, developer_authorization: { required: true, model: 'github_team', github_team: { organization: ORG, team: TEAM } } });
    assert.equal(appRequestBudget(committersOnly, details, 300, 0), 50); // 40 committers x 1 + 1
    assert.equal(appRequestBudget(both, details, 1000, 0), 161); // 80 accounts x 2 + 1
  });
});
