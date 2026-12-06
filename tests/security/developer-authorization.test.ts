import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { runHarness, basePolicy } from '../helpers/harness.js';
import { commitDetail, type MockRoute } from '../helpers/factories.js';

const TEAM = 'commit-trusted-developers';
const teamPath = `/orgs/acme/teams/${TEAM}`;

// 100 employees share the approved domain; only team members may produce passing commits.
const alice = commitDetail({ sha: '1'.repeat(40) }); // on the team
const aliceSecond = commitDetail({ sha: '2'.repeat(40) });
const bob = commitDetail({
  sha: '3'.repeat(40),
  author: { login: 'bob', id: 2, type: 'User' },
  committer: { login: 'bob', id: 2, type: 'User' },
  commit: {
    message: 'domain-approved employee, not a designated developer',
    author: { name: 'Bob', email: 'bob@acme.com', date: null },
    committer: { name: 'Bob', email: 'bob@acme.com', date: null },
    verification: commitDetail().commit.verification,
  },
});
const aliceUnsigned = commitDetail({
  sha: '4'.repeat(40),
  commit: {
    message: 'unsigned',
    author: { name: 'Alice', email: 'alice@acme.com', date: null },
    committer: { name: 'Alice', email: 'alice@acme.com', date: null },
    verification: { verified: false, reason: 'unsigned', signature: null, payload: null, verified_at: null },
  },
});

const teamRoutes = (members: Record<string, 'active' | 'absent'>): MockRoute[] => [
  { url: (url) => url.endsWith(teamPath), body: { id: 42, slug: TEAM, organization: { login: 'acme', id: 7 } } },
  ...Object.entries(members).map(([login, state]) => ({
    url: (url: string) => url.endsWith(`${teamPath}/memberships/${login}`),
    ...(state === 'active' ? { body: { state: 'active', role: 'member' } } : { status: 404, body: { message: 'Not Found' } }),
  })),
];

const teamPolicy = {
  ...basePolicy,
  github_membership: { required: true, organization: 'acme' },
  developer_authorization: { required: true, model: 'github_team', github_team: { organization: 'acme', team: TEAM } },
};

const authChecks = (result: Awaited<ReturnType<typeof runHarness>>) =>
  (result.reportJson?.commits ?? []).flatMap((commit) => commit.checks).filter((check) => check.id.startsWith('authorization.'));

describe('Developer authorisation: end-to-end security regressions', { concurrency: 1 }, () => {
  it('passes a signed, domain-approved, organisation member who is on the team, with deduplicated lookups', async () => {
    const result = await runHarness({ commits: [alice, aliceSecond], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(result.exitCode, 0);
    assert.equal(authChecks(result).length, 6);
    assert.ok(authChecks(result).every((check) => check.status === 'passed'));
    const paths = result.calls.map((call) => new URL(call.url).pathname);
    assert.equal(paths.filter((p) => p === teamPath).length, 1);
    assert.equal(paths.filter((p) => p === `${teamPath}/memberships/alice`).length, 1);
  });

  it('domain approval and organisation membership do not bypass team authorisation', async () => {
    const result = await runHarness({ commits: [bob], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ bob: 'absent' }) });
    assert.equal(result.exitCode, 1);
    const checks = result.reportJson?.commits[0]?.checks ?? [];
    assert.ok(checks.some((check) => check.code === 'IDENTITY_DOMAIN_ALLOWED' && check.status === 'passed'));
    assert.ok(checks.some((check) => check.code === 'MEMBERSHIP_VERIFIED' && check.status === 'passed'));
    assert.ok(authChecks(result).every((check) => check.code === 'NOT_A_TEAM_MEMBER' && check.status === 'failed'));
  });

  it('email allowlists and email exceptions do not bypass team authorisation', async () => {
    const result = await runHarness({
      commits: [bob],
      policy: {
        ...teamPolicy,
        identity: { ...basePolicy.identity, allowed_emails: ['bob@acme.com'] },
        exceptions: { allowed_emails: [{ email: 'bob@acme.com', reason: 'test' }] },
      },
      withAppCredentials: true,
      extraRoutes: teamRoutes({ bob: 'absent' }),
    });
    assert.equal(result.exitCode, 1);
    assert.ok(authChecks(result).every((check) => check.status === 'failed'));
  });

  it('a bot exception does not cover a human developer', async () => {
    const result = await runHarness({
      commits: [bob],
      policy: { ...teamPolicy, exceptions: { allowed_bots: ['dependabot[bot]'] } },
      withAppCredentials: true,
      extraRoutes: teamRoutes({ bob: 'absent' }),
    });
    assert.equal(result.exitCode, 1);
    assert.ok(!authChecks(result).some((check) => check.status === 'skipped'));
  });

  it('missing membership evidence fails closed: no App credentials', async () => {
    const result = await runHarness({ commits: [alice], policy: teamPolicy, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(result.exitCode, 1);
    assert.ok(authChecks(result).every((check) => check.status === 'unavailable' && /missing/i.test(check.message)));
    assert.ok(!result.calls.some((call) => call.url.includes('/teams/')));
  });

  it('missing membership evidence fails closed: App lacks Members permission', async () => {
    const result = await runHarness({
      commits: [alice],
      policy: { ...basePolicy, developer_authorization: teamPolicy.developer_authorization },
      withAppCredentials: true,
      extraRoutes: [{ url: (url) => url.endsWith(teamPath), status: 403, body: { message: 'Resource not accessible by integration' } }],
    });
    assert.equal(result.exitCode, 1);
    assert.ok(authChecks(result).every((check) => check.status === 'unavailable'));
  });

  it('signature verification remains mandatory for an authorised team member', async () => {
    const result = await runHarness({ commits: [aliceUnsigned], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(result.exitCode, 1);
    const checks = result.reportJson?.commits[0]?.checks ?? [];
    assert.ok(checks.some((check) => check.code === 'UNSIGNED_COMMIT' && check.status === 'failed'));
    assert.ok(authChecks(result).every((check) => check.status === 'passed'));
  });

  it('a run that delegates the membership engine is never a pass under Model C', async () => {
    const result = await runHarness({
      commits: [alice],
      policy: { ...basePolicy, developer_authorization: teamPolicy.developer_authorization },
      inputs: { INPUT_ENGINES: 'signature,identity' },
      withAppCredentials: true,
      extraRoutes: teamRoutes({ alice: 'active' }),
    });
    assert.equal(result.exitCode, 1);
    assert.equal(result.reportJson?.summary.result, 'partial');
  });

  it('Model B end to end: listed developer passes, unlisted domain-approved employee fails, no App needed', async () => {
    const policy = { ...basePolicy, developer_authorization: { required: true, model: 'allowlist', allowlist: { github_users: ['alice'] } } };
    const ok = await runHarness({ commits: [alice], policy });
    assert.equal(ok.exitCode, 0);
    const denied = await runHarness({ commits: [bob], policy });
    assert.equal(denied.exitCode, 1);
    assert.ok(authChecks(denied).every((check) => check.code === 'DEVELOPER_NOT_AUTHORIZED'));
  });

  it('existing policies without the feature keep their behaviour and emit no authorisation checks', async () => {
    const result = await runHarness({ commits: [alice, bob], policy: basePolicy });
    assert.equal(result.exitCode, 0);
    assert.equal(authChecks(result).length, 0);
  });
});

// One distinct developer per commit; `committer` defaults to the author.
const developer = (i: number, committer = `dev${i}`) => {
  const author = `dev${i}`;
  return commitDetail({
    sha: (i + 1).toString(16).padStart(40, 'c'),
    author: { login: author, id: 1000 + i, type: 'User' },
    committer: { login: committer, id: 5000 + i, type: 'User' },
    commit: {
      message: `change ${i}`,
      author: { name: author, email: `${author}@acme.com`, date: null },
      committer: { name: committer, email: `${committer}@acme.com`, date: null },
      verification: commitDetail().commit.verification,
    },
  });
};
const everyoneOnTeam: MockRoute[] = [
  teamRoutes({})[0]!,
  { url: (url) => url.includes(`${teamPath}/memberships/`), body: { state: 'active', role: 'member' } },
];
const requestCounts = (result: Awaited<ReturnType<typeof runHarness>>) => {
  const paths = result.calls.map((call) => new URL(call.url).pathname);
  return {
    main: paths.filter((p) => p.startsWith('/repos/')).length,
    token: paths.filter((p) => p.startsWith('/app/')).length,
    org: paths.filter((p) => p.startsWith('/orgs/acme/memberships/')).length,
    team: paths.filter((p) => p.startsWith(teamPath)).length,
  };
};

describe('Developer authorisation: API request budget (Model C with organisation membership)', { concurrency: 1 }, () => {
  // main = policy read + PR read + commit list page + PR re-read + one detail per commit.
  // App  = one org lookup and one team lookup per distinct account, plus one team resolution.
  for (const n of [1, 10, 25, 40, 100]) {
    it(`${n} commit(s), a different developer on each: exact request counts`, async () => {
      const result = await runHarness({ commits: Array.from({ length: n }, (_, i) => developer(i)), policy: teamPolicy, withAppCredentials: true, extraRoutes: everyoneOnTeam });
      assert.equal(result.exitCode, 0, result.stdout);
      assert.deepEqual(requestCounts(result), { main: n + 4, token: 1, org: n, team: n + 1 });
    });
  }

  it('100 commits by one developer cost three App requests', async () => {
    const commits = Array.from({ length: 100 }, (_, i) => commitDetail({ sha: (i + 1).toString(16).padStart(40, 'd') }));
    const result = await runHarness({ commits, policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(result.exitCode, 0, result.stdout);
    assert.deepEqual(requestCounts(result), { main: 104, token: 1, org: 1, team: 2 });
  });

  it('fails closed when the distinct accounts exceed limits.max_api_requests', async () => {
    // 100 commits with distinct authors and committers: 200 accounts need 401 App requests, above the default 300.
    const commits = Array.from({ length: 100 }, (_, i) => developer(i, `committer${i}`));
    const result = await runHarness({ commits, policy: teamPolicy, withAppCredentials: true, extraRoutes: everyoneOnTeam });
    assert.equal(result.exitCode, 1);
    const counts = requestCounts(result);
    assert.equal(counts.org + counts.team, 300);
    const unavailable = (result.reportJson?.commits ?? []).flatMap((commit) => commit.checks).filter((check) => check.status === 'unavailable');
    assert.ok(unavailable.length > 0 && unavailable.every((check) => /request limit/i.test(check.message)));
    assert.ok(unavailable.some((check) => check.code === 'DEVELOPER_AUTHORIZATION_UNAVAILABLE'));
  });
});

describe('Developer authorisation: revocation', { concurrency: 1 }, () => {
  it('a developer removed from the team fails on the next run of the same pull request', async () => {
    const before = await runHarness({ commits: [alice, aliceSecond], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(before.exitCode, 0);
    // Removal happens in GitHub between runs; nothing is cached across runs.
    const after = await runHarness({ commits: [alice, aliceSecond], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'absent' }) });
    assert.equal(after.exitCode, 1);
    assert.equal(after.outputs.result, 'failed');
    assert.ok(authChecks(after).length === 6 && authChecks(after).every((check) => check.code === 'NOT_A_TEAM_MEMBER'));
  });
});

// Review finding H-1: a merge commit can carry arbitrary changes, so skipping it let unverified code through.
const unsignedOutsiderMerge = commitDetail({
  sha: '6'.repeat(40),
  parents: [{ sha: '1'.repeat(40) }, { sha: 'a'.repeat(40) }],
  author: { login: 'mallory', id: 66, type: 'User' },
  committer: { login: 'mallory', id: 66, type: 'User' },
  commit: {
    message: 'Merge branch main (with extra changes)',
    author: { name: 'Mallory', email: 'mallory@evil.example', date: null },
    committer: { name: 'Mallory', email: 'mallory@evil.example', date: null },
    verification: { verified: false, reason: 'unsigned', signature: null, payload: null, verified_at: null },
  },
});

describe('Merge commits are evaluated', { concurrency: 1 }, () => {
  it('an unsigned merge commit by a non-member fails the pull request instead of being skipped', async () => {
    const result = await runHarness({
      commits: [alice, unsignedOutsiderMerge],
      policy: teamPolicy,
      withAppCredentials: true,
      extraRoutes: teamRoutes({ alice: 'active', mallory: 'absent' }),
    });
    assert.equal(result.exitCode, 1);
    assert.equal(result.reportJson?.summary.result, 'failed');
    assert.equal(result.reportJson?.summary.commits, 2);
    const merge = result.reportJson?.commits.find((commit) => commit.sha === unsignedOutsiderMerge.sha);
    assert.ok(merge, 'the merge commit is evaluated');
    assert.ok(merge.checks.some((check) => check.id.startsWith('authorization.') && check.status === 'failed'));
    assert.ok(merge.checks.some((check) => check.id.startsWith('signature') && check.status === 'failed'));
  });

  it('the signature control alone also rejects an unsigned merge commit (v0.1.0 policies)', async () => {
    const result = await runHarness({ commits: [alice, unsignedOutsiderMerge], policy: basePolicy });
    assert.equal(result.exitCode, 1);
    assert.equal(result.reportJson?.summary.commits, 2);
  });

  it('a GitHub "Update branch" merge (committer web-flow) is evaluated and fails developer authorisation', async () => {
    const updateBranch = commitDetail({
      sha: '7'.repeat(40),
      parents: [{ sha: '1'.repeat(40) }, { sha: 'b'.repeat(40) }],
      committer: { login: 'web-flow', id: 19864447, type: 'User' },
      commit: {
        message: "Merge branch 'main' into feature",
        author: { name: 'Alice', email: 'alice@acme.com', date: null },
        committer: { name: 'GitHub', email: 'noreply@github.com', date: null },
        verification: commitDetail().commit.verification,
      },
    });
    const result = await runHarness({
      commits: [alice, updateBranch],
      policy: teamPolicy,
      withAppCredentials: true,
      extraRoutes: teamRoutes({ alice: 'active', 'web-flow': 'absent' }),
    });
    assert.equal(result.exitCode, 1);
    const merge = result.reportJson?.commits.find((commit) => commit.sha === updateBranch.sha);
    assert.ok(merge?.checks.some((check) => check.id === 'authorization.committer' && check.status === 'failed'));
  });
});
