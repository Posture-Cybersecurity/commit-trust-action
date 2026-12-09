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
    // Review finding I-1: the failure must come from the merge commit itself, not from another commit.
    const bySha = new Map((result.reportJson?.commits ?? []).map((commit) => [commit.sha, commit]));
    assert.equal(bySha.get(alice.sha)?.failedRequired, 0);
    const merge = bySha.get(unsignedOutsiderMerge.sha);
    assert.ok(merge && merge.failedRequired > 0);
    assert.ok(merge.checks.some((check) => check.id === 'signature.verified' && check.status === 'failed' && check.code === 'UNSIGNED_COMMIT'));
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

  // Review finding R4-1: an identity allowlist with no required engine let include_merge_commits: false skip an outsider's merge.
  const allowlistOnly = {
    version: 1,
    signatures: { required: false },
    identity: { require_verified_github_identity: false, require_github_account: false, allowed_domains: ['acme.com'] },
    pull_requests: { include_merge_commits: false },
  };

  it('merge commits cannot be skipped in enforce mode, even when only an identity allowlist is enforced (R4-1)', async () => {
    const result = await runHarness({ commits: [alice, unsignedOutsiderMerge], policy: { ...allowlistOnly, policy: { enforcement: 'enforce' } } });
    assert.equal(result.exitCode, 1);
    assert.equal(result.reportJson?.summary.result, 'error');
    assert.equal(result.reportJson?.errors[0]?.code, 'CONFIG_INVALID');
    assert.match(result.reportJson?.errors[0]?.message ?? '', /include_merge_commits cannot be false/);
  });

  it('the enforcement input cannot turn an audit policy that skips merge commits into an enforcing run (R4-1)', async () => {
    const policy = { ...allowlistOnly, policy: { enforcement: 'audit' } };
    const audit = await runHarness({ commits: [alice, unsignedOutsiderMerge], policy });
    assert.equal(audit.exitCode, 0, 'audit mode may still skip merge commits; nothing is enforced');
    assert.equal(audit.reportJson?.summary.commits, 1);

    const enforced = await runHarness({ commits: [alice, unsignedOutsiderMerge], policy, inputs: { INPUT_ENFORCEMENT: 'true' } });
    assert.equal(enforced.exitCode, 1);
    assert.equal(enforced.reportJson?.errors[0]?.code, 'CONFIG_INVALID');
  });
});

// Review finding CT-1: a mallory-written commit that uses alice's email, so GitHub links it to alice.
const impersonation = commitDetail({
  sha: '8'.repeat(40),
  commit: {
    message: 'written by mallory with alice email',
    author: { name: 'Alice', email: 'alice@acme.com', date: null },
    committer: { name: 'Alice', email: 'alice@acme.com', date: null },
    verification: { verified: false, reason: 'unsigned', signature: null, payload: null, verified_at: null },
  },
});

describe('Developer authorisation cannot be weakened by failure actions (CT-1)', { concurrency: 1 }, () => {
  for (const key of ['unsigned_commit', 'invalid_signature', 'unverified_email', 'verification_unavailable', 'unauthorized_developer', 'developer_authorization_unavailable']) {
    it(`rejects failure_policy.${key}: warn before evaluating any commit`, async () => {
      const result = await runHarness({
        commits: [impersonation],
        policy: { ...teamPolicy, failure_policy: { [key]: 'warn' } },
        withAppCredentials: true,
        extraRoutes: teamRoutes({ alice: 'active' }),
      });
      assert.equal(result.exitCode, 1);
      assert.equal(result.reportJson?.summary.result, 'error');
      assert.equal(result.reportJson?.summary.commits, 0);
      assert.equal(result.reportJson?.errors[0]?.code, 'CONFIG_INVALID');
      assert.match(result.reportJson?.errors[0]?.message ?? '', new RegExp(`failure_policy\\.${key} is "warn" but must be "fail"`));
      assert.ok(!result.calls.some((call) => call.url.includes('/memberships/')), 'no membership lookups for a rejected policy');
    });
  }

  it('the impersonating commit fails under the default actions', async () => {
    const result = await runHarness({ commits: [impersonation], policy: teamPolicy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(result.exitCode, 1);
    assert.ok(result.reportJson?.commits[0]?.checks.some((check) => check.id === 'signature.verified' && check.code === 'UNSIGNED_COMMIT' && check.status === 'failed'));
  });
});

const BOT = { login: 'github-actions[bot]', id: 41898282, type: 'Bot' };
const BOT_EMAIL = '41898282+github-actions[bot]@users.noreply.github.com';
const botException = { allowed_bots: [{ login: 'github-actions[bot]', reason: 'release automation' }], allowed_emails: [] };

describe('Bots never substitute for an authorised developer (CT-2)', { concurrency: 1 }, () => {
  it('fails an all-bot commit with a GitHub-verified signature, without looking the bot up', async () => {
    const allBot = commitDetail({
      sha: '9'.repeat(40),
      author: BOT,
      committer: BOT,
      commit: { ...commitDetail().commit, author: { name: 'github-actions[bot]', email: BOT_EMAIL, date: null }, committer: { name: 'github-actions[bot]', email: BOT_EMAIL, date: null } },
    });
    const result = await runHarness({ commits: [allBot], policy: { ...teamPolicy, exceptions: botException }, withAppCredentials: true, extraRoutes: teamRoutes({}) });
    assert.equal(result.exitCode, 1);
    const codes = Object.fromEntries(authChecks(result).map((check) => [check.id, `${check.status}:${check.code}`]));
    assert.deepEqual(codes, {
      'authorization.author': 'skipped:DEVELOPER_AUTHORIZATION_BOT_EXCEPTION',
      'authorization.committer': 'failed:AUTOMATION_NOT_A_DEVELOPER',
      'authorization.signer': 'failed:AUTOMATION_NOT_A_DEVELOPER',
    });
    assert.ok(!result.calls.some((call) => call.url.includes('/teams/') && call.url.includes('github-actions')));
  });

  const botAuthored = (committer: { login: string; email: string }, sha: string) =>
    commitDetail({
      sha,
      author: BOT,
      committer: { login: committer.login, id: 5, type: 'User' },
      commit: { ...commitDetail().commit, author: { name: 'github-actions[bot]', email: BOT_EMAIL, date: null }, committer: { name: committer.login, email: committer.email, date: null } },
    });

  it('passes approved automation: a bot-authored change committed and signed by a team member', async () => {
    const result = await runHarness({
      commits: [botAuthored({ login: 'alice', email: 'alice@acme.com' }, 'c'.repeat(40))],
      policy: { ...teamPolicy, exceptions: botException },
      withAppCredentials: true,
      extraRoutes: teamRoutes({ alice: 'active' }),
    });
    assert.equal(result.exitCode, 0);
    assert.equal(authChecks(result).find((check) => check.id === 'authorization.committer')?.code, 'DEVELOPER_AUTHORIZED');
  });

  it('fails a bot-authored change committed by an unauthorised human', async () => {
    const result = await runHarness({
      commits: [botAuthored({ login: 'bob', email: 'bob@acme.com' }, 'd'.repeat(40))],
      policy: { ...teamPolicy, exceptions: botException },
      withAppCredentials: true,
      extraRoutes: teamRoutes({ bob: 'absent' }),
    });
    assert.equal(result.exitCode, 1);
    assert.equal(authChecks(result).find((check) => check.id === 'authorization.committer')?.code, 'NOT_A_TEAM_MEMBER');
  });

  it('a human cannot claim the bot exception with the bot name and email', async () => {
    const fake = commitDetail({
      sha: 'e'.repeat(40),
      author: { login: 'mallory', id: 66, type: 'User' },
      committer: { login: 'mallory', id: 66, type: 'User' },
      commit: { ...commitDetail().commit, author: { name: 'github-actions[bot]', email: BOT_EMAIL, date: null }, committer: { name: 'github-actions[bot]', email: BOT_EMAIL, date: null } },
    });
    const result = await runHarness({ commits: [fake], policy: { ...teamPolicy, exceptions: botException }, withAppCredentials: true, extraRoutes: teamRoutes({ mallory: 'absent' }) });
    assert.equal(result.exitCode, 1);
    assert.ok(authChecks(result).every((check) => check.status === 'failed'));
  });
});

describe('Warn- and ignore-mode results are visibly not enforced (L-1, R3-2)', { concurrency: 1 }, () => {
  it('a pass that relied on a "warn" action is labelled in the report, job summary, annotation and status', async () => {
    const result = await runHarness({ commits: [aliceUnsigned], policy: { ...basePolicy, failure_policy: { unsigned_commit: 'warn' } }, inputs: { 'INPUT_POST-STATUS': 'true' } });
    assert.equal(result.exitCode, 0);
    assert.equal(result.reportJson?.summary.result, 'passed');
    assert.equal(result.reportJson?.summary.notEnforcedChecks, 1);
    assert.ok(result.reportJson?.warnings.some((warning) => warning.startsWith('Not enforced: 1 check(s)')));
    assert.match(result.summary, /PASSED, NOT FULLY ENFORCED/);
    assert.match(result.stdout, /::warning::Commit Trust passed for 1 commit\(s\), but 1 check\(s\) set to "warn" or "ignore" were not enforced/);
    const status = result.calls.find((call) => call.url.includes('/statuses/'));
    assert.match(String(status?.body ?? ''), /not enforced/);
    // Only the warned signature check counts; the signature type check skipped for an unsigned commit is not a policy failure.
    const typeCheck = result.reportJson?.commits[0]?.checks.find((check) => check.id === 'signature.type');
    assert.equal(typeCheck?.status, 'skipped');
  });

  it('a pass that relied on an "ignore" action is labelled too, not shown as fully enforced (review finding R3-2)', async () => {
    const policy = {
      ...basePolicy,
      identity: { require_verified_github_identity: false, allowed_domains: ['example.org'] },
      failure_policy: { unapproved_domain: 'ignore' },
    };
    const result = await runHarness({ commits: [alice], policy });
    assert.equal(result.exitCode, 0);
    assert.equal(result.reportJson?.summary.result, 'passed');
    const ignored = (result.reportJson?.commits[0]?.checks ?? []).filter((check) => check.status === 'skipped' && check.failureKey === 'unapproved_domain');
    assert.ok(ignored.length > 0, 'the unapproved domain is reported as an ignored check');
    assert.equal(result.reportJson?.summary.notEnforcedChecks, ignored.length);
    assert.match(result.summary, /PASSED, NOT FULLY ENFORCED/);
    assert.doesNotMatch(result.summary, /✅ PASSED/);
  });

  it('a fully enforced pass is not labelled', async () => {
    const result = await runHarness({ commits: [alice] });
    assert.equal(result.reportJson?.summary.notEnforcedChecks, 0);
    assert.match(result.summary, /✅ PASSED/);
    assert.doesNotMatch(result.summary, /NOT FULLY ENFORCED/);
  });
});

describe('Login case, identity allowlists and Model C without organisation membership (L-2)', { concurrency: 1 }, () => {
  const modelCOnly = { ...basePolicy, developer_authorization: teamPolicy.developer_authorization };

  it('Model C works without github_membership: members pass, others fail, no organisation lookups', async () => {
    const pass = await runHarness({ commits: [alice], policy: modelCOnly, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(pass.exitCode, 0);
    assert.ok(!pass.calls.some((call) => call.url.includes('/orgs/acme/memberships/')));
    const fail = await runHarness({ commits: [bob], policy: modelCOnly, withAppCredentials: true, extraRoutes: teamRoutes({ bob: 'absent' }) });
    assert.equal(fail.exitCode, 1);
    assert.ok(authChecks(fail).every((check) => check.code === 'NOT_A_TEAM_MEMBER'));
  });

  it('a mixed-case login is looked up once and authorised', async () => {
    const mixedCase = commitDetail({ sha: 'f'.repeat(40), author: { login: 'Alice', id: 1, type: 'User' }, committer: { login: 'ALICE', id: 1, type: 'User' } });
    const routes: MockRoute[] = [
      teamRoutes({})[0]!,
      { url: (url) => url.toLowerCase().endsWith(`${teamPath}/memberships/alice`), body: { state: 'active', role: 'member' } },
    ];
    const result = await runHarness({ commits: [mixedCase], policy: modelCOnly, withAppCredentials: true, extraRoutes: routes });
    assert.equal(result.exitCode, 0);
    assert.equal(result.calls.filter((call) => call.url.toLowerCase().includes('/memberships/alice')).length, 1);
  });

  it('an identity approved through allowed_github_users still needs developer authorisation', async () => {
    const policy = { ...modelCOnly, identity: { require_verified_github_identity: true, allowed_domains: ['example.org'], allowed_github_users: ['alice', 'bob'] } };
    const ok = await runHarness({ commits: [alice], policy, withAppCredentials: true, extraRoutes: teamRoutes({ alice: 'active' }) });
    assert.equal(ok.exitCode, 0);
    assert.equal(ok.reportJson?.commits[0]?.identity.committer?.matchedBy, 'allowed_github_user');
    const no = await runHarness({ commits: [bob], policy, withAppCredentials: true, extraRoutes: teamRoutes({ bob: 'absent' }) });
    assert.equal(no.exitCode, 1);
    assert.equal(no.reportJson?.commits[0]?.identity.committer?.matchedBy, 'allowed_github_user');
    assert.ok(authChecks(no).every((check) => check.status === 'failed' && check.code === 'NOT_A_TEAM_MEMBER'));
  });
});

describe('GitHub merge methods (I-3)', { concurrency: 1 }, () => {
  const githubCommitted = (sha: string, parents: string[]) =>
    commitDetail({
      sha,
      parents: parents.map((parent) => ({ sha: parent })),
      committer: { login: 'web-flow', id: 19864447, type: 'User' },
      commit: { ...commitDetail().commit, committer: { name: 'GitHub', email: 'noreply@github.com', date: null } },
    });
  const compare = (shas: string[]): MockRoute => ({ url: (url) => url.includes('/compare/'), body: { total_commits: shas.length, commits: shas.map((sha) => ({ sha })) } });

  it('a squash or rebase merge pushed to the default branch fails authorisation: GitHub is the committer', async () => {
    const squash = githubCommitted('a1'.repeat(20), ['b'.repeat(40)]);
    const result = await runHarness({
      eventName: 'push',
      payload: { before: 'b'.repeat(40), after: squash.sha, ref: 'refs/heads/main', repository: { id: 1, full_name: 'acme/widgets' } },
      commits: [squash],
      policy: modelCOnlyPolicy(),
      withAppCredentials: true,
      extraRoutes: [compare([squash.sha]), ...teamRoutes({ alice: 'active' })],
    });
    assert.equal(result.exitCode, 1);
    const codes = Object.fromEntries(authChecks(result).map((check) => [check.id, check.code]));
    assert.equal(codes['authorization.author'], 'DEVELOPER_AUTHORIZED');
    assert.equal(codes['authorization.committer'], 'AUTOMATION_NOT_A_DEVELOPER');
  });

  it('a merge queue (merge_group) fails authorisation on the merge commit GitHub creates', async () => {
    const queued = githubCommitted('a2'.repeat(20), ['b'.repeat(40), alice.sha]);
    const result = await runHarness({
      eventName: 'merge_group',
      payload: { merge_group: { base_sha: 'b'.repeat(40), head_sha: queued.sha } },
      defaultBranch: 'main',
      commits: [alice, queued],
      policy: modelCOnlyPolicy(),
      withAppCredentials: true,
      extraRoutes: [compare([alice.sha, queued.sha]), ...teamRoutes({ alice: 'active' })],
    });
    assert.equal(result.exitCode, 1);
    const bySha = new Map((result.reportJson?.commits ?? []).map((commit) => [commit.sha, commit]));
    assert.equal(bySha.get(alice.sha)?.failedRequired, 0);
    assert.ok(bySha.get(queued.sha)?.checks.some((check) => check.id === 'authorization.committer' && check.code === 'AUTOMATION_NOT_A_DEVELOPER'));
  });
});

function modelCOnlyPolicy() {
  return { ...basePolicy, developer_authorization: teamPolicy.developer_authorization };
}
