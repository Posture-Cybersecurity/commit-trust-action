import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, describe, it } from 'node:test';
import { buildRunReport, renderSummaryMarkdown, resolveReportDirectory, toSarif, writeReports } from '../../src/report/report.js';
import { engineSelection, summarize } from '../../src/policy/engine.js';
import { evaluateCommit } from '../../src/verify/evaluate.js';
import { DomainVerifier } from '../../src/domain/verify.js';
import { MembershipChecker } from '../../src/github/membership.js';
import { Logger } from '../../src/logger.js';
import { Redactor } from '../../src/redact.js';
import { commitDetail, makePolicy, memoryResolver } from '../helpers/factories.js';
import { CommitTrustError } from '../../src/errors.js';

const logger = new Logger(new Redactor(), false);
const tempRoot = mkdtempSync(path.join(os.tmpdir(), 'commit-trust-report-'));
const relativeDir = `_test_reports_${process.pid}`;
const tempDir = path.resolve(relativeDir);
after(() => {
  rmSync(tempDir, { recursive: true, force: true });
  rmSync(tempRoot, { recursive: true, force: true });
});

async function sampleReport(policyOverrides = {}) {
  const policy = makePolicy(policyOverrides);
  const selection = engineSelection(['signature', 'identity']);
  const commit = await evaluateCommit({
    detail: commitDetail({ sha: 'a'.repeat(40) }),
    policy,
    selection,
    domainVerifier: new DomainVerifier({ resolver: memoryResolver({}), policy, logger }),
    membership: new MembershipChecker({ client: null, policy, logger }),
  });
  const summary = summarize({ commits: [commit], policy, selection, excludedCount: 0, runError: false });
  return buildRunReport({
    context: {
      repository: 'acme/widgets',
      repositoryOwner: 'acme',
      repositoryName: 'widgets',
      eventName: 'pull_request',
      ref: 'refs/pull/7/merge',
      sha: 'c'.repeat(40),
      workflow: 'Commit Trust',
      runId: '123',
      runAttempt: '1',
      actor: 'alice',
      pullRequestNumber: 7,
      baseSha: 'b'.repeat(40),
      headSha: 'a'.repeat(40),
      commitDiscovery: 'pull_request_commits_api (1 commits)',
      excludedCommits: [],
    },
    policyMetadata: {
      path: '.github/commit-trust.yml',
      source: 'base-ref(pull-request-base)',
      repository: 'acme/widgets',
      sha: 'b'.repeat(40),
      digest: 'd'.repeat(64),
      trustedForPullRequests: true,
      warnings: [],
    },
    enforcement: 'audit',
    selection,
    limits: { maxCommits: 100, maxApiRequests: 300, apiTimeoutMs: 10_000, dnsTimeoutMs: 5_000 },
    commits: [commit],
    summary,
    warnings: [],
    errors: [],
    durationMs: 42,
    policy,
    now: new Date('2024-01-01T00:00:00Z'),
  });
}

describe('run report', () => {
  it('emits a stable, versioned JSON document without secrets', async () => {
    const report = await sampleReport();
    assert.equal(report.reportVersion, 1);
    assert.equal(report.action.name, 'commit-trust');
    assert.equal(report.context.repository, 'acme/widgets');
    assert.equal(report.policy.mode, 'audit');
    assert.equal(report.commits.length, 1);
    assert.equal(report.commits[0]?.signature.category, 'VERIFIED');
    const serialized = JSON.stringify(report);
    assert.equal(serialized.includes('test-token'), false);
    assert.equal(/-----BEGIN/.test(serialized), false);
  });

  it('redacts email local parts when reporting.redact_emails is enabled', async () => {
    const report = await sampleReport({ reporting: { redact_emails: true } });
    assert.equal(report.commits[0]?.author.email, '***@acme.com');
    assert.equal(report.commits[0]?.identity.author?.email, '***@acme.com');
  });

  it('renders a summary with the outcome, commit evidence and delegated warning', async () => {
    const report = await sampleReport();
    report.summary.delegatedEngines = ['membership'];
    const markdown = renderSummaryMarkdown(report);
    assert.match(markdown, /Commit Trust — ✅ PASSED/);
    assert.match(markdown, /All checks/);
    assert.match(markdown, /`aaaaaaaaaaaa`/);
    assert.match(markdown, /Delegated required engines/);
  });

  it('writes JSON and SARIF reports and pins the failure to a commit', async () => {
    const report = await sampleReport();
    report.commits[0]!.checks.push({
      id: 'signature.verified',
      engine: 'signature',
      subject: report.commits[0]!.sha,
      status: 'failed',
      code: 'UNSIGNED_COMMIT',
      message: 'The commit is not signed.',
    });
    const written = writeReports(report, 'sarif', relativeDir);
    const json = JSON.parse(readFileSync(written.jsonPath, 'utf8')) as { reportVersion: number };
    assert.equal(json.reportVersion, 1);
    assert.ok(written.sarifPath);
    const sarif = JSON.parse(readFileSync(written.sarifPath, 'utf8')) as { version: string; runs: Array<{ results: Array<{ ruleId: string }> }> };
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0]?.results.some((result) => result.ruleId === 'UNSIGNED_COMMIT'));
    assert.equal(toSarif(report).version, '2.1.0');
  });

  it('links SARIF and the policy schema to the published repository, not an unregistered namespace', async () => {
    const report = await sampleReport();
    const sarif = toSarif(report) as { runs: Array<{ tool: { driver: { informationUri: string } } }> };
    const schema = JSON.parse(readFileSync(path.resolve('schema/commit-trust.schema.json'), 'utf8')) as { $id: string };
    const repo = 'github.com/Posture-Cybersecurity/commit-trust-action';
    assert.equal(sarif.runs[0]?.tool.driver.informationUri, `https://${repo}`);
    assert.ok(schema.$id.startsWith(`https://raw.githubusercontent.com/Posture-Cybersecurity/commit-trust-action/`));
    assert.equal(/POSTURE-Technology/i.test(readFileSync(path.resolve('README.md'), 'utf8')), false);
  });

  it('rejects report paths that escape the workspace', () => {
    assert.throws(() => resolveReportDirectory('../evil'), CommitTrustError);
    assert.throws(() => resolveReportDirectory('C:/evil'), CommitTrustError);
  });
});
