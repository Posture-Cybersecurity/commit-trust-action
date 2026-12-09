import { closeSync, mkdirSync, openSync, renameSync, rmSync, writeSync } from 'node:fs';
import path from 'node:path';
import type { CommitTrustPolicy, EngineSelection, PolicyMetadata } from '../config/types.js';
import type { CommitReport, RunSummary } from '../types.js';
import { ACTION_NAME, ACTION_VERSION, REPORT_VERSION } from '../version.js';
import { redactEmail } from '../lib/email.js';
import { assertNoLinkedPath } from '../lib/fs.js';
import { CommitTrustError } from '../errors.js';

export interface RunContext {
  repository: string;
  repositoryOwner: string;
  repositoryName: string;
  eventName: string;
  ref: string | null;
  sha: string | null;
  workflow: string | null;
  runId: string | null;
  runAttempt: string | null;
  actor: string | null;
  pullRequestNumber: number | null;
  baseSha: string | null;
  headSha: string | null;
  commitDiscovery: string;
  excludedCommits: Array<{ sha: string; reason: string }>;
  /** Informational fork-origin classification (PSA3-B05-GAP1); not a trust input. */
  pullRequestOrigin?: { headRepository: string | null; fork: boolean | null };
}

export interface RunReport {
  reportVersion: 1;
  action: { name: string; version: string };
  generatedAt: string;
  durationMs: number;
  enforcement: 'audit' | 'enforce';
  context: RunContext;
  policy: PolicyMetadata & { mode: 'audit' | 'enforce' };
  engines: EngineSelection;
  limits: {
    maxCommits: number;
    maxApiRequests: number;
    apiTimeoutMs: number;
    dnsTimeoutMs: number;
  };
  commits: CommitReport[];
  summary: RunSummary;
  warnings: string[];
  errors: Array<{ code: string; message: string }>;
}

export function buildRunReport(input: {
  context: RunContext;
  policyMetadata: PolicyMetadata;
  enforcement: 'audit' | 'enforce';
  selection: EngineSelection;
  limits: RunReport['limits'];
  commits: CommitReport[];
  summary: RunSummary;
  warnings: string[];
  errors: Array<{ code: string; message: string }>;
  durationMs: number;
  policy: CommitTrustPolicy;
  now?: Date;
}): RunReport {
  const commits = input.policy.reporting.redactEmails ? input.commits.map(redactCommitEmails) : input.commits;
  return {
    reportVersion: REPORT_VERSION,
    action: { name: ACTION_NAME, version: ACTION_VERSION },
    generatedAt: (input.now ?? new Date()).toISOString(),
    durationMs: input.durationMs,
    enforcement: input.enforcement,
    context: input.context,
    policy: { ...input.policyMetadata, mode: input.enforcement },
    engines: input.selection,
    limits: input.limits,
    commits,
    summary: input.summary,
    warnings: input.warnings,
    errors: input.errors,
  };
}

function redactCommitEmails(commit: CommitReport): CommitReport {
  const redactIdentityEmail = <T extends { email: string | null } | null>(identity: T): T =>
    identity ? { ...identity, email: identity.email ? redactEmail(identity.email) : null } : identity;
  return {
    ...commit,
    author: { ...commit.author, email: commit.author.email ? redactEmail(commit.author.email) : null },
    committer: { ...commit.committer, email: commit.committer.email ? redactEmail(commit.committer.email) : null },
    identity: {
      author: redactIdentityEmail(commit.identity.author),
      committer: redactIdentityEmail(commit.identity.committer),
      signer: redactIdentityEmail(commit.identity.signer),
    },
    signature: {
      ...commit.signature,
      signedAuthorEmail: commit.signature.signedAuthorEmail ? redactEmail(commit.signature.signedAuthorEmail) : null,
    },
    domains: commit.domains.map((domain) => ({ ...domain, usedBy: domain.usedBy.map(redactEmail) })),
  };
}

export function resolveReportDirectory(input: string, baseDir: string = process.cwd()): string {
  const normalized = input.replace(/\\/g, '/').trim() || '_commit-trust';
  if (path.isAbsolute(normalized) || /^[A-Za-z]:/.test(normalized)) {
    throw new CommitTrustError('INPUT_INVALID', 'report-path must be a relative directory');
  }
  const segments = normalized.split('/').filter(Boolean);
  if (segments.some((segment) => segment === '..')) {
    throw new CommitTrustError('INPUT_INVALID', 'report-path must not contain ".."');
  }
  return path.resolve(baseDir, segments.join('/') || '_commit-trust');
}

export interface WrittenReports {
  jsonPath: string;
  sarifPath: string | null;
}

export function writeReports(report: RunReport, format: 'json' | 'sarif', directory: string, baseDir?: string): WrittenReports {
  const base = path.resolve(baseDir ?? process.cwd());
  const resolved = resolveReportDirectory(directory, base);
  try {
    assertNoLinkedPath(base, resolved, 'directory');
    mkdirSync(resolved, { recursive: true });
    // Re-check after mkdir so a concurrent link swap cannot redirect the write.
    assertNoLinkedPath(base, resolved, 'directory');

    const jsonPath = path.join(resolved, 'commit-trust-report.json');
    writeFileAtomic(base, jsonPath, `${JSON.stringify(report, null, 2)}\n`);
    let sarifPath: string | null = null;
    if (format === 'sarif') {
      sarifPath = path.join(resolved, 'commit-trust.sarif');
      writeFileAtomic(base, sarifPath, `${JSON.stringify(toSarif(report), null, 2)}\n`);
    }
    return { jsonPath, sarifPath };
  } catch (error) {
    if (error instanceof CommitTrustError) throw error;
    throw new CommitTrustError('REPORT_WRITE_FAILED', `Could not write the Commit Trust report safely: ${(error as Error).message}`, {
      cause: error,
    });
  }
}

function writeFileAtomic(baseDir: string, target: string, content: string): void {
  assertNoLinkedPath(baseDir, target, 'file');
  const temporary = path.join(
    path.dirname(target),
    `.${path.basename(target)}.tmp-${process.pid}-${Math.random().toString(36).slice(2)}`,
  );
  let fd: number | null = null;
  try {
    fd = openSync(temporary, 'wx', 0o644);
    writeSync(fd, content, null, 'utf8');
    closeSync(fd);
    fd = null;
    try {
      renameSync(temporary, target);
    } catch (error) {
      // Windows cannot always replace an existing file atomically. The target
      // has already been checked for links, so removing and renaming is safe.
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== 'EEXIST' && code !== 'EPERM') throw error;
      rmSync(target, { force: true });
      renameSync(temporary, target);
    }
  } finally {
    if (fd !== null) closeSync(fd);
    rmSync(temporary, { force: true });
  }
}

export function writeErrorReport(input: {
  context: RunContext;
  policyMetadata: PolicyMetadata | null;
  enforcement: 'audit' | 'enforce';
  error: { code: string; message: string };
  format: 'json' | 'sarif';
  directory: string;
  durationMs: number;
  workspacePath?: string;
  /** Optional credential redactor applied to every string before serialisation. */
  redact?: (value: string) => string;
}): WrittenReports {
  const report: RunReport = {
    reportVersion: REPORT_VERSION,
    action: { name: ACTION_NAME, version: ACTION_VERSION },
    generatedAt: new Date().toISOString(),
    durationMs: input.durationMs,
    enforcement: input.enforcement,
    context: input.context,
    policy: {
      path: '.github/commit-trust.yml',
      source: 'unavailable',
      repository: input.context.repository,
      sha: null,
      digest: '',
      trustedForPullRequests: false,
      warnings: [],
      mode: input.enforcement,
      ...(input.policyMetadata ?? {}),
    },
    engines: { executed: [], delegated: [] },
    limits: { maxCommits: 0, maxApiRequests: 0, apiTimeoutMs: 0, dnsTimeoutMs: 0 },
    commits: [],
    summary: {
      result: 'error',
      commits: 0,
      verifiedCommits: 0,
      failedCommits: 0,
      checks: { passed: 0, failed: 0, warned: 0, skipped: 0, delegated: 0, unavailable: 0 },
      requiredFailures: 0,
      notEnforcedChecks: 0,
      delegatedEngines: [],
    },
    warnings: [],
    errors: [input.error],
  };
  if (input.redact) redactStrings(report, input.redact);
  return writeReports(report, input.format, input.directory, input.workspacePath);
}

function redactStrings(value: unknown, redact: (text: string) => string, depth = 0): void {
  if (!value || typeof value !== 'object' || depth > 12) return;
  if (Array.isArray(value)) {
    for (let index = 0; index < value.length; index += 1) {
      const item = value[index];
      if (typeof item === 'string') value[index] = redact(item);
      else redactStrings(item, redact, depth + 1);
    }
    return;
  }
  for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
    if (typeof item === 'string') (value as Record<string, unknown>)[key] = redact(item);
    else redactStrings(item, redact, depth + 1);
  }
}

export function toSarif(report: RunReport): Record<string, unknown> {
  const results: Array<Record<string, unknown>> = [];
  const ruleIds = new Set<string>();
  for (const commit of report.commits) {
    for (const check of commit.checks) {
      if (check.status !== 'failed' && check.status !== 'unavailable' && check.status !== 'warned') continue;
      if (check.code === 'ENGINE_DELEGATED') continue;
      ruleIds.add(check.code);
      results.push({
        ruleId: check.code,
        level: check.status === 'warned' ? 'warning' : check.status === 'unavailable' ? 'error' : 'error',
        message: { text: `${check.message} (commit ${commit.sha})` },
        properties: {
          commit: commit.sha,
          engine: check.engine,
          check: check.id,
          status: check.status,
        },
      });
    }
  }
  for (const error of report.errors) {
    ruleIds.add(error.code);
    results.push({ ruleId: error.code, level: 'error', message: { text: error.message } });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Commit Trust',
            informationUri: 'https://github.com/Posture-Cybersecurity/commit-trust-action',
            version: ACTION_VERSION,
            rules: [...ruleIds].map((id) => ({ id, name: id })),
          },
        },
        results,
      },
    ],
  };
}

function escapeCell(value: string): string {
  return value
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/([`<>])/g, '\\$1')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/\r?\n/g, ' ');
}

export function renderSummaryMarkdown(report: RunReport, maxCommitRows = 50): string {
  const { summary, context, policy } = report;
  const lines: string[] = [];
  const notEnforced = summary.notEnforcedChecks ?? 0;
  const badge =
    summary.result === 'passed'
      ? notEnforced > 0
        ? '⚠️ PASSED, NOT FULLY ENFORCED'
        : '✅ PASSED'
      : summary.result === 'failed'
        ? '❌ FAILED'
        : summary.result === 'partial'
          ? '⚠️ PARTIAL'
          : '🛑 ERROR';

  lines.push(`## Commit Trust — ${badge}`);
  lines.push('');
  lines.push(`**Mode:** \`${report.enforcement}\` · **Policy:** \`${policy.path}\` @ \`${policy.sha ? policy.sha.slice(0, 12) : policy.source}\``);
  if (policy.digest) lines.push(`**Policy digest:** \`sha256:${policy.digest.slice(0, 16)}…\``);
  lines.push(
    `**Repository:** \`${context.repository}\` · **Event:** \`${context.eventName}\`${
      context.pullRequestNumber ? ` #${context.pullRequestNumber}` : ''
    } · **Commits:** ${summary.commits} (${summary.verifiedCommits} passed, ${summary.failedCommits} failed)`,
  );
  if (context.commitDiscovery) lines.push(`**Commit discovery:** ${context.commitDiscovery}`);
  if (summary.delegatedEngines.length > 0) {
    lines.push(
      `**Delegated required engines:** ${summary.delegatedEngines.map((engine) => `\`${engine}\``).join(', ')} — this run is partial and must not be the only merge gate.`,
    );
  }
  if (notEnforced > 0) {
    lines.push(
      `**Not enforced:** ${notEnforced} check(s) did not meet the policy but are set to \`warn\` or \`ignore\` in \`failure_policy\`, so they did not fail this run.`,
    );
  }
  lines.push('');
  lines.push('| Result | Passed | Failed | Warned | Skipped | Delegated | Unavailable |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: |');
  lines.push(
    `| All checks | ${report.summary.checks.passed} | ${report.summary.checks.failed} | ${report.summary.checks.warned} | ${report.summary.checks.skipped} | ${report.summary.checks.delegated} | ${report.summary.checks.unavailable} |`,
  );
  lines.push('');

  if (report.commits.length > 0) {
    lines.push('### Commits');
    lines.push('');
    lines.push('| Commit | Subject | Author | Signature | Identity | Domain | Membership | Result |');
    lines.push('| --- | --- | --- | --- | --- | --- | --- | --- |');
    for (const commit of report.commits.slice(0, maxCommitRows)) {
      const author = commit.identity.author;
      const authorLabel = author?.githubLogin ?? author?.email ?? commit.author.email ?? 'unknown';
      const sig = commit.signature.category;
      const identity = rollup(commit.checks, 'identity');
      const domain = rollup(commit.checks, 'domain');
      const membership = rollup(commit.checks, 'membership');
      lines.push(
        `| \`${commit.shortSha}\` | ${escapeCell(commit.subject).slice(0, 60)} | ${escapeCell(authorLabel)} | ${sig} | ${identity} | ${domain} | ${membership} | ${
          commit.outcome === 'passed' ? '✅' : '❌'
        } |`,
      );
    }
    if (report.commits.length > maxCommitRows) {
      lines.push(`| … | ${report.commits.length - maxCommitRows} more commits in the JSON report | | | | | | |`);
    }
    lines.push('');
  }

  const failures = report.commits.flatMap((commit) =>
    commit.checks.filter((check) => check.status === 'failed' || check.status === 'unavailable').map((check) => ({ commit, check })),
  );
  if (failures.length > 0) {
    lines.push('### Failures');
    lines.push('');
    for (const { commit, check } of failures.slice(0, 100)) {
      lines.push(`- \`${commit.shortSha}\` **${check.code}** (${check.id}) — ${escapeCell(check.message)}`);
    }
    if (failures.length > 100) lines.push(`- …and ${failures.length - 100} more in the JSON report`);
    lines.push('');
  }

  if (report.errors.length > 0) {
    lines.push('### Errors');
    lines.push('');
    for (const error of report.errors) lines.push(`- **${error.code}** — ${escapeCell(error.message)}`);
    lines.push('');
  }

  if (report.warnings.length > 0) {
    lines.push('### Notes');
    lines.push('');
    for (const warning of report.warnings) lines.push(`- ${escapeCell(warning)}`);
    lines.push('');
  }

  if (report.summary.result === 'failed' && report.enforcement === 'audit') {
    lines.push('> Audit mode: violations are reported but this job exits successfully. Dependent jobs are **not** blocked.');
    lines.push('');
  }

  return lines.join('\n');
}

function rollup(checks: CommitReport['checks'], engine: string): string {
  const relevant = checks.filter((check) => check.engine === engine && check.code !== 'ENGINE_DELEGATED');
  if (relevant.length === 0) return '—';
  if (relevant.some((check) => check.status === 'failed')) return '❌';
  if (relevant.some((check) => check.status === 'unavailable')) return '⚠️';
  if (relevant.some((check) => check.status === 'warned')) return '⚠️';
  if (relevant.every((check) => check.status === 'skipped' || check.status === 'delegated')) return '➖';
  return '✅';
}
