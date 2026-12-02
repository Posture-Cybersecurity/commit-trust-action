import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { parseAllDocuments } from 'yaml';
import { CommitTrustError } from '../errors.js';
import { normalizePolicy } from './policy.js';
import type { LoadedPolicy, PolicyLoadContext, PolicyMetadata } from './types.js';
import type { GitHubClient } from '../github/client.js';
import { isFullSha } from '../lib/json.js';
import { assertNoLinkedPath } from '../lib/fs.js';

const MAX_POLICY_BYTES = 1024 * 1024;
const MAX_YAML_FLOW_DEPTH = 64;
const MAX_YAML_INDENTATION = 256;
const MAX_REPORTED_YAML_ERRORS = 5;

function assertSafeYamlNesting(text: string): void {
  let flowDepth = 0;
  let quote: '"' | "'" | null = null;
  let escaped = false;
  let comment = false;
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    if (character === '\n') {
      comment = false;
    } else if (!comment && quote === '"') {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') quote = null;
    } else if (!comment && quote === "'") {
      if (character === "'" && text[index + 1] === "'") index += 1;
      else if (character === "'") quote = null;
    } else if (!comment) {
      if (character === '#' && (index === 0 || /\s/.test(text[index - 1] ?? ''))) comment = true;
      else if (character === '"' || character === "'") quote = character;
      else if (character === '[' || character === '{') {
        flowDepth += 1;
        if (flowDepth > MAX_YAML_FLOW_DEPTH) {
          throw new CommitTrustError('CONFIG_INVALID', `Policy YAML exceeds the maximum flow nesting depth of ${MAX_YAML_FLOW_DEPTH}`);
        }
      } else if (character === ']' || character === '}') {
        flowDepth = Math.max(0, flowDepth - 1);
      }
    }
    index += 1;
  }

  for (const line of text.split('\n')) {
    const indentation = /^[ \t]*/.exec(line)?.[0].length ?? 0;
    if (indentation > MAX_YAML_INDENTATION) {
      throw new CommitTrustError('CONFIG_INVALID', `Policy YAML exceeds the maximum indentation of ${MAX_YAML_INDENTATION} characters`);
    }
  }
}

function formatYamlErrors(errors: Array<{ message: string }>): string {
  const shown = errors.slice(0, MAX_REPORTED_YAML_ERRORS).map((error) => error.message.slice(0, 500));
  if (errors.length > MAX_REPORTED_YAML_ERRORS) shown.push(`and ${errors.length - MAX_REPORTED_YAML_ERRORS} more`);
  return shown.join('; ');
}

/**
 * The bundled YAML parser has undocumented debug flags that write raw policy
 * tokens directly to stdout, bypassing Logger and Redactor. Never allow a
 * workflow environment to enable them in this process.
 */
export function disableYamlDebugLogging(env: NodeJS.ProcessEnv = process.env): void {
  delete env.LOG_TOKENS;
  delete env.LOG_STREAM;
}

interface ContentsResponse {
  type?: string;
  encoding?: string;
  size?: number;
  content?: string;
  sha?: string;
  path?: string;
}

interface ResolvedSource {
  owner: string;
  repo: string;
  ref: string;
  label: string;
  trustedForPullRequests: boolean;
  warnings: string[];
}

export function normalizePolicyPath(input: string): string {
  const normalized = input.replace(/\\/g, '/').trim();
  if (normalized.length === 0) throw new CommitTrustError('CONFIG_INVALID', 'policy-file cannot be empty');
  if (normalized.length > 512) throw new CommitTrustError('CONFIG_INVALID', 'policy-file path is too long');
  if (/[\u0000-\u001f\u007f]/.test(normalized)) {
    throw new CommitTrustError('CONFIG_INVALID', 'policy-file must not contain control characters');
  }
  if (normalized.startsWith('/') || /^[A-Za-z]:/.test(normalized)) {
    throw new CommitTrustError('CONFIG_INVALID', 'policy-file must be a repository-relative path');
  }
  const segments = normalized.split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    throw new CommitTrustError('CONFIG_INVALID', 'policy-file must not contain empty, "." or ".." path segments');
  }
  return segments.join('/');
}

function parseSource(source: string, ctx: PolicyLoadContext): { kind: 'file' | 'base-ref' | 'ref' | 'repo'; ref?: string; owner?: string; repo?: string } {
  const value = source.trim();
  if (value === 'file') return { kind: 'file' };
  if (value === 'base-ref' || value === '') return { kind: 'base-ref' };
  const refMatch = /^ref:(.+)$/.exec(value);
  if (refMatch?.[1]) return { kind: 'ref', ref: refMatch[1].trim() };
  const repoMatch = /^repo:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)@(.+)$/.exec(value);
  if (repoMatch?.[1] && repoMatch[2] && repoMatch[3]) {
    return { kind: 'repo', owner: repoMatch[1], repo: repoMatch[2], ref: repoMatch[3].trim() };
  }
  throw new CommitTrustError(
    'CONFIG_INVALID',
    `policy-source "${source}" is not recognised. Use base-ref, file, ref:<sha-or-ref>, or repo:<owner>/<repo>@<ref>.`,
    { details: { repository: `${ctx.repositoryOwner}/${ctx.repositoryName}` } },
  );
}

/**
 * Resolve the source to an immutable ref. The Action records the resolved SHA
 * so an auditor can prove which policy text was enforced.
 */
async function resolveSource(source: string, ctx: PolicyLoadContext, client: GitHubClient | null): Promise<ResolvedSource> {
  const parsed = parseSource(source, ctx);
  const warnings: string[] = [];

  if (parsed.kind === 'file') {
    const untrustedCheckout = ctx.isPullRequestEvent || ctx.eventName === 'merge_group' || ctx.eventName === 'workflow_run';
    if (untrustedCheckout) {
      throw new CommitTrustError(
        'CONFIG_UNSAFE_SOURCE',
        `policy-source "file" is refused for ${ctx.eventName} events: the checkout can contain changes that the policy is meant to govern. Use base-ref (default) or an immutable ref:<sha> in the protected branch.`,
      );
    }
    warnings.push('Policy was read from the working tree. For push events this is only as trustworthy as the branch that pushed.');
    return {
      owner: ctx.repositoryOwner,
      repo: ctx.repositoryName,
      ref: 'working-tree',
      label: 'file',
      trustedForPullRequests: false,
      warnings,
    };
  }

  if (parsed.kind === 'base-ref') {
    let ref: string | null = null;
    if (ctx.isPullRequestEvent) {
      ref = ctx.baseSha;
      if (!ref || !isFullSha(ref)) {
        throw new CommitTrustError(
          'CONFIG_UNSAFE_SOURCE',
          'The pull request base commit is missing or not a full SHA. Commit Trust will not fall back to the pull request head for its policy.',
        );
      }
    } else if (ctx.eventName === 'push' && ctx.baseSha) {
      ref = ctx.baseSha;
    } else {
      ref = ctx.defaultBranch;
    }
    if (!ref) {
      throw new CommitTrustError('CONFIG_NOT_FOUND', 'No trusted ref is available for the policy (base SHA and default branch are both unknown).');
    }
    return {
      owner: ctx.repositoryOwner,
      repo: ctx.repositoryName,
      ref,
      label: `base-ref(${ctx.isPullRequestEvent ? 'pull-request-base' : ctx.eventName === 'push' ? 'push-before' : 'default-branch'})`,
      trustedForPullRequests: true,
      warnings,
    };
  }

  if (parsed.kind === 'ref') {
    if (!client) throw new CommitTrustError('CONFIG_NOT_FOUND', 'A GitHub token is required to read a policy from a ref');
    const ref = parsed.ref ?? '';
    if (!isFullSha(ref)) {
      const response = await client.get<{ sha?: string }>(
        `/repos/${encodeURIComponent(ctx.repositoryOwner)}/${encodeURIComponent(ctx.repositoryName)}/commits/${encodeURIComponent(ref)}`,
      );
      const sha = response.data?.sha;
      if (!sha || !isFullSha(sha)) {
        throw new CommitTrustError('CONFIG_NOT_FOUND', `Could not resolve policy ref "${ref}" to a commit SHA`);
      }
      return {
        owner: ctx.repositoryOwner,
        repo: ctx.repositoryName,
        ref: sha,
        label: `ref:${sha}`,
        trustedForPullRequests: true,
        warnings: [`Policy ref "${ref}" was resolved to ${sha}.`],
      };
    }
    return {
      owner: ctx.repositoryOwner,
      repo: ctx.repositoryName,
      ref,
      label: `ref:${ref}`,
      trustedForPullRequests: true,
      warnings,
    };
  }

  if (!client) throw new CommitTrustError('CONFIG_NOT_FOUND', 'A GitHub token is required to read a central policy repository');
  const owner = parsed.owner as string;
  const repo = parsed.repo as string;
  const ref = parsed.ref as string;
  if (!isFullSha(ref)) {
    const response = await client.get<{ sha?: string }>(`/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(ref)}`);
    const sha = response.data?.sha;
    if (!sha || !isFullSha(sha)) throw new CommitTrustError('CONFIG_NOT_FOUND', `Could not resolve policy ref "${ref}" in ${owner}/${repo}`);
    return { owner, repo, ref: sha, label: `repo:${owner}/${repo}@${sha}`, trustedForPullRequests: true, warnings };
  }
  return { owner, repo, ref, label: `repo:${owner}/${repo}@${ref}`, trustedForPullRequests: true, warnings };
}

async function readFromGitHub(client: GitHubClient, source: ResolvedSource, policyPath: string): Promise<string> {
  let response;
  try {
    response = await client.get<ContentsResponse>(
      `/repos/${encodeURIComponent(source.owner)}/${encodeURIComponent(source.repo)}/contents/${policyPath
        .split('/')
        .map(encodeURIComponent)
        .join('/')}?ref=${encodeURIComponent(source.ref)}`,
      { accept: 'application/vnd.github+json' },
    );
  } catch (error) {
    if (error instanceof CommitTrustError && error.code === 'API_NOT_FOUND') {
      throw new CommitTrustError(
        'CONFIG_NOT_FOUND',
        `Policy file "${policyPath}" does not exist in ${source.owner}/${source.repo} at ${source.ref}.`,
        { details: { source: source.label } },
      );
    }
    throw error;
  }

  const data = response.data;
  if (!data || data.type !== 'file') {
    throw new CommitTrustError('CONFIG_NOT_FOUND', `"${policyPath}" at ${source.ref} is not a regular file`);
  }
  if (typeof data.size === 'number' && data.size > MAX_POLICY_BYTES) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy file is larger than ${MAX_POLICY_BYTES} bytes`);
  }
  if (data.encoding !== 'base64' || typeof data.content !== 'string') {
    throw new CommitTrustError('CONFIG_INVALID', 'GitHub did not return base64 policy content');
  }
  const text = Buffer.from(data.content.replace(/\s+/g, ''), 'base64').toString('utf8');
  if (text.length > MAX_POLICY_BYTES) {
    throw new CommitTrustError('CONFIG_INVALID', `Decoded policy file is larger than ${MAX_POLICY_BYTES} bytes`);
  }
  return text;
}

export function parsePolicyYaml(text: string, description: string): unknown {
  disableYamlDebugLogging();
  assertSafeYamlNesting(text);
  let documents;
  try {
    documents = parseAllDocuments(text, {
      version: '1.2',
      schema: 'core',
      uniqueKeys: true,
      merge: false,
      prettyErrors: true,
    });
  } catch (error) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy YAML could not be parsed (${description}): ${(error as Error).message}`, { cause: error });
  }
  if (documents.length !== 1) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy must contain exactly one YAML document (found ${documents.length})`);
  }
  const document = documents[0];
  if (!document) throw new CommitTrustError('CONFIG_INVALID', 'Policy document is empty');
  if (document.errors.length > 0) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy YAML is invalid: ${formatYamlErrors(document.errors)}`);
  }
  let value: unknown;
  try {
    value = document.toJS({ maxAliasCount: 20 });
  } catch (error) {
    const message = (error as Error).message;
    if (/Maximum call stack/i.test(message)) {
      throw new CommitTrustError('CONFIG_INVALID', 'Policy YAML is nested too deeply to materialise safely', { cause: error });
    }
    throw new CommitTrustError('CONFIG_INVALID', `Policy YAML could not be materialised safely: ${message.slice(0, 500)}`, { cause: error });
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new CommitTrustError('CONFIG_INVALID', 'Policy must be a YAML mapping');
  }
  return value;
}

export async function loadPolicy(ctx: PolicyLoadContext, client: GitHubClient | null): Promise<LoadedPolicy> {
  const policyPath = normalizePolicyPath(ctx.policyFile);
  const source = await resolveSource(ctx.policySource, ctx, client);

  let text: string;
  if (source.label === 'file') {
    const absolute = path.resolve(ctx.workspacePath, policyPath);
    const relative = path.relative(ctx.workspacePath, absolute);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new CommitTrustError('CONFIG_INVALID', 'policy-file resolves outside the workspace');
    }
    try {
      assertNoLinkedPath(ctx.workspacePath, absolute, 'file');
    } catch (error) {
      throw new CommitTrustError('CONFIG_INVALID', `Policy file "${policyPath}" is not a safe regular file: ${(error as Error).message}`, {
        cause: error,
      });
    }
    try {
      text = ctx.readFile(absolute);
    } catch (error) {
      throw new CommitTrustError('CONFIG_NOT_FOUND', `Policy file "${policyPath}" could not be read from the working tree`, { cause: error });
    }
  } else {
    if (!client) throw new CommitTrustError('CONFIG_NOT_FOUND', 'A GitHub token is required to read the policy remotely');
    text = await readFromGitHub(client, source, policyPath);
  }

  if (Buffer.byteLength(text, 'utf8') > MAX_POLICY_BYTES) {
    throw new CommitTrustError('CONFIG_INVALID', `Policy file exceeds ${MAX_POLICY_BYTES} bytes`);
  }

  const raw = parsePolicyYaml(text, source.label);
  const policy = normalizePolicy(raw);
  const digest = createHash('sha256').update(text, 'utf8').digest('hex');

  const metadata: PolicyMetadata = {
    path: policyPath,
    source: source.label,
    repository: `${source.owner}/${source.repo}`,
    sha: isFullSha(source.ref) ? source.ref : null,
    digest,
    trustedForPullRequests: source.trustedForPullRequests,
    warnings: source.warnings,
  };

  return { policy, metadata, raw, text };
}

export function readPolicyFileSync(absolutePath: string): string {
  return readFileSync(absolutePath, 'utf8');
}
