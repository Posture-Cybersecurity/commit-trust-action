#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { CommitTrustError, errorMessage } from './errors.js';
import { Redactor } from './redact.js';
import { Logger } from './logger.js';
import { generateChallengeToken, challengeRecordName, challengeValue, DEFAULT_RECORD_PREFIX, DEFAULT_VALUE_PREFIX } from './domain/challenge.js';
import { parseDomain } from './lib/domain.js';
import { normalizePolicy } from './config/policy.js';
import { parsePolicyYaml } from './config/load.js';
import { DomainVerifier } from './domain/verify.js';
import { createDnsResolver, type DnsResolver } from './domain/dns.js';
import { ACTION_VERSION } from './version.js';

export interface CliDeps {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  resolver?: DnsResolver;
}

const HELP = `Commit Trust ${ACTION_VERSION}

Usage:
  commit-trust domain setup <domain> [--record-prefix <prefix>] [--value-prefix <prefix>] [--json]
  commit-trust domain verify <domain> --policy <file> [--timeout <ms>] [--json]
  commit-trust domain verify <domain> --token <token> [--record-prefix <prefix>] [--timeout <ms>] [--json]
  commit-trust policy validate <file> [--json]
  commit-trust --version
  commit-trust --help

The CLI uses the same verification library as the GitHub Action and never
contacts a POSTURE-hosted service. DNS lookups go to your system resolver.

Security: a TXT challenge value is public by design. It proves DNS control at
the time of the lookup; it is not a secret and it does not prove employment.
`;

interface Args {
  positional: string[];
  flags: Map<string, string | true>;
}

function parseArgs(argv: string[]): Args {
  const positional: string[] = [];
  const flags = new Map<string, string | true>();
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (!arg) continue;
    if (arg.startsWith('--')) {
      const equals = arg.indexOf('=');
      if (equals > 2) {
        flags.set(arg.slice(2, equals), arg.slice(equals + 1));
      } else {
        const name = arg.slice(2);
        const next = argv[index + 1];
        if (next && !next.startsWith('--')) {
          flags.set(name, next);
          index += 1;
        } else {
          flags.set(name, true);
        }
      }
    } else {
      positional.push(arg);
    }
  }
  return { positional, flags };
}

function flagString(args: Args, name: string): string | undefined {
  const value = args.flags.get(name);
  return typeof value === 'string' ? value : undefined;
}

function positiveInt(value: string | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (!/^[0-9]+$/.test(value)) throw new CommitTrustError('INPUT_INVALID', `--${name} must be a positive integer`);
  return Number(value);
}

function jsonMode(args: Args): boolean {
  return args.flags.get('json') === true;
}

export async function main(argv: string[], deps: Partial<CliDeps> = {}): Promise<number> {
  const stdout = deps.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = deps.stderr ?? ((text: string) => process.stderr.write(text));
  const args = parseArgs(argv);

  if (args.flags.get('version') === true || args.positional[0] === 'version') {
    stdout(`commit-trust ${ACTION_VERSION}\n`);
    return 0;
  }
  if (args.flags.get('help') === true || args.positional.length === 0 || args.positional[0] === 'help') {
    stdout(HELP);
    return 0;
  }

  try {
    const [group, command] = args.positional;
    if (group === 'domain' && command === 'setup') {
      return domainSetup(args, stdout);
    }
    if (group === 'domain' && command === 'verify') {
      return await domainVerify(args, stdout, deps);
    }
    if (group === 'policy' && command === 'validate') {
      return policyValidate(args, stdout);
    }
    stderr(`Unknown command: ${args.positional.join(' ')}\n\n${HELP}`);
    return 2;
  } catch (error) {
    const message = errorMessage(error);
    stderr(`Error: ${message}\n`);
    return 2;
  }
}

function domainSetup(args: Args, stdout: (text: string) => void): number {
  const domainInput = args.positional[2];
  if (!domainInput) throw new CommitTrustError('INPUT_INVALID', 'domain setup requires a domain, for example: commit-trust domain setup acme.com');
  const domain = parseDomain(domainInput).ascii;
  const recordPrefix = flagString(args, 'record-prefix') ?? DEFAULT_RECORD_PREFIX;
  const valuePrefix = flagString(args, 'value-prefix') ?? DEFAULT_VALUE_PREFIX;
  const token = generateChallengeToken();
  const recordName = challengeRecordName(domain, recordPrefix);
  const value = challengeValue(token, valuePrefix);

  if (jsonMode(args)) {
    stdout(
      `${JSON.stringify(
        {
          domain,
          recordName,
          recordType: 'TXT',
          value,
          token,
          policySnippet: `domain_verification:\n  required: true\n  challenges:\n    ${domain}: "${token}"\n`,
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  stdout(
    [
      'Commit Trust — Domain Verification Setup',
      '',
      `Domain: ${domain}`,
      '',
      'Create the following DNS TXT record with your DNS provider:',
      '',
      `  Name:  ${recordName}`,
      `  Type:  TXT`,
      `  Value: ${value}`,
      '',
      'The value is a public proof-of-control token, not a secret. Publish it, then',
      'wait for DNS propagation. This can take minutes to hours depending on TTL and',
      'provider behaviour. You can confirm propagation with:',
      '',
      `  npx commit-trust domain verify ${domain} --token ${token}`,
      '',
      'To enforce the challenge, add it to the policy on a protected branch',
      '(default branch or a ref an untrusted pull request cannot modify):',
      '',
      'domain_verification:',
      '  required: true',
      '  challenges:',
      `    ${domain}: "${token}"`,
      '',
      'Review that change like any other security control: a pull request must not be',
      'able to add or replace its own challenge.',
      '',
      'Rotate or revoke by generating a new token, publishing the new TXT value,',
      'updating the protected policy, and removing the old record. Removing the TXT',
      'record revokes proof of control at the next verification.',
      '',
    ].join('\n'),
  );
  return 0;
}

async function domainVerify(args: Args, stdout: (text: string) => void, deps: Partial<CliDeps>): Promise<number> {
  const domainInput = args.positional[2];
  if (!domainInput) throw new CommitTrustError('INPUT_INVALID', 'domain verify requires a domain, for example: commit-trust domain verify acme.com --policy .github/commit-trust.yml');
  const domain = parseDomain(domainInput).ascii;
  const timeoutMs = positiveInt(flagString(args, 'timeout'), 5000, 'timeout');
  const policyFile = flagString(args, 'policy');
  const tokenFlag = flagString(args, 'token');
  const recordPrefix = flagString(args, 'record-prefix');
  const valuePrefix = flagString(args, 'value-prefix');

  let policy;
  if (policyFile) {
    const text = readFileSync(policyFile, 'utf8');
    policy = normalizePolicy(parsePolicyYaml(text, policyFile));
  } else {
    if (!tokenFlag) {
      throw new CommitTrustError('INPUT_INVALID', 'domain verify needs --policy <file> or --token <challenge-token>');
    }
    const raw = {
      version: 1,
      policy: { enforcement: 'audit' },
      identity: { allowed_domains: [domain] },
      domain_verification: {
        required: true,
        challenges: { [domain]: tokenFlag },
      },
    };
    policy = normalizePolicy(raw);
  }

  if (recordPrefix) policy.domainVerification.recordPrefix = recordPrefix;
  if (valuePrefix) policy.domainVerification.valuePrefix = valuePrefix;

  const logger = new Logger(new Redactor(), false);
  const verifier = new DomainVerifier({ resolver: deps.resolver ?? createDnsResolver(timeoutMs), policy, logger });
  const result = await verifier.verify(domain, ['cli']);

  if (jsonMode(args)) {
    stdout(`${JSON.stringify(result, null, 2)}\n`);
  } else {
    stdout(
      [
        'Commit Trust — Domain Verification',
        '',
        `Domain:       ${result.domain}`,
        `Record:       ${result.recordName} (TXT)`,
        `Status:       ${result.status}`,
        `Observed:     ${result.observedValues.length > 0 ? result.observedValues.join(', ') : '(none)'}`,
        `Expected tag: sha256:${result.expectedValueDigest ?? 'unavailable'}`,
        '',
        result.message,
        '',
        result.status === 'DOMAIN_VERIFIED'
          ? 'DNS control is proven right now. This does not establish employment or permanent ownership.'
          : 'Domain control is not proven. Do not treat this as verified.',
        '',
      ].join('\n'),
    );
  }
  return result.status === 'DOMAIN_VERIFIED' ? 0 : 1;
}

function policyValidate(args: Args, stdout: (text: string) => void): number {
  const file = args.positional[2];
  if (!file) throw new CommitTrustError('INPUT_INVALID', 'policy validate requires a file path');
  const text = readFileSync(file, 'utf8');
  const policy = normalizePolicy(parsePolicyYaml(text, file));
  const summary = {
    enforcement: policy.policy.enforcement,
    signaturesRequired: policy.signatures.required,
    acceptedSignatureTypes: policy.signatures.acceptedTypes,
    verifyAuthor: policy.identity.verifyAuthor,
    verifyCommitter: policy.identity.verifyCommitter,
    verifySigner: policy.identity.verifySigner,
    allowedDomains: policy.identity.allowedDomains,
    domainVerificationRequired: policy.domainVerification.required,
    challenges: [...policy.domainVerification.challenges.keys()],
    allowSubdomains: policy.domainVerification.allowSubdomains,
    membershipRequired: policy.githubMembership.required,
    organization: policy.githubMembership.organization,
    teams: policy.githubMembership.teams,
    developerAuthorization: policy.developerAuthorization.required
      ? policy.developerAuthorization.model === 'github_team'
        ? `github_team (${policy.developerAuthorization.githubTeam.organization}/${policy.developerAuthorization.githubTeam.team})`
        : `allowlist (${policy.developerAuthorization.allowlist.githubUsers.length} users, ${policy.developerAuthorization.allowlist.emails.length} emails)`
      : 'not required',
    allowedBots: policy.exceptions.allowedBots.map((bot) => bot.login),
    limits: policy.limits,
  };
  if (jsonMode(args)) {
    stdout(`${JSON.stringify({ valid: true, file, policy: summary }, null, 2)}\n`);
  } else {
    stdout(
      [
        'Commit Trust — Policy Valid',
        '',
        `File:        ${file}`,
        `Mode:        ${summary.enforcement}`,
        `Signatures:  ${summary.signaturesRequired ? `required (${summary.acceptedSignatureTypes.join(', ')})` : 'not required'}`,
        `Identity:    author=${summary.verifyAuthor} committer=${summary.verifyCommitter} signer=${summary.verifySigner}`,
        `Domains:     ${summary.allowedDomains.join(', ') || '(none)'}`,
        `DNS proof:   ${summary.domainVerificationRequired ? `required (${summary.challenges.join(', ') || 'no challenges'})` : 'not required'}`,
        `Membership:  ${summary.membershipRequired ? `required (${summary.organization})` : 'not required'}`,
        `Developers:  ${summary.developerAuthorization}`,
        `Bots:        ${summary.allowedBots.join(', ') || '(none)'}`,
        '',
        'The file matches schema version 1 and passed the security invariants.',
        '',
      ].join('\n'),
    );
  }
  return 0;
}

const invokedDirectly = process.argv[1]?.replace(/\\/g, '/').endsWith('/cli.ts') || process.argv[1]?.replace(/\\/g, '/').endsWith('/cli.js');
if (invokedDirectly) {
  void main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
