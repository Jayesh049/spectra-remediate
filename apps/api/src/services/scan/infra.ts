/**
 * Infrastructure and config files (coverage wave 4 starter): Dockerfile, compose, Kubernetes,
 * Terraform, GitHub Actions, ASP.NET config, and nginx. Read beside the language rules the way
 * SQL scripts and templates are — these files have no taint graph, only line patterns that are
 * wrong on sight.
 *
 * Fixtures: test/fixtures/infra.
 */
import type { RawFinding } from './sast';
import type { ScanRule } from './rules/types';

const MISCONFIG = 'A02:2025 - Security Misconfiguration';
const ACCESS = 'A01:2025 - Broken Access Control';

export type InfraKind =
  | 'dockerfile'
  | 'compose'
  | 'kubernetes'
  | 'terraform'
  | 'gha'
  | 'appsettings'
  | 'webconfig'
  | 'nginx'
  | 'iis';

interface InfraSink {
  re: RegExp;
  label: string;
  kinds: readonly InfraKind[];
  unlessInFile?: RegExp;
  requireInFile?: RegExp;
}

/** Which infra family a path belongs to, if any. */
export function infraOf(path: string): InfraKind | null {
  const norm = path.replace(/\\/g, '/');
  const base = norm.split('/').pop() ?? '';
  if (/^Dockerfile(?:\.[^/]+)?$/i.test(base) || /\.dockerfile$/i.test(base)) return 'dockerfile';
  if (/^(?:docker-)?compose(?:\.[^/]+)?\.ya?ml$/i.test(base)) return 'compose';
  if (/\.(?:tf|tfvars)$/i.test(base)) return 'terraform';
  if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(norm)) return 'gha';
  if (/(?:^|\/)(?:k8s|kubernetes|deploy|manifests?)\//i.test(norm) && /\.ya?ml$/i.test(base)) return 'kubernetes';
  if (/(?:^|\/)charts?\//i.test(norm) && /\.ya?ml$/i.test(base)) return 'kubernetes';
  if (/^appsettings(?:\.[^/]+)?\.json$/i.test(base)) return 'appsettings';
  if (/^web\.config$/i.test(base)) return 'webconfig';
  if (/^(?:nginx(?:\.conf)?|default\.conf)$/i.test(base) || /\.nginx\.conf$/i.test(base)) return 'nginx';
  if (/(?:^|\/)nginx\//i.test(norm) && /\.conf$/i.test(base)) return 'nginx';
  if (/^(?:applicationHost(?:\.[^/]+)?\.config|machine\.config)$/i.test(base)) return 'iis';
  if (/(?:^|\/)iis\//i.test(norm) && /\.config$/i.test(base)) return 'iis';
  return null;
}

/** Path family, or Kubernetes when the YAML declares a workload kind. */
export function kindOfInfra(path: string, source: string): InfraKind | null {
  const fromPath = infraOf(path);
  if (fromPath) return fromPath;
  const base = path.replace(/\\/g, '/').split('/').pop() ?? '';
  if (/\.ya?ml$/i.test(base) && /^\s*kind:\s*(?:Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob)\b/m.test(source)) {
    return 'kubernetes';
  }
  return null;
}

function asRule(
  partial: Omit<ScanRule, 'languages' | 'mode' | 'frameworks' | 'sinks'> & {
    frameworks?: string[];
    sinks: InfraSink[];
  },
): ScanRule & { infraSinks: InfraSink[] } {
  const { sinks, frameworks, ...rest } = partial;
  return {
    ...rest,
    languages: [],
    mode: 'pattern',
    frameworks: frameworks ?? ['docker', 'kubernetes', 'terraform', 'github-actions', 'nginx'],
    sinks: sinks.map((s) => ({ re: s.re, focus: 'match' as const, label: s.label })),
    infraSinks: sinks,
  };
}

export const INFRA_RULES: ReadonlyArray<ScanRule & { infraSinks: InfraSink[] }> = [
  asRule({
    id: 'aise.infra.docker.root-user',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['docker'],
    title: 'Container image runs as root',
    message:
      'The image sets USER to root (or never drops root), so a break out of the application is a break into the host with full privileges inside the container.',
    remediation:
      'Add a non-root USER near the end of the Dockerfile (USER app or USER 10001) and make sure the process can write only where it needs.',
    // Use [ \\t] not \\s after ^ — with \\r\\n, JS /^/m matches after \\r and \\s* would eat the \\n.
    sinks: [{ re: /^[ \t]*USER[ \t]+(?:root|0)[ \t]*$/im, label: 'sink: USER root', kinds: ['dockerfile'] }],
  }),
  asRule({
    id: 'aise.infra.docker.remote-add',
    cwe: [494, 829],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['docker'],
    title: 'Dockerfile fetches a remote archive at build time',
    message:
      'ADD or a curl/wget of http(s):// during the image build pulls unpinned content into the image. A compromised or swapped file becomes part of every deploy.',
    remediation: 'COPY local files checked into the repo, or pin a digest and verify checksums before unpacking.',
    sinks: [
      {
        re: /^[ \t]*(?:ADD|CURL|WGET)\b[^\n]*\bhttps?:\/\//im,
        label: 'sink: remote ADD/fetch',
        kinds: ['dockerfile'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.k8s.privileged',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['kubernetes', 'docker-compose'],
    title: 'Privileged container',
    message:
      'privileged: true gives the container almost every capability of the host. A compromise of the workload becomes a compromise of the node.',
    remediation:
      'Remove privileged: true. Grant only the capabilities you need with capabilities.add, and prefer a non-root securityContext.',
    sinks: [{ re: /^[ \t]*privileged:[ \t]*true\b/im, label: 'sink: privileged: true', kinds: ['kubernetes', 'compose'] }],
  }),
  asRule({
    id: 'aise.infra.gha.pull-request-target-write',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['github-actions'],
    title: 'pull_request_target with write permissions',
    message:
      'pull_request_target runs in the base repository context with secrets. Combined with write permissions (or the default write-all), a fork PR can push code or steal secrets.',
    remediation:
      'Prefer pull_request for untrusted code. If pull_request_target is required, set permissions: read-all (or contents: read) and never check out the PR head into a trusted workflow that writes.',
    sinks: [
      {
        re: /\bpull_request_target\b/i,
        label: 'sink: pull_request_target',
        kinds: ['gha'],
        unlessInFile: /permissions:\s*(?:read-all\b|[\s\S]*?\bcontents:\s*read\b)/i,
      },
    ],
  }),
  asRule({
    id: 'aise.infra.terraform.iam-wildcard',
    cwe: [284, 732],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['terraform'],
    title: 'IAM policy Action or Resource is "*"',
    message: 'An IAM statement grants Action "*" or Resource "*", so the principal can do far more than the role needs.',
    remediation: 'List the exact API actions and ARNs required. Prefer aws_iam_policy_document data sources with least privilege.',
    sinks: [
      {
        re: /\b(?:actions?|resources?)\s*=\s*\[[^\]]*(?:["']\*["']|["']\*:\*["'])/i,
        label: 'sink: IAM Action/Resource *',
        kinds: ['terraform'],
      },
      {
        re: /\b(?:Action|Resource)\s*=\s*["']\*["']/i,
        label: 'sink: IAM Action/Resource = *',
        kinds: ['terraform'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.terraform.public-acl',
    cwe: [284, 732],
    owasp: [ACCESS],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['terraform'],
    title: 'Cloud object store opened to the world',
    message:
      'An ACL or cidr_blocks value of 0.0.0.0/0 (or a public-read canned ACL) exposes the resource to the internet.',
    remediation:
      'Restrict cidr_blocks to known networks, use private ACLs, and put public content behind a CDN with deliberate public policy.',
    sinks: [
      { re: /\bacl\s*=\s*["']public-(?:read|read-write|write)["']/i, label: 'sink: public ACL', kinds: ['terraform'] },
      { re: /\bcidr_blocks\s*=\s*\[[^\]]*"0\.0\.0\.0\/0"/i, label: 'sink: 0.0.0.0/0', kinds: ['terraform'] },
    ],
  }),
  asRule({
    id: 'aise.infra.k8s.host-network',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['kubernetes'],
    title: 'Pod shares the host network',
    message:
      'hostNetwork: true puts the pod on the node network namespace, so it can bind privileged ports and see traffic meant for the host.',
    remediation: 'Remove hostNetwork: true unless the workload is a carefully reviewed system daemon, and prefer a NetworkPolicy instead.',
    sinks: [
      { re: /^[ \t]*hostNetwork:[ \t]*true\b/im, label: 'sink: hostNetwork: true', kinds: ['kubernetes'] },
      { re: /^[ \t]*hostPID:[ \t]*true\b/im, label: 'sink: hostPID: true', kinds: ['kubernetes'] },
      { re: /^[ \t]*hostIPC:[ \t]*true\b/im, label: 'sink: hostIPC: true', kinds: ['kubernetes'] },
      {
        re: /^[ \t]*allowPrivilegeEscalation:[ \t]*true\b/im,
        label: 'sink: allowPrivilegeEscalation: true',
        kinds: ['kubernetes'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.k8s.capabilities-all',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['kubernetes'],
    title: 'Container granted all Linux capabilities',
    message: 'capabilities.add includes ALL (or NET_ADMIN with SYS_ADMIN), which is close to privileged mode for many escapes.',
    remediation: 'Drop all capabilities by default (drop: ["ALL"]) and add only the ones the process needs.',
    sinks: [
      {
        re: /^[ \t]*-[ \t]*["']?ALL["']?[ \t]*$/im,
        label: 'sink: add ALL',
        kinds: ['kubernetes'],
        requireInFile: /\bcapabilities:[\s\S]*?\badd:/i,
        unlessInFile: /\bdrop:\s*\[[^\]]*ALL/i,
      },
    ],
  }),
  asRule({
    id: 'aise.infra.gha.checkout-pr-head',
    cwe: [269],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['github-actions'],
    title: 'Trusted workflow checks out the pull request head',
    message:
      'On pull_request_target, checking out github.event.pull_request.head (or the fork ref) runs untrusted code with base-repo secrets.',
    remediation: 'Do not check out the PR head in pull_request_target. Use pull_request for build/test, or isolate untrusted steps without secrets.',
    sinks: [
      {
        re: /\bref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/i,
        label: 'sink: checkout PR head',
        kinds: ['gha'],
        requireInFile: /\bpull_request_target\b/,
      },
    ],
  }),
  asRule({
    id: 'aise.infra.dotnet.debug-on',
    cwe: [489, 209],
    owasp: [MISCONFIG],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['aspnet', 'iis'],
    title: 'ASP.NET debug or Development settings left on',
    message:
      'Detailed errors or Development environment settings ship with the app, so stack traces and internals leak to callers in production.',
    remediation:
      'Ship appsettings.Production.json with ASPNETCORE_ENVIRONMENT=Production, turn customErrors On, and never set compilation debug="true" in web.config for release.',
    sinks: [
      {
        re: /["']ASPNETCORE_ENVIRONMENT["']\s*:\s*["']Development["']/i,
        label: 'sink: ASPNETCORE_ENVIRONMENT Development',
        kinds: ['appsettings'],
      },
      {
        re: /["']DetailedErrors["']\s*:\s*true\b/i,
        label: 'sink: DetailedErrors true',
        kinds: ['appsettings'],
      },
      {
        re: /\bcompilation\b[^>]*\bdebug\s*=\s*["']true["']/i,
        label: 'sink: compilation debug=true',
        kinds: ['webconfig'],
      },
      {
        re: /\bcustomErrors\b[^>]*\bmode\s*=\s*["']Off["']/i,
        label: 'sink: customErrors Off',
        kinds: ['webconfig'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.nginx.autoindex-on',
    cwe: [548],
    owasp: [MISCONFIG],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['nginx'],
    title: 'nginx autoindex enabled',
    message: 'Directory listing is on, so callers can enumerate files under the location.',
    remediation: 'Set autoindex off; serve only known paths or an explicit index.',
    sinks: [
      {
        re: /\bautoindex\s+on\s*;/i,
        label: 'sink: autoindex on',
        kinds: ['nginx'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.nginx.tls-legacy',
    cwe: [326, 327],
    owasp: [MISCONFIG],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['nginx'],
    title: 'nginx enables legacy TLS',
    message: 'ssl_protocols includes TLS 1.0 or 1.1, which are broken against modern clients and scanners.',
    remediation: 'Use ssl_protocols TLSv1.2 TLSv1.3; only.',
    sinks: [
      {
        re: /\bssl_protocols\b[^;]*\bTLSv1(?:\.0|\.1)?(?![.\d])/i,
        label: 'sink: ssl_protocols TLS1/1.1',
        kinds: ['nginx'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.nginx.server-tokens-on',
    cwe: [200],
    owasp: [MISCONFIG],
    severity: 'low',
    confidence: 'high',
    likelihood: 'low',
    impact: 'low',
    frameworks: ['nginx'],
    title: 'nginx server_tokens left on',
    message: 'server_tokens on (the default) advertises the nginx version in responses and error pages.',
    remediation: 'Set server_tokens off; in the http or server block.',
    sinks: [
      {
        re: /\bserver_tokens\s+on\s*;/i,
        label: 'sink: server_tokens on',
        kinds: ['nginx'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.iis.directory-browse',
    cwe: [548],
    owasp: [MISCONFIG],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['iis'],
    title: 'IIS directory browsing enabled',
    message: 'directoryBrowse enabled="true" lets callers list files under the site.',
    remediation: 'Set directoryBrowse enabled="false" (or remove the element) in applicationHost / web.config.',
    sinks: [
      {
        re: /\bdirectoryBrowse\b[^>]*\benabled\s*=\s*["']true["']/i,
        label: 'sink: directoryBrowse enabled',
        kinds: ['iis'],
      },
    ],
  }),
  asRule({
    id: 'aise.infra.iis.http-errors-detailed',
    cwe: [209],
    owasp: [MISCONFIG],
    severity: 'medium',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'medium',
    frameworks: ['iis'],
    title: 'IIS httpErrors Detailed mode',
    message: 'errorMode="Detailed" sends stack traces and internals to remote callers.',
    remediation: 'Use errorMode="Custom" (or "DetailedLocalOnly") for production sites.',
    sinks: [
      {
        re: /\bhttpErrors\b[^>]*\berrorMode\s*=\s*["']Detailed["']/i,
        label: 'sink: httpErrors Detailed',
        kinds: ['iis'],
      },
    ],
  }),
];

/** Scan one infrastructure file for wave-4 misconfiguration patterns. */
export function scanInfra(path: string, source: string): RawFinding[] {
  const kind = kindOfInfra(path, source);
  if (!kind) return [];
  const findings: RawFinding[] = [];
  const lines = source.split(/\r?\n/);

  for (const ruleDef of INFRA_RULES) {
    for (const sink of ruleDef.infraSinks) {
      if (!sink.kinds.includes(kind)) continue;
      if (sink.requireInFile && !sink.requireInFile.test(source)) continue;
      if (sink.unlessInFile && sink.unlessInFile.test(source)) continue;
      const re = new RegExp(sink.re.source, `${sink.re.flags.replace('g', '')}g`);
      for (const match of source.matchAll(re)) {
        const at = match.index ?? 0;
        let line = 1;
        for (let i = 0; i < at; i++) if (source[i] === '\n') line += 1;
        const prevNl = Math.max(source.lastIndexOf('\n', at - 1), source.lastIndexOf('\r', at - 1));
        const col = at - prevNl;
        findings.push({
          kind: 'sast',
          tool: 'aise-rules',
          ruleId: ruleDef.id,
          title: ruleDef.title,
          message: ruleDef.message,
          severity: ruleDef.severity,
          confidence: ruleDef.confidence,
          cwe: [...ruleDef.cwe],
          owasp: [...ruleDef.owasp],
          remediation: ruleDef.remediation,
          language: null,
          location: { path, startLine: line, startCol: col, endLine: line, endCol: col + match[0].length },
          snippet: (lines[line - 1] ?? '').trimEnd(),
          trace: [{ path, line, label: sink.label }],
          extra: { sink: sink.label, via: null, framework: ruleDef.frameworks, infra: kind },
        });
      }
    }
  }
  return findings;
}
