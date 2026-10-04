/**
 * SSRF (Phase 6, priority 60). Reuses `aise.csharp.ssrf.tainted-url` and the sibling language
 * rules. The missing control is an allow-list on the host, not "do not call HTTP".
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class SsrfAnalyzer extends BaseAnalyzer {
  readonly id = 'ssrf';
  readonly name = 'Server-side request forgery';
  readonly cwe = [918] as const;
  readonly priority = 60;
  protected readonly ruleIds = [
    'aise.csharp.ssrf.tainted-url',
    'aise.javascript.ssrf.tainted-url',
    'aise.python.ssrf.tainted-url',
    'aise.java.ssrf.tainted-url',
    'aise.php.ssrf.tainted-url',
    'aise.go.ssrf.tainted-url',
    'aise.ruby.ssrf.tainted-url',
  ];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A caller supplies a URL or a host the server will request.', location: loc },
        { stage: 'missing_control', text: 'The host is not checked against an allow-list (and DNS is not pinned) before the request is sent.', location: loc },
        { stage: 'unsafe_processing', text: 'HttpClient / WebRequest / fetch uses the caller value as the address.', location: loc },
        { stage: 'sensitive_sink', text: 'The server makes an outbound request from its own network position.', location: loc },
        { stage: 'weakness', text: 'Server-side request forgery (CWE-918): internal services and cloud metadata become reachable.', location: loc },
      ],
      'Untrusted input decides which address the server calls.',
      [
        { stage: 'input', text: 'The caller still supplies an identifier or a URL.', location: loc },
        { stage: 'missing_control', text: 'The code maps an identifier to a fixed URL, or parses the URL and allows only named hosts.' },
        { stage: 'unsafe_processing', text: 'HttpClient is given a constant origin.' },
        { stage: 'sensitive_sink', text: 'Only allow-listed hosts are contacted.' },
        { stage: 'weakness', text: 'Internal addresses and link-local metadata are no longer reachable through this path.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'The server fetches an address the caller chose, including 169.254.169.254 and hosts only the server can reach.',
      application: 'Features that "preview a URL" become a proxy into the internal network.',
      data: 'Cloud credentials, admin interfaces and internal APIs can be read through the response.',
      business: 'Compromise of infrastructure secrets, which is a full-environment incident rather than a single record leak.',
    });
  }
}
