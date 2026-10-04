/**
 * Path traversal (Phase 6, priority 80). Reuses the tainted-path rules: a caller-controlled
 * segment reaches File / Directory / PhysicalFile without Path.GetFileName.
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class PathTraversalAnalyzer extends BaseAnalyzer {
  readonly id = 'path-traversal';
  readonly name = 'Path traversal';
  readonly cwe = [22] as const;
  readonly priority = 80;
  protected readonly ruleIds = [
    'aise.csharp.path.tainted-path',
    'aise.javascript.path.tainted-path',
    'aise.javascript.path.render-options',
    'aise.python.path.tainted-path',
    'aise.java.path.tainted-path',
    'aise.php.path.tainted-path',
    'aise.go.path.tainted-path',
    'aise.ruby.path.tainted-path',
    'aise.generic.path.zip-slip',
  ];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'A caller supplies a file name or a relative path.', location: loc },
        { stage: 'missing_control', text: 'The value is not reduced with Path.GetFileName, and the resolved path is not checked against a fixed root.', location: loc },
        { stage: 'unsafe_processing', text: 'The value is concatenated into a path.', location: loc },
        { stage: 'sensitive_sink', text: 'File / Directory / PhysicalFile reads or writes that path.', location: loc },
        { stage: 'weakness', text: 'Path traversal (CWE-22): `..\\` walks out of the intended folder.', location: loc },
      ],
      'Untrusted input decides which file is read or written.',
      [
        { stage: 'input', text: 'The caller still supplies a name.', location: loc },
        { stage: 'missing_control', text: 'Path.GetFileName plus Path.GetFullPath(...).StartsWith(root).' },
        { stage: 'unsafe_processing', text: 'Only a name, never a path, is combined with the root.' },
        { stage: 'sensitive_sink', text: 'The I/O stays inside the intended folder.' },
        { stage: 'weakness', text: '`..` no longer reaches files outside it.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'The process reads or overwrites files anywhere its account can reach.',
      application: 'Download and preview features become a file oracle; writes become a backdoor.',
      data: 'Secrets next to the app (appsettings, keys, other tenants\' files) leak.',
      business: 'Confidentiality of the host, not only of the document the feature was built for.',
    });
  }
}
