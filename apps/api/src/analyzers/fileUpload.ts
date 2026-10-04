/**
 * File upload (Phase 6, priority 70). Reuses the client-file-name rule: the stored name is the one
 * the client chose, so a path or a server extension writes outside the upload folder.
 */
import type { ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { Candidate } from './types';

export class FileUploadAnalyzer extends BaseAnalyzer {
  readonly id = 'file-upload';
  readonly name = 'Unsafe file upload';
  readonly cwe = [434, 22] as const;
  readonly priority = 70;
  protected readonly ruleIds = ['aise.generic.upload.client-file-name'];

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'The client sends a file and a name (IFormFile.FileName, originalname).', location: loc },
        { stage: 'missing_control', text: 'The name is not reduced to Path.GetFileName, typed against an allow-list, or replaced with a generated id.', location: loc },
        { stage: 'unsafe_processing', text: 'The name is concatenated into a path and written.', location: loc },
        { stage: 'sensitive_sink', text: 'File.Write / IFormFile.CopyTo writes at that path.', location: loc },
        { stage: 'weakness', text: 'Unrestricted file upload and path traversal (CWE-434 / CWE-22).', location: loc },
      ],
      'An uploaded file is stored under the name the client chose.',
      [
        { stage: 'input', text: 'The client still sends a file.', location: loc },
        { stage: 'missing_control', text: 'The stored name is a UUID plus an extension from an allow-list; Path.GetFullPath stays under the upload folder.' },
        { stage: 'unsafe_processing', text: 'The original name is kept only as metadata, never as a path segment.' },
        { stage: 'sensitive_sink', text: 'The write lands inside the upload folder, outside the web root.' },
        { stage: 'weakness', text: 'A name such as ../wwwroot/shell.aspx can no longer be written or executed.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'A crafted name writes outside the upload folder, or a server-executable extension is stored where it can be requested.',
      application: 'Upload becomes remote code execution or a overwrite of application files.',
      data: 'Existing files in reach of the write are replaced; uploaded content may later be served as code.',
      business: 'Full compromise of the host, not only of the uploaded document.',
    });
  }
}
