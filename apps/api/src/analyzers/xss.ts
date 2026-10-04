/**
 * Cross-site scripting (Phase 6, priority 20). Reuses the taint and Razor raw-HTML rules, then
 * names the missing encoder and the response sink.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { chain, possibleImpact } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

const XSS_RULES = [
  'aise.csharp.xss.tainted-html',
  'aise.csharp.xss.razor-raw',
  'aise.javascript.xss.tainted-html',
  'aise.javascript.xss.unsanitised-html-sink',
  'aise.javascript.xss.reflected-response',
  'aise.javascript.xss.template-unescaped',
  'aise.javascript.xss.library-html-sink',
  'aise.javascript.xss.angular-trust-bypass',
];

export class XssAnalyzer extends BaseAnalyzer {
  readonly id = 'xss';
  readonly name = 'Cross-site scripting';
  readonly cwe = [79] as const;
  readonly priority = 20;
  protected readonly ruleIds = XSS_RULES;

  override async collectEvidence(candidate: Candidate, target: AnalysisTarget): Promise<Evidence[]> {
    const evidence = await super.collectEvidence(candidate, target);
    const snippet = candidate.raw?.snippet ?? '';
    const sink = /Html\s*\.\s*Raw/.test(snippet)
      ? 'Html.Raw'
      : /MarkupString|HtmlString/.test(snippet)
        ? 'an HtmlString'
        : /text\/html/.test(snippet)
          ? 'Content(..., "text/html")'
          : 'an HTML sink';
    evidence.push(
      makeEvidence({
        kind: 'static-analysis',
        summary: `The value is written as markup through ${sink} rather than encoded as text`,
        detail: { sink },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.7,
      }),
    );
    return evidence;
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    return chain(
      [
        { stage: 'input', text: 'Untrusted text reaches a page or an HTML response.', location: loc },
        { stage: 'missing_control', text: 'The value is not HTML-encoded (HtmlEncoder, Razor @value, or a sanitiser) before it is written.', location: loc },
        { stage: 'unsafe_processing', text: 'It is passed to Html.Raw, HtmlString, MarkupString, or Content(..., "text/html").', location: loc },
        { stage: 'sensitive_sink', text: 'The browser parses the result as markup.', location: loc },
        { stage: 'weakness', text: 'A script in the value runs in the viewer\'s origin: cross-site scripting (CWE-79).', location: loc },
      ],
      'Untrusted text is written into a page as HTML rather than as text.',
      [
        { stage: 'input', text: 'Untrusted text still arrives.', location: loc },
        { stage: 'missing_control', text: 'Razor encodes it, or HtmlEncoder.Default.Encode / a sanitiser runs first.' },
        { stage: 'unsafe_processing', text: 'The response carries encoded text, not markup from the caller.' },
        { stage: 'sensitive_sink', text: 'The browser shows the text; it does not parse it as HTML.' },
        { stage: 'weakness', text: 'A script in the value cannot run.' },
      ],
    );
  }

  protected override impact(_candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: 'Script from the caller runs in the application origin, with the victim\'s cookies and tokens.',
      application: 'The attacker can act as the signed-in user: change settings, read data the page can see, or persist the payload.',
      data: 'Anything the page can read (session, account details, CSRF tokens) can be sent elsewhere.',
      business: 'Account takeover and defacement, with the trust and notification costs that follow.',
    });
  }
}
