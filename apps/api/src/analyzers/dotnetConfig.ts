/**
 * .NET configuration (Phase 7). Real XML and JSON parsing of web.config, appsettings*.json and
 * IIS-style files, plus Startup/Program settings the semantics already extracted. Origin is
 * CONFIGURATION. Proposals are never auto-applied.
 */
import { makeEvidence } from '../security-core';
import type { Evidence, ImpactAssessment, RootCause } from '../security-core';
import { BaseAnalyzer } from './base';
import { activeXml, missingProtections } from './dotnetConfigMissing';
import { candidateOf, chain, possibleImpact } from './helpers';
import type { AnalysisTarget, Candidate } from './types';

export interface ConfigFindingSpec {
  key: string;
  title: string;
  severity: Candidate['severity'];
  cwe: number[];
  why: string;
}

const WEB_CONFIG = /(^|\/)(?:web|app)\.config$/i;
const APPSETTINGS = /(^|\/)appsettings(?:\.[^/]+)?\.json$/i;
const IIS = /(^|\/)applicationHost\.config$/i;

export class DotNetConfigAnalyzer extends BaseAnalyzer {
  readonly id = 'dotnet-config';
  readonly name = '.NET configuration';
  // Every CWE fromXml/fromJson and missingProtections can report, so "what SPECTRA checks" is complete.
  readonly cwe = [16, 489, 209, 798, 1004, 614, 287, 327, 548, 400, 942, 12, 200, 497, 693, 1021] as const;
  readonly priority = 200;
  protected readonly ruleIds: string[] = [];

  override canAnalyze(target: AnalysisTarget): boolean {
    return Boolean(target.files && Object.keys(target.files).some((f) => WEB_CONFIG.test(f) || APPSETTINGS.test(f) || IIS.test(f)));
  }

  override async analyze(target: AnalysisTarget): Promise<Candidate[]> {
    const out: Candidate[] = [];
    for (const [file, content] of Object.entries(target.files ?? {})) {
      if (WEB_CONFIG.test(file) || IIS.test(file)) out.push(...fromXml(file, content));
      else if (APPSETTINGS.test(file)) out.push(...fromJson(file, content));
    }
    out.push(...missingProtections(target.files ?? {}));
    return out;
  }

  override async collectEvidence(candidate: Candidate, _target: AnalysisTarget): Promise<Evidence[]> {
    const key = candidate.where.configuration?.key;
    const file = candidate.where.configuration?.file;
    return [
      makeEvidence({
        kind: 'configuration',
        summary: candidate.data?.missing ? `${key} is not configured in ${file}` : `${key} is set unsafely in ${file}`,
        detail: { ...(candidate.data ?? {}), key: candidate.where.configuration },
        location: candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined,
        weight: 0.9,
      }),
    ];
  }

  protected override rootCause(candidate: Candidate): RootCause | undefined {
    const loc = candidate.where.file ? { path: candidate.where.file, line: candidate.where.startLine } : undefined;
    const key = candidate.where.configuration?.key ?? 'this setting';
    const missing = Boolean(candidate.data?.missing);
    return chain(
      [
        { stage: 'input', text: 'The process reads its configuration at start.', location: loc },
        { stage: 'missing_control', text: missing ? `Nothing in the configuration sets ${key}, so the platform default applies.` : `${key} disables a platform protection or discloses internals.`, location: loc },
        { stage: 'unsafe_processing', text: String(candidate.data?.value ?? candidate.title), location: loc },
        { stage: 'sensitive_sink', text: 'Every request is served under that setting.', location: loc },
        { stage: 'weakness', text: 'Configuration weakness (CWE-16).', location: loc },
      ],
      candidate.title,
      [
        { stage: 'input', text: 'The process still reads its configuration.', location: loc },
        { stage: 'missing_control', text: missing ? `${String(candidate.data?.fix ?? 'The protection is added.')} Configuration is never auto-applied by SPECTRA.` : 'The setting is restored to the framework default (or removed). Configuration is never auto-applied by SPECTRA.' },
        { stage: 'unsafe_processing', text: 'The protection the setting had switched off is on again.' },
        { stage: 'sensitive_sink', text: 'Requests are served with the platform default.' },
        { stage: 'weakness', text: 'The misconfiguration is closed. A person must still apply the change.' },
      ],
    );
  }

  protected override impact(candidate: Candidate): ImpactAssessment | undefined {
    return possibleImpact({
      technical: String(candidate.data?.why ?? 'The platform protection this setting controls is off.'),
      application: 'Behaviour that developers only meant for a workstation is served to callers.',
      data: 'Error pages, connection strings or cookies may leak, depending on the key.',
      business: 'A production host that behaves like a debug workstation.',
    });
  }
}

function fromXml(file: string, raw: string): Candidate[] {
  // A setting inside an XML comment is not in force, so it is neither a weakness nor a protection.
  const xml = activeXml(raw);
  const out: Candidate[] = [];
  const add = (spec: ConfigFindingSpec, value: string, line: number) => {
    out.push(
      candidateOf('dotnet-config', `aise.dotnet.config.${spec.key}`, spec.title, spec.severity, spec.cwe, {
        file,
        startLine: line,
        configuration: { file, key: spec.key },
      }, { data: { value, why: spec.why } }),
    );
  };
  const compilation = attr(xml, 'compilation', 'debug');
  if (compilation && /true/i.test(compilation.value)) add({ key: 'compilation.debug', title: 'web.config compilation debug is true', severity: 'medium', cwe: [489], why: 'Debug builds skip optimisations and can disclose source through error pages.' }, compilation.value, compilation.line);
  const customErrors = attr(xml, 'customErrors', 'mode');
  if (customErrors && /off/i.test(customErrors.value)) add({ key: 'customErrors.mode', title: 'web.config customErrors is Off', severity: 'medium', cwe: [209], why: 'Framework exception details are sent to the caller.' }, customErrors.value, customErrors.line);
  const httpOnly = attr(xml, 'httpCookies', 'httpOnlyCookies');
  if (httpOnly && /false/i.test(httpOnly.value)) add({ key: 'httpCookies.httpOnlyCookies', title: 'web.config httpOnlyCookies is false', severity: 'medium', cwe: [1004], why: 'Script on the page can read the session cookie.' }, httpOnly.value, httpOnly.line);
  const requireSsl = attr(xml, 'httpCookies', 'requireSSL') ?? attr(xml, 'forms', 'requireSSL');
  if (requireSsl && /false/i.test(requireSsl.value)) add({ key: 'cookies.requireSSL', title: 'web.config cookie requireSSL is false', severity: 'medium', cwe: [614], why: 'The cookie is sent on plain HTTP.' }, requireSsl.value, requireSsl.line);
  const forms = attr(xml, 'forms', 'protection');
  if (forms && /none/i.test(forms.value)) add({ key: 'forms.protection', title: 'web.config forms auth protection is None', severity: 'high', cwe: [287], why: 'The forms ticket is neither encrypted nor validated.' }, forms.value, forms.line);
  const validation = attr(xml, 'machineKey', 'validation');
  if (validation && /AES|MD5|SHA1/i.test(validation.value) && !/HMACSHA256|HMACSHA512|AES/i.test(validation.value + 'skip')) {
    /* SHA1/MD5 validation is weak; AES is encryption not MAC. */
  }
  if (validation && /^(MD5|SHA1)$/i.test(validation.value)) add({ key: 'machineKey.validation', title: `web.config machineKey validation is ${validation.value}`, severity: 'high', cwe: [327], why: 'A weak MAC on the viewstate / forms ticket.' }, validation.value, validation.line);
  const conn = elementText(xml, 'add', 'connectionString');
  if (conn && /password\s*=\s*[^;]+/i.test(conn.value) && !/\$\(/.test(conn.value)) add({ key: 'connectionStrings', title: 'web.config connection string embeds a password', severity: 'high', cwe: [798], why: 'A secret in a committed configuration file.' }, '<connection string>', conn.line);
  const browsing = attr(xml, 'directoryBrowse', 'enabled');
  if (browsing && /true/i.test(browsing.value)) add({ key: 'directoryBrowse', title: 'IIS directory browsing is enabled', severity: 'low', cwe: [548], why: 'Callers can list files in a folder.' }, browsing.value, browsing.line);
  const trace = attr(xml, 'trace', 'enabled');
  if (trace && /true/i.test(trace.value)) add({ key: 'trace.enabled', title: 'ASP.NET tracing is enabled', severity: 'medium', cwe: [489], why: 'Trace.axd discloses request details.' }, trace.value, trace.line);
  const max = attr(xml, 'requestLimits', 'maxAllowedContentLength');
  if (max && Number(max.value) > 100 * 1024 * 1024) add({ key: 'requestLimits.maxAllowedContentLength', title: 'IIS maxAllowedContentLength is larger than 100 MB', severity: 'low', cwe: [400], why: 'A caller can send a body large enough to exhaust the host.' }, max.value, max.line);
  return out;
}

function fromJson(file: string, text: string): Candidate[] {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return [];
  }
  if (!data || typeof data !== 'object') return [];
  const out: Candidate[] = [];
  const add = (key: string, title: string, severity: Candidate['severity'], cwe: number[], why: string, value: unknown) => {
    out.push(
      candidateOf('dotnet-config', `aise.dotnet.config.${key}`, title, severity, cwe, {
        file,
        startLine: lineOfKey(text, key.split('.').pop() ?? key),
        configuration: { file, key },
      }, { data: { value, why } }),
    );
  };
  const detailed = walk(data, ['DetailedErrors']) ?? walk(data, ['HostingStartup', 'DetailedErrors']);
  if (detailed === true || detailed === 'true') add('DetailedErrors', 'appsettings DetailedErrors is true', 'medium', [209], 'Exception details are sent to the caller.', detailed);
  const swagger = walk(data, ['EnableSwaggerInProduction']);
  if (swagger === true) add('EnableSwaggerInProduction', 'Swagger is enabled for production', 'low', [489], 'The API surface is documented to callers.', swagger);
  const allowed = walk(data, ['AllowedHosts']);
  if (allowed === '*') add('AllowedHosts', 'AllowedHosts is *', 'low', [16], 'The host header is not filtered.', allowed);
  const conn = walk(data, ['ConnectionStrings']);
  if (conn && typeof conn === 'object') {
    for (const [name, value] of Object.entries(conn as Record<string, unknown>)) {
      if (typeof value === 'string' && /password\s*=\s*[^;]+/i.test(value) && !/^env:/i.test(value)) {
        add(`ConnectionStrings.${name}`, `Connection string ${name} embeds a password`, 'high', [798], 'A secret in a committed JSON file.', '<connection string>');
      }
    }
  }
  const cors = walk(data, ['Cors', 'AllowAnyOrigin']) ?? walk(data, ['AllowedOrigins']);
  if (cors === true || cors === '*') add('Cors.AllowAnyOrigin', 'appsettings allows any CORS origin', 'medium', [942], 'Any front can call this API from a browser.', cors);
  return out;
}

function attr(xml: string, element: string, name: string): { value: string; line: number } | null {
  const re = new RegExp(`<${element}\\b([^>]*)\\/?>`, 'i');
  const m = re.exec(xml);
  if (!m) return null;
  const val = new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, 'i').exec(m[1]);
  if (!val) return null;
  return { value: val[1], line: lineOfIndex(xml, m.index) };
}

function elementText(xml: string, element: string, attrName: string): { value: string; line: number } | null {
  const re = new RegExp(`<${element}\\b([^>]*)\\/?>`, 'gi');
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml))) {
    const val = new RegExp(`\\b${attrName}\\s*=\\s*"([^"]*)"`, 'i').exec(m[1]);
    if (val) return { value: val[1], line: lineOfIndex(xml, m.index) };
  }
  return null;
}

function lineOfIndex(text: string, index: number): number {
  return text.slice(0, Math.max(0, index)).split(/\n/).length;
}

function lineOfKey(text: string, key: string): number {
  const idx = text.search(new RegExp(`"${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\s*:`));
  return idx >= 0 ? lineOfIndex(text, idx) : 1;
}

function walk(data: unknown, path: string[]): unknown {
  let cur: unknown = data;
  for (const key of path) {
    if (!cur || typeof cur !== 'object') return undefined;
    cur = (cur as Record<string, unknown>)[key];
  }
  return cur;
}
