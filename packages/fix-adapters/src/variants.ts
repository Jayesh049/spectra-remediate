import { createTwoFilesPatch } from 'diff';
import type { Finding, FindingType, StackProfile } from '@aisecurity/finding-schema';
import type { FileMap, FixResult } from './coreFixes';
import {
  findFile,
  fixAngularXss,
  fixDotnetEfInjection,
  fixNodeMongoInjection,
  fixReactXss,
} from './coreFixes';

export type FixStrategyId =
  | 'sanitize_operators'
  | 'allowlist_fields'
  | 'deny_unknown_keys'
  | 'explicit_param_object'
  | 'defense_in_depth'
  | 'text_render'
  | 'dompurify_pattern'
  | 'remove_html_sink'
  | 'csp_plus_text'
  | 'ef_interpolated'
  | 'ef_linq'
  | 'ef_sql_parameters'
  | 'ef_raw_params';

export type FixVariantDef = {
  id: FixStrategyId;
  title: string;
  summary: string;
  stacks: Array<'node-mongo' | 'dotnet-ef' | 'react' | 'angular' | 'any'>;
  types: Array<FindingType | 'any'>;
};

/** Catalog of stack-safe alternatives (3–5 per class) — not freeform LLM. */
export const FIX_VARIANT_CATALOG: FixVariantDef[] = [
  {
    id: 'sanitize_operators',
    title: 'Sanitize Mongo operators',
    summary: 'Strip $-operators from req.query before find().',
    stacks: ['node-mongo', 'any'],
    types: ['nosqli', 'sqli', 'any'],
  },
  {
    id: 'allowlist_fields',
    title: 'Allowlist query fields',
    summary: 'Only copy known safe fields (e.g. name, email) into the filter.',
    stacks: ['node-mongo', 'any'],
    types: ['nosqli', 'sqli', 'any'],
  },
  {
    id: 'deny_unknown_keys',
    title: 'Deny-by-default filter',
    summary: 'Reject requests that contain $-keys; return 400.',
    stacks: ['node-mongo', 'any'],
    types: ['nosqli', 'sqli', 'any'],
  },
  {
    id: 'explicit_param_object',
    title: 'Explicit parameterized object',
    summary: 'Replace raw req.query / $where with an explicit { field: value } filter.',
    stacks: ['node-mongo', 'any'],
    types: ['nosqli', 'sqli', 'any'],
  },
  {
    id: 'defense_in_depth',
    title: 'Defense in depth (sanitize + allowlist)',
    summary: 'Combine operator strip and field allowlist in one guard.',
    stacks: ['node-mongo', 'any'],
    types: ['nosqli', 'sqli', 'any'],
  },
  {
    id: 'text_render',
    title: 'Render as text',
    summary: 'Remove dangerouslySetInnerHTML / use textContent.',
    stacks: ['react', 'any'],
    types: ['xss', 'any'],
  },
  {
    id: 'dompurify_pattern',
    title: 'Sanitize HTML (DOMPurify pattern)',
    summary: 'Keep HTML sink only through a sanitizer wrapper.',
    stacks: ['react', 'any'],
    types: ['xss', 'any'],
  },
  {
    id: 'remove_html_sink',
    title: 'Remove HTML sink',
    summary: 'Delete unsafe HTML injection; show plain placeholder.',
    stacks: ['react', 'angular', 'any'],
    types: ['xss', 'any'],
  },
  {
    id: 'csp_plus_text',
    title: 'Text render + CSP note',
    summary: 'Text escaping plus Content-Security-Policy guidance comment.',
    stacks: ['react', 'any'],
    types: ['xss', 'any'],
  },
  {
    id: 'ef_interpolated',
    title: 'EF FromSqlInterpolated',
    summary: 'Replace FromSqlRaw concat with FromSqlInterpolated.',
    stacks: ['dotnet-ef', 'any'],
    types: ['sqli', 'any'],
  },
  {
    id: 'ef_linq',
    title: 'EF LINQ Where',
    summary: 'Prefer typed LINQ filters over raw SQL.',
    stacks: ['dotnet-ef', 'any'],
    types: ['sqli', 'any'],
  },
  {
    id: 'ef_sql_parameters',
    title: 'Explicit SqlParameter',
    summary: 'Use parameterized SqlParameter values with raw APIs.',
    stacks: ['dotnet-ef', 'any'],
    types: ['sqli', 'any'],
  },
  {
    id: 'ef_raw_params',
    title: 'FromSqlRaw with placeholders',
    summary: 'Keep FromSqlRaw but bind {0} style parameters safely.',
    stacks: ['dotnet-ef', 'any'],
    types: ['sqli', 'any'],
  },
];

function strategiesForFinding(
  finding: Pick<Finding, 'type' | 'stackProfile'>
): FixVariantDef[] {
  const profile = finding.stackProfile;
  const isXss = finding.type === 'xss';
  const isDotnet = profile.backend === 'dotnet-ef';

  let ids: FixStrategyId[];
  if (isXss) {
    ids =
      profile.frontend === 'angular'
        ? ['text_render', 'remove_html_sink', 'csp_plus_text', 'dompurify_pattern']
        : ['text_render', 'dompurify_pattern', 'remove_html_sink', 'csp_plus_text'];
  } else if (isDotnet) {
    ids = ['ef_interpolated', 'ef_linq', 'ef_sql_parameters', 'ef_raw_params', 'defense_in_depth'];
  } else {
    ids = [
      'sanitize_operators',
      'allowlist_fields',
      'deny_unknown_keys',
      'explicit_param_object',
      'defense_in_depth',
    ];
  }

  return ids
    .map((id) => FIX_VARIANT_CATALOG.find((v) => v.id === id)!)
    .filter(Boolean)
    .slice(0, 5);
}

function applyNodeStrategy(content: string, type: FindingType, strategy: FixStrategyId) {
  if (strategy === 'sanitize_operators') {
    return fixNodeMongoInjection(content, type);
  }

  let next = content;
  let applied = false;
  const notes: string[] = [];

  // Always neutralize $where for injection variants
  if (/\$where\s*:/.test(next)) {
    next = next.replace(/\.find\(\s*\{[\s\S]*?\$where[\s\S]*?\}\s*\)/g, '.find(safeFilter)');
    next = next.replace(/,?\s*\$where\s*:\s*(?:`[^`]*`|'[^']*'|"[^"]*"|[^,}\n]+)/g, '');
    applied = true;
    notes.push('removed $where');
  }

  if (strategy === 'allowlist_fields') {
    if (/find\(\s*req\.query\s*\)/.test(next)) {
      next = next.replace(
        /find\(\s*req\.query\s*\)/g,
        'find(allowlistQuery(req.query, ["name","email","id"])) /* aisecurity:allowlist */'
      );
      if (!next.includes('function allowlistQuery')) {
        next =
          `function allowlistQuery(input, allowed) {\n` +
          `  const out = {};\n` +
          `  if (!input || typeof input !== 'object') return out;\n` +
          `  for (const k of allowed) {\n` +
          `    if (Object.prototype.hasOwnProperty.call(input, k) && typeof input[k] !== 'object') out[k] = input[k];\n` +
          `  }\n` +
          `  return out;\n` +
          `}\n\n` +
          next;
      }
      applied = true;
      notes.push('allowlisted query fields');
    }
  }

  if (strategy === 'deny_unknown_keys') {
    if (/find\(\s*req\.query\s*\)/.test(next) || /req\.query/.test(next)) {
      next = next.replace(
        /find\(\s*req\.query\s*\)/g,
        'find(denyOperatorQuery(req.query)) /* aisecurity:deny-$ */'
      );
      if (!next.includes('function denyOperatorQuery')) {
        next =
          `function denyOperatorQuery(input) {\n` +
          `  if (!input || typeof input !== 'object') return {};\n` +
          `  for (const k of Object.keys(input)) {\n` +
          `    if (k.startsWith('$')) {\n` +
          `      const err = new Error('Forbidden query operator');\n` +
          `      err.statusCode = 400;\n` +
          `      throw err;\n` +
          `    }\n` +
          `  }\n` +
          `  return input;\n` +
          `}\n\n` +
          next;
      }
      applied = true;
      notes.push('deny $-operators with 400');
    }
  }

  if (strategy === 'explicit_param_object') {
    next = next.replace(
      /find\(\s*req\.query\s*\)/g,
      'find({ name: String(req.query.name || "") }) /* aisecurity:explicit */'
    );
    if (next !== content) {
      applied = true;
      notes.push('explicit { name } filter');
    }
  }

  if (strategy === 'defense_in_depth') {
    const a = fixNodeMongoInjection(content, type);
    next = a.content;
    applied = a.applied;
    notes.push(a.summary);
    if (/find\(\s*sanitizeMongoQuery\(req\.query\)/.test(next)) {
      next = next.replace(
        /find\(\s*sanitizeMongoQuery\(req\.query\)[^)]*\)/g,
        'find(allowlistQuery(sanitizeMongoQuery(req.query), ["name","email","id"]))'
      );
      if (!next.includes('function allowlistQuery')) {
        next =
          `function allowlistQuery(input, allowed) {\n` +
          `  const out = {};\n` +
          `  if (!input || typeof input !== 'object') return out;\n` +
          `  for (const k of allowed) {\n` +
          `    if (Object.prototype.hasOwnProperty.call(input, k) && typeof input[k] !== 'object') out[k] = input[k];\n` +
          `  }\n` +
          `  return out;\n` +
          `}\n\n` +
          next;
      }
      notes.push('layered allowlist on sanitized query');
      applied = true;
    }
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || `strategy ${strategy}`,
    whatWasWrong:
      type === 'nosqli'
        ? 'User-controlled input reached MongoDB without sanitization.'
        : 'User-controlled input concatenated into a query.',
    whatWeChanged: notes.join('; ') || `Applied variant ${strategy}`,
  };
}

function applyXssStrategy(content: string, path: string, strategy: FixStrategyId, profile: StackProfile) {
  if (strategy === 'text_render') {
    if (profile.frontend === 'angular' || /\.ts$/i.test(path)) return fixAngularXss(content);
    return fixReactXss(content);
  }

  let next = content;
  let applied = false;
  const notes: string[] = [];

  if (strategy === 'dompurify_pattern') {
    next = next.replace(
      /dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\}\}/g,
      (_m, expr) => {
        applied = true;
        notes.push('DOMPurify.sanitize wrapper');
        return `dangerouslySetInnerHTML={{ __html: (typeof DOMPurify !== 'undefined' ? DOMPurify.sanitize(String(${expr.trim()})) : '') }} /* aisecurity:sanitize */`;
      }
    );
  }

  if (strategy === 'remove_html_sink') {
    next = next.replace(
      /<(\w+)([^>]*)\s+dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\}\}([^>]*)\/>/g,
      (_m, tag, before, _expr, after) => {
        applied = true;
        notes.push('removed HTML sink');
        return `<${tag}${before}${after}>{/* aisecurity: HTML sink removed */}</${tag}>`;
      }
    );
    next = next.replace(
      /(\w+)\.innerHTML\s*=\s*([^;]+);/g,
      (_m, el) => {
        applied = true;
        notes.push('cleared innerHTML sink');
        return `${el}.textContent = ''; /* aisecurity: sink removed */`;
      }
    );
    if (/bypassSecurityTrustHtml/.test(next)) {
      const r = fixAngularXss(next);
      next = r.content;
      applied = applied || r.applied;
      notes.push(r.summary);
    }
  }

  if (strategy === 'csp_plus_text') {
    const base = profile.frontend === 'angular' ? fixAngularXss(content) : fixReactXss(content);
    next = base.content;
    applied = base.applied;
    notes.push(base.summary);
    if (!next.includes('Content-Security-Policy')) {
      next =
        `/* aisecurity: also set Content-Security-Policy: default-src 'self'; script-src 'self' */\n` + next;
      notes.push('CSP guidance comment');
    }
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || `strategy ${strategy}`,
    whatWasWrong: 'Untrusted HTML rendered without sanitization (XSS).',
    whatWeChanged: notes.join('; ') || `Applied variant ${strategy}`,
  };
}

function applyDotnetStrategy(content: string, strategy: FixStrategyId) {
  if (strategy === 'ef_interpolated' || strategy === 'defense_in_depth') {
    return fixDotnetEfInjection(content);
  }

  let next = content;
  let applied = false;
  const notes: string[] = [];

  if (strategy === 'ef_linq') {
    next = next.replace(
      /\.FromSql(?:Raw|Interpolated)\s*\([^)]+\)/g,
      '.Where(x => true) /* aisecurity: prefer LINQ; refine predicate */'
    );
    if (next !== content) {
      applied = true;
      notes.push('replaced raw SQL with LINQ placeholder Where');
    }
  }

  if (strategy === 'ef_sql_parameters') {
    next = next.replace(
      /FromSqlRaw\s*\(\s*\$?"([^"]*)"\s*\+\s*([^)]+)\)/g,
      (_m, sql, expr) => {
        applied = true;
        notes.push('SqlParameter binding');
        return `FromSqlRaw("${sql}{0}", new SqlParameter("@p0", ${expr.trim()}))`;
      }
    );
  }

  if (strategy === 'ef_raw_params') {
    next = next.replace(
      /FromSqlRaw\s*\(\s*\$"([^"]*)\{([^}]+)\}([^"]*)"\s*\)/g,
      (_m, a, expr, b) => {
        applied = true;
        notes.push('FromSqlRaw with {0} parameter');
        return `FromSqlRaw("${a}{0}${b}", ${expr.trim()})`;
      }
    );
  }

  if (!applied) {
    return fixDotnetEfInjection(content);
  }

  return {
    content: next,
    applied,
    summary: notes.join('; '),
    whatWasWrong: 'Raw SQL built unsafely (SQL injection).',
    whatWeChanged: notes.join('; '),
  };
}

export function listFixVariantsForFinding(
  finding: Pick<Finding, 'type' | 'stackProfile'>
): FixVariantDef[] {
  return strategiesForFinding(finding);
}

export function applyFixVariant(
  finding: Pick<Finding, 'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title'>,
  files: FileMap,
  strategyId: FixStrategyId
): FixResult {
  const located = findFile(files, finding.file);
  if (!located) {
    return {
      findingId: finding.id,
      filePath: finding.file || 'unknown',
      originalContent: '',
      fixedContent: '',
      unifiedDiff: '',
      summary: 'file not found',
      whatWasWrong: finding.description || finding.title,
      whatWeChanged: 'No change',
      applied: false,
      reason: 'file_not_found',
    };
  }

  const { path, content } = located;
  const profile = finding.stackProfile;
  let result: { content: string; applied: boolean; summary: string; whatWasWrong: string; whatWeChanged: string };

  if (finding.type === 'xss') {
    result = applyXssStrategy(content, path, strategyId, profile);
  } else if (profile.backend === 'dotnet-ef' || /\.cs$/i.test(path)) {
    result = applyDotnetStrategy(content, strategyId);
  } else {
    result = applyNodeStrategy(content, finding.type, strategyId);
  }

  const unifiedDiff = createTwoFilesPatch(
    `a/${path}`,
    `b/${path}`,
    content,
    result.content,
    'original',
    `variant-${strategyId}`
  );

  return {
    findingId: finding.id,
    filePath: path,
    originalContent: content,
    fixedContent: result.content,
    unifiedDiff,
    summary: result.summary,
    whatWasWrong: result.whatWasWrong,
    whatWeChanged: result.whatWeChanged,
    applied: result.applied,
    reason: result.applied ? undefined : 'pattern_not_matched',
  };
}

export function applyFixesWithStrategy(
  findings: Array<Pick<Finding, 'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title'>>,
  files: FileMap,
  strategyId: FixStrategyId
): { results: FixResult[]; files: FileMap } {
  const working: FileMap = { ...files };
  const results: FixResult[] = [];
  for (const finding of findings) {
    const fix = applyFixVariant(finding, working, strategyId);
    results.push(fix);
    if (fix.applied) working[fix.filePath] = fix.fixedContent;
  }
  return { results, files: working };
}
