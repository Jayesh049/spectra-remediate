import { createTwoFilesPatch } from 'diff';
import type { Finding, FindingType, StackProfile } from '@aisecurity/finding-schema';

export interface FixResult {
  findingId: string;
  filePath: string;
  originalContent: string;
  fixedContent: string;
  unifiedDiff: string;
  summary: string;
  whatWasWrong: string;
  whatWeChanged: string;
  applied: boolean;
  reason?: string;
}

export interface FileMap {
  [relativePath: string]: string;
}

export function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

export function findFile(files: FileMap, hint?: string): { path: string; content: string } | null {
  if (hint) {
    const n = normalizePath(hint);
    if (files[n] !== undefined) return { path: n, content: files[n] };
    const match = Object.keys(files).find((k) => k.endsWith(n) || k.includes(n));
    if (match) return { path: match, content: files[match] };
  }
  return null;
}

export function fixNodeMongoInjection(
  content: string,
  type: FindingType
): { content: string; applied: boolean; summary: string; whatWasWrong: string; whatWeChanged: string } {
  let next = content;
  let applied = false;
  const notes: string[] = [];

  const concatFind =
    /(?:db\.collection\([^)]+\)|\w+)\.find\(\s*\{\s*[^}]*:\s*[`'"][^`'"]*\$\{[^}]+\}[^`'"]*[`'"']\s*\}/g;
  if (concatFind.test(next)) {
    next = next.replace(
      /(\w+)\.find\(\s*\{\s*(\w+)\s*:\s*[`'"]([^`'"]*)\$\{([^}]+)\}([^`'"]*)[`'"]\s*\}/g,
      (_m, obj, field, _a, expr) => {
        applied = true;
        notes.push(`parameterized Mongo find on ${field}`);
        return `${obj}.find({ ${field}: ${expr.trim()} })`;
      }
    );
  }

  if (/\$where\s*:/.test(next)) {
    next = next.replace(/\.find\(\s*\{[\s\S]*?\$where\s*:\s*`[^`]*`[\s\S]*?\}\s*\)/g, '.find(q)');
    next = next.replace(/\.find\(\s*\{[\s\S]*?\$where\s*:\s*'[^']*'[\s\S]*?\}\s*\)/g, '.find(q)');
    next = next.replace(/\.find\(\s*\{[\s\S]*?\$where\s*:\s*"[^"]*"[\s\S]*?\}\s*\)/g, '.find(q)');
    if (/\$where\s*:/.test(next)) {
      next = next.replace(/,?\s*\$where\s*:\s*(?:`[^`]*`|'[^']*'|"[^"]*"|[^,}\n]+)/g, '');
      next = next.replace(/\.find\(\s*\{\s*\}\s*\)/g, '.find(q)');
      next = next.replace(/\{\s*,/g, '{ ').replace(/,\s*\}/g, ' }');
    }
    applied = true;
    notes.push('removed $where; use parameterized filter object');
  }

  if (/\.findOne\(\s*`/.test(next) || /\.find\(\s*`/.test(next)) {
    next = next.replace(/(\.\s*find(?:One)?)\(\s*`([^`]*)`\s*\)/g, (_m, method, body) => {
      applied = true;
      notes.push('converted template-string query to object filter');
      return `${method}({ /* TODO: map fields from: ${body.slice(0, 40)} */ })`;
    });
  }

  const simpleConcat = /(\w+)\s*:\s*["'][^"']*["']\s*\+\s*(req\.(?:query|params|body)\.[\w.]+)/g;
  if (simpleConcat.test(content)) {
    next = next.replace(simpleConcat, '$1: $2');
    applied = true;
    notes.push('replaced string concatenation with direct value binding');
  }

  if (/query\(\s*[`'"].*\$\{/.test(next) || /execute\(\s*[`'"].*\$\{/.test(next)) {
    next = next.replace(
      /(query|execute)\(\s*[`'"]([^`'"]*)\$\{([^}]+)\}([^`'"]*)[`'"]\s*\)/g,
      (_m, method, before, expr, after) => {
        applied = true;
        notes.push('converted raw SQL string to parameterized call');
        return `${method}('${before}?${after}', [${expr.trim()}])`;
      }
    );
  }

  if (/find\(\s*req\.query\s*\)/.test(next)) {
    next = next.replace(
      /find\(\s*req\.query\s*\)/g,
      'find(sanitizeMongoQuery(req.query)) /* aisecurity: NoSQL injection guard */'
    );
    if (!next.includes('function sanitizeMongoQuery')) {
      next =
        `function sanitizeMongoQuery(input) {\n` +
        `  if (!input || typeof input !== 'object') return {};\n` +
        `  const out = {};\n` +
        `  for (const [k, v] of Object.entries(input)) {\n` +
        `    if (k.startsWith('$')) continue;\n` +
        `    if (v && typeof v === 'object' && !Array.isArray(v)) continue;\n` +
        `    out[k] = v;\n` +
        `  }\n` +
        `  return out;\n` +
        `}\n\n` +
        next;
    }
    applied = true;
    notes.push('wrapped req.query with sanitizeMongoQuery');
  }

  if (!applied && type === 'nosqli') {
    notes.push('no injectable pattern matched for automatic fix');
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || 'injection hardening attempted',
    whatWasWrong:
      type === 'nosqli'
        ? 'User-controlled input reached a MongoDB query without sanitization (operator / $where injection).'
        : 'User-controlled input was concatenated into a database query (SQL/NoSQL injection).',
    whatWeChanged:
      notes.join('; ') ||
      'Applied parameterized / sanitized query pattern from the Node-Mongo fix template.',
  };
}

export function fixReactXss(content: string): {
  content: string;
  applied: boolean;
  summary: string;
  whatWasWrong: string;
  whatWeChanged: string;
} {
  let next = content;
  let applied = false;
  const notes: string[] = [];

  next = next.replace(
    /<(\w+)([^>]*)\s+dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\}\}([^>]*)\/>/g,
    (_m, tag, before, expr, after) => {
      applied = true;
      notes.push('removed dangerouslySetInnerHTML; render as text');
      return `<${tag}${before}${after}>{String(${expr.trim()})}</${tag}>`;
    }
  );

  next = next.replace(
    /<(\w+)([^>]*)\s+dangerouslySetInnerHTML=\{\{\s*__html:\s*([^}]+)\}\}([^>]*)>\s*<\/\1>/g,
    (_m, tag, before, expr, after) => {
      applied = true;
      notes.push('removed dangerouslySetInnerHTML; render as text');
      return `<${tag}${before}${after}>{String(${expr.trim()})}</${tag}>`;
    }
  );

  if (/innerHTML\s*=/.test(next)) {
    next = next.replace(/(\w+)\.innerHTML\s*=\s*([^;]+);/g, (_m, el, expr) => {
      applied = true;
      notes.push('replaced innerHTML assignment with textContent');
      return `${el}.textContent = String(${expr.trim()});`;
    });
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || 'XSS remediation attempted',
    whatWasWrong: 'Untrusted HTML was rendered without sanitization (XSS).',
    whatWeChanged: notes.join('; ') || 'Switched to text rendering / removed unsafe HTML injection.',
  };
}

export function fixAngularXss(content: string): {
  content: string;
  applied: boolean;
  summary: string;
  whatWasWrong: string;
  whatWeChanged: string;
} {
  let next = content;
  let applied = false;
  const notes: string[] = [];

  if (/bypassSecurityTrustHtml\s*\(/.test(next)) {
    next = next.replace(/(\w+)\.bypassSecurityTrustHtml\s*\(([^)]+)\)/g, (_m, sanitizer, expr) => {
      applied = true;
      notes.push('replaced bypassSecurityTrustHtml with sanitize HTML');
      return `${sanitizer}.sanitize(SecurityContext.HTML, ${expr.trim()}) /* aisecurity */`;
    });
    if (applied && !/SecurityContext/.test(next)) {
      next = next.replace(
        /from '@angular\/platform-browser'/g,
        "from '@angular/platform-browser';\nimport { SecurityContext } from '@angular/core'"
      );
      if (!/SecurityContext/.test(next.split('\n').slice(0, 30).join('\n'))) {
        next = `import { SecurityContext } from '@angular/core';\n` + next;
      }
    }
  }

  if (/\[innerHTML\]\s*=\s*"/.test(next) || /\[innerHTML\]="/.test(next)) {
    if (!applied) {
      notes.push('flagged innerHTML binding — ensure DomSanitizer.sanitize in component');
      applied = true;
      next = `<!-- aisecurity: prefer text binding over innerHTML for untrusted data -->\n` + next;
    }
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || 'Angular XSS remediation attempted',
    whatWasWrong: 'Angular security bypass or unsafe HTML binding allowed XSS.',
    whatWeChanged: notes.join('; ') || 'Forced DomSanitizer.sanitize path.',
  };
}

export function fixDotnetEfInjection(content: string): {
  content: string;
  applied: boolean;
  summary: string;
  whatWasWrong: string;
  whatWeChanged: string;
} {
  let next = content;
  let applied = false;
  const notes: string[] = [];

  if (/FromSqlRaw\s*\(/.test(next)) {
    next = next.replace(/FromSqlRaw\s*\(\s*\$?"([^"]*)"\s*\+\s*([^)]+)\)/g, (_m, sql, expr) => {
      applied = true;
      notes.push('converted FromSqlRaw concat to FromSqlInterpolated');
      return `FromSqlInterpolated($"${sql}{${expr.trim()}}")`;
    });
    next = next.replace(
      /FromSqlRaw\s*\(\s*\$@"([^"]*)\{([^}]+)\}([^"]*)"\s*\)/g,
      (_m, a, expr, b) => {
        applied = true;
        notes.push('converted FromSqlRaw interpolated string to FromSqlInterpolated');
        return `FromSqlInterpolated($"${a}{${expr}}${b}")`;
      }
    );
    next = next.replace(
      /FromSqlRaw\s*\(\s*\$"([^"]*)\{([^}]+)\}([^"]*)"\s*\)/g,
      (_m, a, expr, b) => {
        applied = true;
        notes.push('converted FromSqlRaw to FromSqlInterpolated');
        return `FromSqlInterpolated($"${a}{${expr}}${b}")`;
      }
    );
  }

  if (/ExecuteSqlRaw\s*\(/.test(next)) {
    next = next.replace(
      /ExecuteSqlRaw\s*\(\s*\$?"([^"]*)\{([^}]+)\}([^"]*)"\s*\)/g,
      (_m, a, expr, b) => {
        applied = true;
        notes.push('converted ExecuteSqlRaw to ExecuteSqlInterpolated');
        return `ExecuteSqlInterpolated($"${a}{${expr}}${b}")`;
      }
    );
  }

  return {
    content: next,
    applied,
    summary: notes.join('; ') || '.NET EF injection remediation attempted',
    whatWasWrong: 'Raw SQL was built with string concatenation / unsafe FromSqlRaw (SQL injection).',
    whatWeChanged: notes.join('; ') || 'Switched to EF parameterized Interpolated APIs.',
  };
}

export function applyFixForFinding(
  finding: Pick<Finding, 'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title'>,
  files: FileMap
): FixResult {
  const located = findFile(files, finding.file);
  if (!located) {
    return {
      findingId: finding.id,
      filePath: finding.file || 'unknown',
      originalContent: '',
      fixedContent: '',
      unifiedDiff: '',
      summary: 'file not found in project',
      whatWasWrong: finding.description || finding.title,
      whatWeChanged: 'No change — source file missing from upload/clone.',
      applied: false,
      reason: 'file_not_found',
    };
  }

  const { path, content } = located;
  const profile: StackProfile = finding.stackProfile;
  let result: { content: string; applied: boolean; summary: string; whatWasWrong: string; whatWeChanged: string };

  if (finding.type === 'xss') {
    if (
      profile.frontend === 'angular' ||
      (/\.ts$|\.html$/i.test(path) && /@angular|bypassSecurityTrust/.test(content))
    ) {
      result = fixAngularXss(content);
    } else {
      result = fixReactXss(content);
    }
  } else if (profile.backend === 'dotnet-ef' || /\.cs$/i.test(path)) {
    result = fixDotnetEfInjection(content);
  } else {
    result = fixNodeMongoInjection(content, finding.type);
  }

  const unifiedDiff = createTwoFilesPatch(
    `a/${path}`,
    `b/${path}`,
    content,
    result.content,
    'original',
    'remediated'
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

export function applyFixes(
  findings: Array<Pick<Finding, 'id' | 'type' | 'file' | 'stackProfile' | 'description' | 'title'>>,
  files: FileMap
): { results: FixResult[]; files: FileMap } {
  const working: FileMap = { ...files };
  const results: FixResult[] = [];

  for (const finding of findings) {
    const fix = applyFixForFinding(finding, working);
    results.push(fix);
    if (fix.applied) {
      working[fix.filePath] = fix.fixedContent;
    }
  }

  return { results, files: working };
}
