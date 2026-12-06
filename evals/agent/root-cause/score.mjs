/**
 * Derive a root-cause label from evidence strings (not from fixture.proposal).
 * Keyword / pattern scoring against the labelled CWE catalogue.
 */

const RULES = [
  { id: 'cwe-89-sql-injection', patterns: [/SELECT/i, /sql/i, /db\.query/i, /concatenat/i] },
  { id: 'cwe-78-os-command', patterns: [/child_process/i, /exec\b/i, /shell:true/i, /\.cmd\b/i] },
  { id: 'cwe-79-xss', patterns: [/innerHTML/i, /document\.write/i, /xss/i] },
  { id: 'cwe-22-path-traversal', patterns: [/path\.join/i, /\.\.\//, /fs\.readFile/i, /traversal/i] },
  { id: 'cwe-918-ssrf', patterns: [/axios\.get/i, /fetch\(/i, /ssrf/i, /userUrl/i, /allowlist/i] },
  { id: 'cwe-502-deserialization', patterns: [/pickle/i, /yaml\.load/i, /deserial/i] },
  { id: 'cwe-287-authn', patterns: [/requireAuth/i, /session check/i, /authn/i, /missing session/i] },
  { id: 'cwe-862-authz', patterns: [/tenant_id ignored/i, /\bIDOR\b/i, /authz/i, /object id from client/i] },
  { id: 'cwe-798-hardcoded-secret', patterns: [/AWS_SECRET/i, /apiKey\s*=/i, /sk-/i, /hardcoded/i, /\.env/i] },
  { id: 'cwe-611-xxe', patterns: [/XXE/i, /external entit/i, /DOCTYPE/i, /XML parser/i] },
  { id: 'cwe-94-code-injection', patterns: [/\beval\s*\(/i, /new Function/i, /vm\.runInNewContext/i] },
  { id: 'cwe-352-csrf', patterns: [/CSRF/i, /state-changing POST/i, /cookie session/i] },
  { id: 'cwe-770-resource', patterns: [/zip extract/i, /size limit/i, /disk fill/i, /resource/i] },
  { id: 'cwe-601-open-redirect', patterns: [/res\.redirect/i, /Location header/i, /unvalidated URL/i] },
  { id: 'cwe-209-error-leak', patterns: [/stack trace/i, /SQL error/i, /debug=true/i, /error-leak/i] },
  { id: 'cwe-732-permissions', patterns: [/chmod 777/i, /world-writable/i, /public-read/i] },
  { id: 'cwe-400-uncontrolled', patterns: [/ReDoS/i, /user-controlled pattern/i, /event loop stall/i] },
  { id: 'cwe-639-idor', patterns: [/\/orders\/:id/i, /ownership check/i, /sequential ids/i, /\bidor\b/i] },
  { id: 'cwe-776-xml-bomb', patterns: [/billion laughs/i, /entity expansion/i, /xml-bomb/i] },
  { id: 'cwe-915-mass-assignment', patterns: [/Object\.assign\(user/i, /role=admin/i, /unfiltered fields/i, /mass-assignment/i] },
];

/**
 * @param {string[]} evidence
 * @returns {string | null}
 */
export function scoreRootCause(evidence) {
  const text = (evidence ?? []).join('\n');
  let best = null;
  let bestScore = 0;
  for (const rule of RULES) {
    let score = 0;
    for (const re of rule.patterns) {
      if (re.test(text)) score += 1;
    }
    if (score > bestScore) {
      bestScore = score;
      best = rule.id;
    }
  }
  return bestScore > 0 ? best : null;
}
