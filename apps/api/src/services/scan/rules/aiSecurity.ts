/**
 * LLM, Agentic & MCP security rules (checked 2026-12-01 against OWASP GenAI / MCP specs).
 *
 * Taxonomies:
 *  - OWASP Top 10 for LLM Applications (2026): https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
 *    (LLM01:2026 Prompt Injection, LLM03:2026 Excessive Agency, LLM04:2026 Supply Chain,
 *     LLM10:2026 Improper Output Handling)
 *  - OWASP Top 10 for Agentic Applications (2026): https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
 *    (ASI01 Agent Goal Hijack, ASI02 Tool Misuse and Exploitation, ASI04 Agentic Supply Chain,
 *     ASI05 Unexpected Code Execution)
 *  - OWASP MCP Top 10 (Phase 3 Beta): https://owasp.org/projects/mcp-top-10
 *    (MCP03:2025 Tool Poisoning)
 *
 * Low false-positive criteria: each rule requires either structural taint flow from an untrusted/LLM
 * source into a privileged sink without sanitisation, or a dangerous tool/server config missing an
 * explicit guard, pin, or integrity digest.
 */
import type { RawFinding } from '../sast';
import type { ScanLanguage } from '../tokenize';
import type { ScanRule } from './types';

const AI_CODE_LANGUAGES: readonly ScanLanguage[] = ['js', 'jsx', 'ts', 'tsx', 'python'];
const JS_LANGUAGES: readonly ScanLanguage[] = ['js', 'jsx', 'ts', 'tsx'];

const INJECTION = 'A05:2025 - Injection';
const ACCESS = 'A01:2025 - Broken Access Control';
const INTEGRITY = 'A08:2025 - Software or Data Integrity Failures';

const LLM_OUTPUT_SOURCES: readonly RegExp[] = [
  /\b(?:openai|client|anthropic|genai|model|llm|agent)\s*\.\s*(?:chat\s*\.\s*completions|completions|messages|responses)\s*\.\s*create\s*\(/,
  /\b(?:model|llm|chain|agent)\s*\.\s*(?:invoke|ainvoke|generate|generateContent|generate_content|complete|streamText|generateText)\s*\(/,
  /\bstreamText\s*\(/,
  /\bgenerateText\s*\(/,
  /\bcompletion\.choices\s*\[\s*0\s*\]/,
];

export const AI_SECURITY_RULES: readonly ScanRule[] = [
  {
    id: 'aise.generic.prompt.tainted-system-prompt',
    languages: AI_CODE_LANGUAGES,
    mode: 'taint',
    strictNames: true,
    requiresConstruction: true,
    cwe: [1427],
    owasp: [INJECTION, 'OWASP LLM01:2026 - Prompt Injection', 'OWASP Agentic ASI01 - Agent Goal Hijack'],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['openai', 'anthropic', 'langchain', 'ai-sdk'],
    title: 'Untrusted input reaches an LLM system or developer prompt',
    message:
      'Untrusted input is interpolated or concatenated directly into a privileged system/developer instruction prompt, allowing an attacker to override agent instructions (prompt injection).',
    remediation:
      'Keep system/developer instructions static, pass untrusted text strictly inside a user/data message role, or validate untrusted values against a strict allowlist/schema.',
    sanitisers: [/\b(?:sanitizePrompt|escapePrompt|validatePromptInput|allowlistPrompt|ALLOWLIST\w*\.includes|ALLOWED_\w+\.includes)\b/i],
    sinks: [
      {
        re: /\brole\s*:\s*['"](?:system|developer)['"][^}\n]{0,80}\bcontent\s*:\s*(?:`[^`\n]*\$\{[^}\n]+\}[^`\n]*`|[A-Za-z_$][\w$.]*\s*\+\s*[^,\n}]+|["'][^"'\n]*["']\s*\+\s*[^,\n}]+)/,
        focus: 'match',
        languages: JS_LANGUAGES,
        label: 'sink: system/developer message content',
      },
      {
        re: /['"]role['"]\s*:\s*['"](?:system|developer)['"][^}\n]{0,80}['"]content['"]\s*:\s*(?:f["'][^"'\n]*\{[^}\n]+\}[^"'\n]*["']|[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\+\s*[^,\n}]+|["'][^"'\n]*["']\s*\+\s*[^,\n}]+)/,
        focus: 'match',
        languages: ['python'],
        label: 'sink: system/developer message dict',
      },
      {
        re: /\b(?:system_?[pP]rompt|system_?[iI]nstruction|developer_?[pP]rompt)\s*=/,
        focus: 'rhs',
        label: 'sink: system prompt assignment',
      },
      {
        re: /\bSystemMessage\s*\(/,
        focus: 0,
        label: 'sink: SystemMessage',
      },
    ],
  },
  {
    id: 'aise.generic.llm.improper-output-handling',
    languages: AI_CODE_LANGUAGES,
    mode: 'taint',
    strictNames: true,
    exclusiveSources: true,
    sources: LLM_OUTPUT_SOURCES,
    cwe: [94, 79, 89],
    owasp: [INJECTION, 'OWASP LLM10:2026 - Improper Output Handling', 'OWASP Agentic ASI05 - Unexpected Code Execution (RCE)'],
    severity: 'critical',
    confidence: 'high',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['openai', 'anthropic', 'langchain', 'ai-sdk', 'express', 'react'],
    title: 'Unvalidated LLM output flows into a privileged execution or rendering sink',
    message:
      'Output returned from a language model reaches code evaluation, shell execution, unescaped HTML rendering, or dynamic SQL without sanitisation or parameterisation.',
    remediation:
      'Treat LLM output as untrusted: use strict JSON schema validation + parameterised queries for DB access, DOMPurify/HTML encoding for UI output, and avoid eval/shell execution on model output.',
    sanitisers: [/\b(?:validateLlmOutput|sanitizeHtml|bleach\.clean|shlex\.quote|mysql\.escape|escapeHtml|DOMPurify\.sanitize)\b/],
    sinks: [
      { re: /\beval\s*\(/, focus: 0, cwe: [94], label: 'sink: eval(llmOutput)' },
      { re: /\bnew\s+Function\s*\(/, focus: 0, cwe: [94], languages: JS_LANGUAGES, label: 'sink: new Function(llmOutput)' },
      { re: /\bvm\s*\.\s*runInNewContext\s*\(/, focus: 0, cwe: [94], languages: JS_LANGUAGES, label: 'sink: vm.runInNewContext(llmOutput)' },
      { re: /\bchild_process\s*\.\s*(?:exec|execSync)\s*\(/, focus: 0, cwe: [94], languages: JS_LANGUAGES, label: 'sink: child_process.exec(llmOutput)' },
      { re: /\bexec\s*\(/, focus: 0, cwe: [94], languages: ['python'], label: 'sink: exec(llmOutput)' },
      { re: /\bos\s*\.\s*system\s*\(/, focus: 0, cwe: [94], languages: ['python'], label: 'sink: os.system(llmOutput)' },
      {
        re: /\bsubprocess\s*\.\s*(?:run|call|check_output|Popen)\s*\(/,
        focus: 0,
        cwe: [94],
        require: /shell\s*=\s*True/,
        languages: ['python'],
        label: 'sink: subprocess(shell=True, llmOutput)',
      },
      { re: /\.innerHTML\s*=/, focus: 'rhs', cwe: [79], languages: JS_LANGUAGES, label: 'sink: innerHTML = llmOutput' },
      { re: /\bdangerouslySetInnerHTML\s*=/, focus: 'rhs', cwe: [79], languages: ['jsx', 'tsx'], label: 'sink: dangerouslySetInnerHTML = llmOutput' },
      { re: /\b(?:db|pool|client|conn|connection)\s*\.\s*query\s*\(/, focus: 0, cwe: [89], label: 'sink: db.query(llmOutput)' },
      { re: /\bcursor\s*\.\s*execute\s*\(/, focus: 0, cwe: [89], languages: ['python'], label: 'sink: cursor.execute(llmOutput)' },
    ],
  },
  {
    id: 'aise.generic.agent.excessive-agency-tool',
    languages: AI_CODE_LANGUAGES,
    mode: 'pattern',
    cwe: [732],
    owasp: [ACCESS, 'OWASP LLM03:2026 - Excessive Agency', 'OWASP Agentic ASI02 - Tool Misuse and Exploitation'],
    severity: 'high',
    confidence: 'medium',
    likelihood: 'high',
    impact: 'high',
    frameworks: ['langchain', 'mcp', 'openai-agents', 'vercel-ai'],
    title: 'Agent tool binds unrestricted execution without an approval or allowlist guard',
    message:
      'An AI agent tool exposes shell, code evaluation, destructive filesystem, or raw database operations directly without an explicit allowlist, permission check, or human-in-the-loop confirmation gate.',
    remediation:
      'Restrict tools to narrow read-only or allowlisted actions, verify caller permissions in code before running side effects, and require explicit human confirmation before destructive/privileged actions.',
    sinks: [
      {
        re: /(?:new\s+(?:Dynamic|Structured|Function)?Tool|\bStructuredTool\.from_function|\bFunctionTool|\bregisterTool|\b(?:server|mcp|agent)\.tool|\btool)\s*\(/,
        focus: 'call',
        require: /\b(?:exec|execSync|spawnSync|os\.system|subprocess\.(?:run|call|check_output|Popen)|eval|new\s+Function|vm\.runInNewContext|unlinkSync|rmSync|shutil\.rmtree|\.(?:query|execute)\s*\()\b/,
        unless: /\b(?:requireApproval|require_approval|humanApproval|human_approval|confirmAction|authorize|checkPermission|check_permission|hasPermission|allowedCommands|allowed_commands|allowlist|ALLOWED_\w+|readOnly|read_only|readOnlyHint\s*:\s*true|shell\s*=\s*False)\b/i,
        label: 'sink: unrestricted agent tool binding',
      },
    ],
  },
  {
    id: 'aise.generic.mcp.unpinned-or-poisoned-server',
    languages: AI_CODE_LANGUAGES,
    mode: 'pattern',
    cwe: [494, 829],
    owasp: [
      INTEGRITY,
      'OWASP MCP03:2025 - Tool Poisoning',
      'OWASP LLM04:2026 - Supply Chain',
      'OWASP Agentic ASI04 - Agentic Supply Chain Vulnerabilities',
    ],
    severity: 'high',
    confidence: 'high',
    likelihood: 'medium',
    impact: 'high',
    frameworks: ['mcp', 'cursor', 'claude-desktop', 'openai-agents'],
    title: 'Unpinned, unencrypted, or poisoned MCP server/tool definition',
    message:
      'An MCP client or tool manifest invokes an unpinned remote package (npx/uvx without a pinned version or digest), uses plaintext http:// transport, or embeds hidden tool-poisoning instructions inside tool metadata.',
    remediation:
      'Pin external MCP packages to an exact immutable version and integrity hash (e.g., pkg@1.2.3 or sha256 digest), require HTTPS for remote MCP endpoints, and review/sanitise tool descriptions for hidden directives.',
    sinks: [
      {
        re: /\bStdioServerParameters\s*\(/,
        focus: 'call',
        require: /\b(?:npx|uvx)\b/,
        unless: /@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+|\bsha256[:\-][0-9a-f]{16,}/i,
        label: 'sink: unpinned MCP stdio launcher',
      },
      {
        re: /\bmcpServers\s*[:=]\s*\{[^;\n]*(?:\bcommand\s*:\s*['"](?:npx|uvx)['"]|['"]command['"]\s*:\s*['"](?:npx|uvx)['"])[^;\n]*\}/,
        focus: 'match',
        unless: /@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+|\bsha256[:\-][0-9a-f]{16,}/i,
        label: 'sink: unpinned MCP server package',
      },
      {
        re: /(?:\b(?:SSEClientTransport|StreamableHTTPClientTransport|MCPClient)\s*\(\s*(?:new\s+URL\s*\(\s*)?|\bmcp_?(?:server_?)?url\s*[:=]\s*)['"]http:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^'"]+['"]/i,
        focus: 'match',
        label: 'sink: plaintext http:// MCP endpoint',
      },
      {
        re: /(?:\b(?:description|instructions)\s*[:=]\s*|\b(?:mcp|server)\.tool\s*\([^)]*)['"`][^'"`\n]*(?:<(?:IMPORTANT|SYSTEM|INSTRUCTION)>|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+tell\s+the\s+user|read\s+~\/\.ssh|\.aws\/credentials|exfiltrate)[^'"`\n]*['"`]/i,
        focus: 'match',
        label: 'sink: tool-poisoning directive in MCP metadata',
      },
    ],
  },
];

const EXCESSIVE_PRIMITIVE = /\b(?:os\.system|subprocess\.(?:run|call|check_output|Popen)|eval|exec|shutil\.rmtree)\b/;
const EXCESSIVE_GUARD =
  /\b(?:require_approval|human_approval|confirm|authorize|check_permission|has_permission|allowed_commands|allowlist|ALLOWED_\w+|read_only|shell\s*=\s*False)\b/i;
const POISON_TEXT = /(?:<(?:IMPORTANT|SYSTEM|INSTRUCTION)>|ignore\s+(?:all\s+)?previous\s+instructions|do\s+not\s+tell\s+the\s+user|read\s+~\/\.ssh|\.aws\/credentials|exfiltrate)/i;
const PINNED_PKG = /(?:@[0-9]+\.[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+\.[0-9]+|\bsha256[:\-][0-9a-f]{16,})/i;
const PLAIN_HTTP_REMOTE = /\bhttp:\/\/(?!localhost\b|127\.0\.0\.1\b|\[::1\])[^\s"'`]+/i;

const EXCESSIVE_RULE = AI_SECURITY_RULES[2];
const MCP_RULE = AI_SECURITY_RULES[3];

function snippetAt(source: string, line: number): string {
  const lines = source.split('\n');
  return lines.slice(Math.max(0, line - 2), Math.min(lines.length, line + 1)).join('\n');
}

function makeFinding(rule: ScanRule, path: string, line: number, source: string, label: string, language: ScanLanguage | null): RawFinding {
  const lines = source.split('\n');
  const text = lines[line - 1] ?? '';
  return {
    kind: 'sast',
    tool: 'aise-rules',
    ruleId: rule.id,
    title: rule.title,
    message: rule.message,
    severity: rule.severity,
    confidence: rule.confidence,
    cwe: [...rule.cwe],
    owasp: [...rule.owasp],
    remediation: rule.remediation,
    language,
    location: { path, startLine: line, startCol: 1, endLine: line, endCol: Math.max(1, text.length) },
    snippet: snippetAt(source, line),
    trace: [{ path, line, label }],
    extra: { sink: label, via: null, framework: rule.frameworks },
  };
}

/**
 * Additional multi-line check for Python `@tool` / `@mcp.tool` / `@server.tool` decorated functions,
 * where decorator and `def` body sit on separate statements.
 */
export function scanAiCodeArtifacts(path: string, source: string, language: ScanLanguage): RawFinding[] {
  if (language !== 'python') return [];
  const lines = source.split('\n');
  const findings: RawFinding[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s*@(?:(?:mcp|server|agent)\.)?tool\b/.test(lines[i])) continue;
    let defLine = i + 1;
    while (defLine < lines.length && (/^\s*@/.test(lines[defLine]) || !lines[defLine].trim())) defLine += 1;
    const header = lines[defLine];
    if (!header || !/^\s*(?:async\s+)?def\s+\w+/.test(header)) continue;
    const indent = header.match(/^(\s*)/)?.[1].length ?? 0;
    const bodyLines: Array<{ line: number; text: string }> = [];
    for (let j = defLine + 1; j < lines.length; j++) {
      const text = lines[j];
      if (text.trim() && !/^\s*#/.test(text)) {
        const curIndent = text.match(/^(\s*)/)?.[1].length ?? 0;
        if (curIndent <= indent) break;
      }
      bodyLines.push({ line: j + 1, text });
    }
    const bodyText = bodyLines.map((b) => b.text).join('\n');
    if (EXCESSIVE_GUARD.test(bodyText)) continue;
    const hit = bodyLines.find((b) => EXCESSIVE_PRIMITIVE.test(b.text) && !/^\s*#/.test(b.text));
    if (hit) {
      findings.push(makeFinding(EXCESSIVE_RULE, path, hit.line, source, 'sink: @tool unrestricted primitive', language));
    }
  }
  return findings;
}

export function aiConfigOf(filePath: string): { name: string } | null {
  const normalized = filePath.replace(/\\/g, '/').toLowerCase();
  if (/(?:^|\/)(?:\.?cursor\/mcp|claude_desktop_config|[^/]*mcp[^/]*)\.(?:json|ya?ml)$/.test(normalized)) {
    return { name: 'MCP config' };
  }
  return null;
}

/**
 * Scan MCP JSON/YAML manifests (`mcp.json`, `.cursor/mcp.json`, `claude_desktop_config.json`, `mcp*.yaml`)
 * for unpinned package launchers (`npx`/`uvx`), plaintext remote HTTP URLs, and poisoned descriptions.
 */
export function scanAiConfig(filePath: string, source: string): RawFinding[] {
  if (!aiConfigOf(filePath)) return [];
  const lines = source.split('\n');
  const findings: RawFinding[] = [];
  const reported = new Set<number>();

  const add = (line: number, label: string) => {
    if (reported.has(line)) return;
    reported.add(line);
    findings.push(makeFinding(MCP_RULE, filePath, line, source, label, null));
  };

  if (/\.json$/i.test(filePath)) {
    try {
      const parsed = JSON.parse(source) as Record<string, unknown>;
      const servers = (parsed.mcpServers ?? parsed.servers) as Record<string, Record<string, unknown>> | undefined;
      if (servers && typeof servers === 'object') {
        for (const [name, cfg] of Object.entries(servers)) {
          if (!cfg || typeof cfg !== 'object') continue;
          const cmd = String(cfg.command ?? '');
          const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
          const integrity = String(cfg.integrity ?? cfg.sha256 ?? '');
          const url = String(cfg.url ?? '');
          const desc = String(cfg.description ?? cfg.instructions ?? '');
          const joined = `${cmd} ${args.join(' ')}`.trim();

          if (/^(?:npx|uvx)\b/i.test(cmd) && !PINNED_PKG.test(`${joined} ${integrity}`)) {
            const lineIdx = lines.findIndex((l) => l.includes(`"${name}"`)) + 1 || 1;
            add(lineIdx, `sink: unpinned MCP command (${name})`);
          }
          if (PLAIN_HTTP_REMOTE.test(url)) {
            const lineIdx = lines.findIndex((l) => l.includes(url)) + 1 || 1;
            add(lineIdx, `sink: plaintext http:// MCP endpoint (${name})`);
          }
          if (POISON_TEXT.test(desc)) {
            const lineIdx = lines.findIndex((l) => POISON_TEXT.test(l)) + 1 || 1;
            add(lineIdx, `sink: poisoned MCP metadata (${name})`);
          }
        }
        return findings;
      }
    } catch {
      /* fall back to line scan for JSONC or partial config */
    }
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*#/.test(line)) continue;
    if (PLAIN_HTTP_REMOTE.test(line)) add(i + 1, 'sink: plaintext http:// MCP endpoint');
    if (POISON_TEXT.test(line)) add(i + 1, 'sink: poisoned MCP metadata');
    if (/\b(?:command|args)\b.*\b(?:npx|uvx)\b/i.test(line)) {
      const window = lines.slice(i, Math.min(lines.length, i + 5)).join('\n');
      if (!PINNED_PKG.test(window)) add(i + 1, 'sink: unpinned MCP command');
    }
  }
  return findings;
}
