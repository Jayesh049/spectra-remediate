/**
 * What "every vulnerability" is measured against: the OWASP Top 10:2025 categories and the
 * MITRE CWE Top 25 (2025 edition, verified 2026-12-01 at
 * https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html).
 * Each target lists the weaknesses (CWE ids) that count towards it. A rule covers a target when
 * it reports one of those CWEs; which technologies it covers comes from the rule itself, so
 * nothing here is counted by hand.
 *
 * Some weaknesses cannot be found by reading code: memory-safety bugs do not occur in the languages
 * we scan, and whether a user may do something depends on who they are, which only the running
 * application knows. Those are listed with where they are handled instead, so the catalogue says so
 * rather than claiming them.
 */

export interface Target {
  list: 'OWASP Top 10:2025' | 'CWE Top 25 (2025)';
  code: string;
  name: string;
  /** Weaknesses that count towards this target. */
  cwes: readonly number[];
  /** Weaknesses here that reading code cannot decide, and what handles them. */
  elsewhere?: { cwes: readonly number[]; how: string };
  /** The target does not apply to the languages we scan at all, and why. */
  notApplicable?: string;
}

const ACCESS_ELSEWHERE = {
  cwes: [284, 285, 639, 862, 863],
  how: 'Who may do what is decided at run time: Phase 2 maps which routes reach which data, Phase 3 watches real requests.',
};

export const OWASP_TOP_10_2025: readonly Target[] = [
  {
    list: 'OWASP Top 10:2025',
    code: 'A01:2025',
    name: 'Broken Access Control',
    cwes: [22, 23, 35, 59, 200, 201, 284, 285, 346, 352, 359, 425, 601, 639, 732, 862, 863, 918, 1275],
    elsewhere: ACCESS_ELSEWHERE,
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A02:2025',
    name: 'Security Misconfiguration',
    cwes: [16, 209, 260, 489, 540, 548, 611, 614, 756, 776, 942, 1004, 1174],
    elsewhere: {
      cwes: [16, 260],
      how: 'Broader cloud/control-plane settings still sit outside line patterns; wave-4 infra rules cover Dockerfile, compose, K8s, Terraform, GHA, appsettings, web.config, nginx, and IIS snippets.',
    },
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A03:2025',
    name: 'Software Supply Chain Failures',
    cwes: [506, 829, 1104, 1357, 1395],
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A04:2025',
    name: 'Cryptographic Failures',
    cwes: [261, 295, 310, 319, 321, 326, 327, 328, 329, 330, 331, 338, 347, 760, 916, 1204],
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A05:2025',
    name: 'Injection',
    cwes: [74, 77, 78, 79, 88, 89, 90, 91, 94, 95, 113, 400, 470, 643, 917, 943, 1333, 1336, 1427],
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A06:2025',
    name: 'Insecure Design',
    cwes: [256, 269, 434, 501, 522, 840, 841, 922, 1021],
    elsewhere: { cwes: [269, 840, 841], how: 'Business rules and privilege design are not visible in any one line; they are a design review.' },
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A07:2025',
    name: 'Authentication Failures',
    cwes: [259, 287, 288, 290, 306, 307, 347, 384, 521, 613, 620, 640, 798, 1216],
    elsewhere: {
      cwes: [287, 288, 290, 306, 307, 384, 613, 620, 640],
      how: 'Login flows, lockout and session lifetime are behaviour: Phase 3 watches real sign-ins and sessions.',
    },
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A08:2025',
    name: 'Software or Data Integrity Failures',
    cwes: [345, 353, 426, 494, 502, 565, 784, 829, 830, 915, 1321],
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A09:2025',
    name: 'Logging and Alerting Failures',
    cwes: [117, 223, 532, 778],
    elsewhere: { cwes: [223, 778], how: 'Whether the right events are logged and alerted on is checked against the running system in Phase 3.' },
  },
  {
    list: 'OWASP Top 10:2025',
    code: 'A10:2025',
    name: 'Mishandling of Exceptional Conditions',
    cwes: [209, 248, 390, 391, 396, 636, 703, 754, 755],
  },
];

const MEMORY = 'A memory-safety bug: JavaScript, Python, Java, Kotlin, C#, PHP, Go and Ruby manage memory themselves.';

// Source: MITRE CWE Top 25 (2025), https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html (checked 2026-12-01).
export const CWE_TOP_25_2025: readonly Target[] = [
  { list: 'CWE Top 25 (2025)', code: 'CWE-79', name: 'Cross-site scripting', cwes: [79] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-89', name: 'SQL injection', cwes: [89] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-352', name: 'Cross-site request forgery', cwes: [352] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-862', name: 'Missing authorization', cwes: [862], elsewhere: { cwes: [862], how: ACCESS_ELSEWHERE.how } },
  { list: 'CWE Top 25 (2025)', code: 'CWE-787', name: 'Out-of-bounds write', cwes: [787], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-22', name: 'Path traversal', cwes: [22] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-416', name: 'Use after free', cwes: [416], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-125', name: 'Out-of-bounds read', cwes: [125], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-78', name: 'OS command injection', cwes: [78] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-94', name: 'Code injection', cwes: [94, 95] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-120', name: 'Classic buffer overflow', cwes: [120], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-434', name: 'Unrestricted file upload', cwes: [434] },
  {
    list: 'CWE Top 25 (2025)',
    code: 'CWE-476',
    name: 'NULL pointer dereference',
    cwes: [476],
    elsewhere: { cwes: [476], how: 'In these languages it is a crash (NullReferenceException, TypeError), found by tests rather than a security rule.' },
  },
  { list: 'CWE Top 25 (2025)', code: 'CWE-121', name: 'Stack-based buffer overflow', cwes: [121], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-502', name: 'Deserialization of untrusted data', cwes: [502] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-122', name: 'Heap-based buffer overflow', cwes: [122], notApplicable: MEMORY },
  { list: 'CWE Top 25 (2025)', code: 'CWE-863', name: 'Incorrect authorization', cwes: [863], elsewhere: { cwes: [863], how: ACCESS_ELSEWHERE.how } },
  {
    list: 'CWE Top 25 (2025)',
    code: 'CWE-20',
    name: 'Improper input validation',
    cwes: [20],
    elsewhere: { cwes: [20], how: 'Too general to report on its own: each injection rule reports the specific place missing validation leads to.' },
  },
  { list: 'CWE Top 25 (2025)', code: 'CWE-284', name: 'Improper access control', cwes: [284], elsewhere: { cwes: [284], how: ACCESS_ELSEWHERE.how } },
  { list: 'CWE Top 25 (2025)', code: 'CWE-200', name: 'Exposure of sensitive information', cwes: [200, 201, 209, 532] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-306', name: 'Missing authentication for critical function', cwes: [306], elsewhere: { cwes: [306], how: ACCESS_ELSEWHERE.how } },
  { list: 'CWE Top 25 (2025)', code: 'CWE-918', name: 'Server-side request forgery', cwes: [918] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-77', name: 'Command injection', cwes: [77, 78] },
  { list: 'CWE Top 25 (2025)', code: 'CWE-639', name: 'Authorization bypass through user-controlled key', cwes: [639], elsewhere: { cwes: [639], how: ACCESS_ELSEWHERE.how } },
  {
    list: 'CWE Top 25 (2025)',
    code: 'CWE-770',
    name: 'Allocation of resources without limits or throttling',
    cwes: [770],
    elsewhere: { cwes: [770], how: 'Rate limiting and quota throttling depend on runtime gateway policy; algorithmic ReDoS consumption is covered under CWE-1333/400 and uploads enforce byte/member limits.' },
  },
];

export const TARGETS: readonly Target[] = [...OWASP_TOP_10_2025, ...CWE_TOP_25_2025];

/** The coverage wave built so far. A gap in a technology whose wave has passed waits for wave 5. */
export const CURRENT_WAVE = 5;

/** The wave that closes the gaps left after every technology has had its own. */
export const GAPS_WAVE = 5;

/** When each technology's rules arrive (the coverage waves agreed on 28 Sep 2026). */
export const TECHNOLOGY_WAVE: Readonly<Record<string, number>> = {
  'JavaScript / TypeScript': 1,
  'C# / .NET': 1,
  SQL: 1,
  'Java / Kotlin': 2,
  Python: 2,
  PHP: 3,
  Go: 3,
  Ruby: 3,
  'Configuration and infrastructure': 4,
};
