/**
 * T-P8-DR lite — deterministic inventory hash for a diligence folder.
 * Does not claim room completeness or NDA process (founder/lawyer).
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type DataroomIndex = {
  dir: string;
  files: Array<{ rel: string; sha256: string; bytes: number }>;
  inventorySha256: string;
  note: string;
};

function walk(dir: string, base = dir): Array<{ abs: string; rel: string }> {
  if (!fs.existsSync(dir)) return [];
  const out: Array<{ abs: string; rel: string }> = [];
  for (const name of fs.readdirSync(dir).sort()) {
    if (name.startsWith('.')) continue;
    const abs = path.join(dir, name);
    const st = fs.statSync(abs);
    if (st.isDirectory()) out.push(...walk(abs, base));
    else if (st.isFile()) out.push({ abs, rel: path.relative(base, abs).replace(/\\/g, '/') });
  }
  return out;
}

export function buildDataroomIndex(dir: string): DataroomIndex {
  const files = walk(dir).map(({ abs, rel }) => {
    const buf = fs.readFileSync(abs);
    return {
      rel,
      sha256: createHash('sha256').update(buf).digest('hex'),
      bytes: buf.length,
    };
  });
  const canonical = files.map((f) => `${f.rel}:${f.sha256}:${f.bytes}`).join('\n');
  return {
    dir,
    files,
    inventorySha256: createHash('sha256').update(canonical).digest('hex'),
    note: 'Inventory hash only — gitleaks + NDA/completeness remain founder/lawyer gates.',
  };
}

/**
 * T-P8-BOOKS-STUB — keys-only finance books connectivity honesty.
 * Never returns amounts; never claims live books connected.
 */
export type BooksConnectivity = {
  status: 'not_connected' | 'env_present_probe_only';
  vendor: null;
  envPresent: boolean;
  note: string;
};

export function booksConnectivityStub(): BooksConnectivity {
  const envPresent = Boolean(
    process.env.AISE_PG_FINANCE_PASSWORD || process.env.SPECTRA_BOOKS_VENDOR,
  );
  return {
    status: envPresent ? 'env_present_probe_only' : 'not_connected',
    vendor: null,
    envPresent,
    note:
      'Isolation probes ≠ live finance books. Vendor/CSV books remain founder/partner until connected; no commercial figures here.',
  };
}

/**
 * T-P8-FIN-01 — finance identity fixture (keys-only).
 * Never puts amounts / MRR / ARR keys or values on JWT or `/platform/exit`.
 */
export type FinanceIdentityStub = {
  id: 'T-P8-FIN-01';
  status: 'planned';
  identityKeysPresent: boolean;
  partnerExitClaim: false;
  note: string;
};

export function financeIdentityStub(): FinanceIdentityStub {
  const identityKeysPresent = Boolean(
    process.env.AISE_PG_FINANCE_PASSWORD ||
      process.env.SPECTRA_BOOKS_VENDOR ||
      process.env.SPECTRA_FINANCE_IDENTITY,
  );
  return {
    id: 'T-P8-FIN-01',
    status: 'planned',
    identityKeysPresent,
    partnerExitClaim: false,
    note: 'Finance identity env probe only — no commercial figures; live books remain founder/finance.',
  };
}

/**
 * T-P8-DEAL-01 — pure deal-math helper for diligence worksheets (offline).
 * Returns ratios only when callers pass synthetic inputs; never reads production books.
 */
export type DealMathInput = {
  /** Synthetic diligence worksheet inputs — not live ledger. */
  pipelineCount: number;
  closedWonCount: number;
};

export type DealMathStub = {
  id: 'T-P8-DEAL-01';
  status: 'planned';
  winRate: number | null;
  partnerExitClaim: false;
  note: string;
};

export function dealMathStub(input?: DealMathInput | null): DealMathStub {
  if (!input || input.pipelineCount <= 0) {
    return {
      id: 'T-P8-DEAL-01',
      status: 'planned',
      winRate: null,
      partnerExitClaim: false,
      note: 'Deal math idle — pass synthetic worksheet counts only; never live CRM/books.',
    };
  }
  const winRate = Math.min(1, Math.max(0, input.closedWonCount / input.pipelineCount));
  return {
    id: 'T-P8-DEAL-01',
    status: 'planned',
    winRate,
    partnerExitClaim: false,
    note: 'Synthetic winRate only — Phase 8 Built via waiver; founder diligence / live CRM remain diligence-recommended.',
  };
}

/**
 * T-P8-CON-01 — expected diligence contract slots vs filenames on disk.
 * Presence ≠ counsel review / executed agreements.
 */
export const REQUIRED_CONTRACT_SLOTS = ['nda', 'msa', 'dpa', 'order-form', 'soc2'] as const;

export type ContractInventory = {
  id: 'T-P8-CON-01';
  required: readonly string[];
  present: string[];
  missing: string[];
  filesScanned: number;
  partnerExitClaim: false;
  note: string;
};

export function contractInventory(dir: string): ContractInventory {
  const files = walk(dir).map((f) => f.rel.toLowerCase());
  const present: string[] = [];
  const missing: string[] = [];
  for (const slot of REQUIRED_CONTRACT_SLOTS) {
    const hit = files.some((rel) => rel.includes(slot) || rel.includes(slot.replace('-', '_')));
    if (hit) present.push(slot);
    else missing.push(slot);
  }
  return {
    id: 'T-P8-CON-01',
    required: REQUIRED_CONTRACT_SLOTS,
    present,
    missing,
    filesScanned: files.length,
    partnerExitClaim: false,
    note: 'Filename slot inventory only — executed contracts / counsel review remain founder/legal.',
  };
}

/**
 * T-P8-CON-02 — compare two contract inventories (baseline vs current).
 * Diff only — never claims counsel clearance or executed agreements.
 */
export type ContractInventoryCompare = {
  id: 'T-P8-CON-02';
  added: string[];
  removed: string[];
  stillMissing: string[];
  partnerExitClaim: false;
  note: string;
};

export function compareContractInventories(
  baseline: ContractInventory,
  current: ContractInventory,
): ContractInventoryCompare {
  const basePresent = new Set(baseline.present);
  const curPresent = new Set(current.present);
  const added = current.present.filter((s) => !basePresent.has(s));
  const removed = baseline.present.filter((s) => !curPresent.has(s));
  return {
    id: 'T-P8-CON-02',
    added,
    removed,
    stillMissing: current.missing.slice(),
    partnerExitClaim: false,
    note: 'Inventory diff only — counsel / executed contracts remain founder/legal.',
  };
}

/** Expected diligence folder anchors for T-P8-DR-02 gap reporting (filenames/folders). */
export const DATAROOM_ANCHOR_SLOTS = [
  'readme',
  'phase-7',
  'phase-8',
  'founder',
  'contracts',
] as const;

/**
 * T-P8-DR-02 — gap reporter vs expected diligence anchors.
 * Missing slots ≠ NDA process or room completeness (founder/lawyer).
 */
export type DataroomGapReport = {
  id: 'T-P8-DR-02';
  present: string[];
  missing: string[];
  filesScanned: number;
  partnerExitClaim: false;
  note: string;
};

export function dataroomGapReport(dir: string): DataroomGapReport {
  const files = walk(dir).map((f) => f.rel.toLowerCase());
  const present: string[] = [];
  const missing: string[] = [];
  for (const slot of DATAROOM_ANCHOR_SLOTS) {
    const hit = files.some((rel) => rel.includes(slot));
    if (hit) present.push(slot);
    else missing.push(slot);
  }
  return {
    id: 'T-P8-DR-02',
    present,
    missing,
    filesScanned: files.length,
    partnerExitClaim: false,
    note: 'Anchor gap report only — NDA / completeness / buyer walk remain founder.',
  };
}

/**
 * T-P8-DR-03 — verify a prior inventory hash against current tree content.
 * Detects silent file edits; does not claim room completeness.
 */
export type DataroomVerify = {
  id: 'T-P8-DR-03';
  expectedSha256: string;
  actualSha256: string;
  match: boolean;
  partnerExitClaim: false;
  note: string;
};

export function verifyDataroomInventory(dir: string, expectedSha256: string): DataroomVerify {
  const actual = buildDataroomIndex(dir);
  const match = actual.inventorySha256 === expectedSha256;
  return {
    id: 'T-P8-DR-03',
    expectedSha256,
    actualSha256: actual.inventorySha256,
    match,
    partnerExitClaim: false,
    note: match
      ? 'Content hash matches prior inventory — completeness/NDA still founder.'
      : 'Content drift vs prior inventory — re-index before buyer walk; completeness still founder.',
  };
}

/**
 * T-P8-DR-04 — gitleaks invoke-or-skip honesty wrapper.
 * Never claims a clean secret scan when the binary is absent.
 */
export type GitleaksStub = {
  id: 'T-P8-DR-04';
  status: 'skipped_no_binary' | 'available';
  binary: string;
  partnerExitClaim: false;
  note: string;
};

export function gitleaksInvokeOrSkip(binary = 'gitleaks'): GitleaksStub {
  const probe = spawnSync(binary, ['version'], { encoding: 'utf8' });
  const available = probe.status === 0;
  return {
    id: 'T-P8-DR-04',
    status: available ? 'available' : 'skipped_no_binary',
    binary,
    partnerExitClaim: false,
    note: available
      ? 'gitleaks binary present — run a real scan in diligence; eng stub does not certify clean.'
      : 'gitleaks binary not on PATH — secret scan skipped; founder/ops must run before Built.',
  };
}

/** T-P8-MOCK-01 — outsider diligence scorecard stays planned until founder exercise. */
export type MockDiligenceScorecard = {
  id: 'mock-diligence';
  status: 'planned';
  checks: Array<{ id: string; status: 'planned' }>;
  /**
   * Eng mirror of Phase 6 game-day counters (not partner sign-off).
   * Founder/partner letters still required to flip status off planned.
   */
  gameDayMirror?: {
    source: 'eng-game-day-log';
    exercises: number;
    unapprovedApplies: number;
    rollbackRate: number | null;
    pass: boolean;
    note: string;
  };
};

export type GameDayMirrorInput = {
  exercises: number;
  unapprovedApplies: number;
  rollbackRate: number | null;
  pass: boolean;
};

export function mockDiligenceScorecard(gameDay?: GameDayMirrorInput | null): MockDiligenceScorecard {
  const base: MockDiligenceScorecard = {
    id: 'mock-diligence',
    status: 'planned',
    checks: [
      { id: 'isolation-probe', status: 'planned' },
      { id: 'dataroom-index', status: 'planned' },
      { id: 'outsider-walkthrough', status: 'planned' },
      { id: 'partner-game-day-signoff', status: 'planned' },
    ],
  };
  if (!gameDay) return base;
  return {
    ...base,
    gameDayMirror: {
      source: 'eng-game-day-log',
      exercises: gameDay.exercises,
      unapprovedApplies: gameDay.unapprovedApplies,
      rollbackRate: gameDay.rollbackRate,
      pass: gameDay.pass,
      note: 'Mirrored eng counters only — partner written game-day sign-off remains planned.',
    },
  };
}
