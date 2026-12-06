/**
 * Honest phase exit-gate inventory for consoles and eval:phase-gates.
 * status stays preview/built — never flip built while partnerBlockers remain.
 */

import fs from 'node:fs';
import path from 'node:path';

export type PhaseGateStatus = 'built' | 'preview' | 'planned';

export type WorksheetSlotCounts = {
  reviewed: number;
  pending: number;
  total: number;
};

export type WorksheetTemplateCounts = {
  worksheetsPresent: boolean;
  readyToImport: number;
  incompleteTemplates: number;
};

export type Phase2WorksheetProgress = {
  blind: WorksheetSlotCounts & WorksheetTemplateCounts;
  dualReach: WorksheetSlotCounts & WorksheetTemplateCounts;
  progressCmds: string[];
  smokeImportCmds: string[];
  /** Partner-facing checklists written by progress CLIs (after npm run eval:*:progress). */
  progressMdPaths: string[];
  note: string;
};

export type Phase3PartnerSoakProgress = {
  filePresent: boolean;
  complete: boolean;
  exitClaim: boolean;
  missing: string[];
  cmds: string[];
  templatePath: string;
  measurementsPath: string;
  /** Partner-facing checklist written by eval:pulse-soak:partner. */
  missingMdPath: string;
  note: string;
};

export type Phase4PartnerCompressionProgress = {
  filePresent: boolean;
  complete: boolean;
  exitClaim: boolean;
  missing: string[];
  alerts: number | null;
  incidents: number | null;
  ratio: number | null;
  threshold: number;
  letterAttached: boolean;
  partnerNamePresent: boolean;
  cmds: string[];
  templatePath: string;
  measurementsPath: string;
  note: string;
};

export type Phase5PartnerAdoptionProgress = {
  filePresent: boolean;
  complete: boolean;
  exitClaim: boolean;
  missing: string[];
  cmds: string[];
  templatePath: string;
  measurementsPath: string;
  /** Partner-facing checklist written by eval:agent-adoption:partner. */
  missingMdPath: string;
  note: string;
};

export type Phase2PartnerCloseoutProgress = {
  filePresent: boolean;
  complete: boolean;
  exitClaim: boolean;
  missing: string[];
  cmds: string[];
  templatePath: string;
  measurementsPath: string;
  /** Partner-facing checklist written by eval:phase2-closeout:partner. */
  missingMdPath: string;
  note: string;
};

export type PhaseGateRow = {
  id: number;
  name: string;
  status: PhaseGateStatus;
  engProved: string[];
  partnerBlockers: string[];
  engCommands: string[];
  /** Relative repo path for partner/founder handoff packet (phases 2–8). */
  partnerHandoff?: string;
  /** First-message chat starter for the completion program (phases 2–8). */
  chatStarter?: string;
  /** Partner evidence template path (phases 2–8). */
  partnerEvidence?: string;
  /** Single next partner/founder action toward Built (never eng-invented evidence). */
  nextPartnerAction?: string;
  /** Live Phase 2 worksheet fill counts (read-only; never invents judgments). */
  worksheetProgress?: Phase2WorksheetProgress;
  /** Live Phase 2 customers+OCI fill (read-only; never invents commercial/ops evidence). */
  partnerCloseoutProgress?: Phase2PartnerCloseoutProgress;
  /** Live Phase 3 partner soak fill (read-only; never invents soak numbers). */
  partnerSoakProgress?: Phase3PartnerSoakProgress;
  /** Live Phase 4 partner-measurements fill (read-only; never invents counts). */
  partnerCompressionProgress?: Phase4PartnerCompressionProgress;
  /** Live Phase 5 partner adoption fill (read-only; never invents MCP/weekly use). */
  partnerAdoptionProgress?: Phase5PartnerAdoptionProgress;
};

function repoRoot(): string {
  return path.resolve(__dirname, '../../../../../');
}

function slotCountsFromFile(
  filePath: string,
  arrayKey: 'reviews' | 'pairs',
): WorksheetSlotCounts {
  const empty = { reviewed: 0, pending: 0, total: 0 };
  try {
    if (!fs.existsSync(filePath)) return empty;
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
    const rows = Array.isArray(raw[arrayKey]) ? (raw[arrayKey] as Array<{ status?: string }>) : [];
    const reviewed = rows.filter((r) => r.status === 'reviewed').length;
    const pending = rows.filter((r) => r.status === 'pending').length;
    return { reviewed, pending, total: rows.length };
  } catch {
    return empty;
  }
}

function judgmentOk(j: unknown): boolean {
  if (!j || typeof j !== 'object') return false;
  const o = j as { id?: unknown; mergeableWithoutChanges?: unknown };
  return typeof o.id === 'string' && o.id.trim().length > 0 && typeof o.mergeableWithoutChanges === 'boolean';
}

function dualLabelOk(j: unknown): boolean {
  if (!j || typeof j !== 'object') return false;
  const o = j as { id?: unknown; label?: unknown };
  return (
    typeof o.id === 'string' &&
    o.id.trim().length > 0 &&
    (o.label === 'reachable' || o.label === 'not_reachable' || o.label === 'unknown')
  );
}

function templateCounts(
  worksheetsRoot: string,
  knownSlots: Set<number>,
  kind: 'blind' | 'dual',
): WorksheetTemplateCounts {
  if (!fs.existsSync(worksheetsRoot)) {
    return { worksheetsPresent: false, readyToImport: 0, incompleteTemplates: 0 };
  }
  let ready = 0;
  let incomplete = 0;
  for (const dir of fs.readdirSync(worksheetsRoot).sort()) {
    const templatePath = path.join(worksheetsRoot, dir, 'judgment-template.json');
    if (!fs.existsSync(templatePath)) continue;
    let tpl: {
      slot?: unknown;
      reviewerA?: unknown;
      reviewerB?: unknown;
    };
    try {
      tpl = JSON.parse(fs.readFileSync(templatePath, 'utf8')) as typeof tpl;
    } catch {
      incomplete += 1;
      continue;
    }
    const slot = Number(tpl.slot);
    if (!knownSlots.has(slot)) {
      incomplete += 1;
      continue;
    }
    const aOk = kind === 'blind' ? judgmentOk(tpl.reviewerA) : dualLabelOk(tpl.reviewerA);
    const bOk = kind === 'blind' ? judgmentOk(tpl.reviewerB) : dualLabelOk(tpl.reviewerB);
    const aId =
      tpl.reviewerA && typeof tpl.reviewerA === 'object'
        ? String((tpl.reviewerA as { id?: unknown }).id ?? '').trim()
        : '';
    const bId =
      tpl.reviewerB && typeof tpl.reviewerB === 'object'
        ? String((tpl.reviewerB as { id?: unknown }).id ?? '').trim()
        : '';
    if (!aOk || !bOk || !aId || aId === bId) {
      incomplete += 1;
      continue;
    }
    ready += 1;
  }
  return { worksheetsPresent: true, readyToImport: ready, incompleteTemplates: incomplete };
}

function knownSlotsFromFile(filePath: string, arrayKey: 'reviews' | 'pairs'): Set<number> {
  try {
    if (!fs.existsSync(filePath)) return new Set();
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown>;
    const rows = Array.isArray(raw[arrayKey]) ? (raw[arrayKey] as Array<{ slot?: number }>) : [];
    return new Set(rows.map((r) => Number(r.slot)).filter((n) => Number.isFinite(n)));
  } catch {
    return new Set();
  }
}

/** Read-only partner fill snapshot for Phase 2 — never invents judgments. */
export function readPhase2WorksheetProgress(root = repoRoot()): Phase2WorksheetProgress {
  const blindReviewsPath = path.join(root, 'evals/blind-review/reviews.json');
  const dualPairsPath = path.join(root, 'evals/dual-reach/pairs.json');
  const blindSlots = slotCountsFromFile(blindReviewsPath, 'reviews');
  const dualSlots = slotCountsFromFile(dualPairsPath, 'pairs');
  const blindTemplates = templateCounts(
    process.env.SPECTRA_BLIND_WORKSHEETS
      ? path.resolve(process.env.SPECTRA_BLIND_WORKSHEETS)
      : path.join(root, 'evals/blind-review/out/worksheets'),
    knownSlotsFromFile(blindReviewsPath, 'reviews'),
    'blind',
  );
  const dualTemplates = templateCounts(
    process.env.SPECTRA_DUAL_WORKSHEETS
      ? path.resolve(process.env.SPECTRA_DUAL_WORKSHEETS)
      : path.join(root, 'evals/dual-reach/out/worksheets'),
    knownSlotsFromFile(dualPairsPath, 'pairs'),
    'dual',
  );
  return {
    blind: { ...blindSlots, ...blindTemplates },
    dualReach: { ...dualSlots, ...dualTemplates },
    progressCmds: ['npm run eval:blind:progress', 'npm run eval:dual-reach:progress'],
    smokeImportCmds: ['npm run eval:blind:smoke-import', 'npm run eval:dual-reach:smoke-import'],
    progressMdPaths: [
      'evals/blind-review/out/worksheets/PROGRESS.md',
      'evals/dual-reach/out/worksheets/PROGRESS.md',
    ],
    note:
      'Live counts from reviews/pairs + worksheet templates — does not invent judgments or flip Built.',
  };
}

/** Read-only Phase 3 partner soak fill snapshot — never invents soak numbers. */
export function readPhase3PartnerSoakProgress(root = repoRoot()): Phase3PartnerSoakProgress {
  const templatePath = 'evals/pulse-soak/partner-template.json';
  const measurementsPath = 'evals/pulse-soak/partner-measurements.json';
  const abs = path.join(root, measurementsPath);
  const base: Phase3PartnerSoakProgress = {
    filePresent: false,
    complete: false,
    exitClaim: false,
    missing: ['partner-measurements.json'],
    cmds: [
      'copy evals/pulse-soak/partner-template.json → partner-measurements.json',
      'npm run eval:pulse-soak:partner',
    ],
    templatePath,
    measurementsPath,
    missingMdPath: 'evals/pulse-soak/MISSING.md',
    note: 'No partner-measurements.json yet — does not invent soak/collector/FP evidence or flip Phase 3 Built.',
  };
  if (!fs.existsSync(abs)) return base;
  try {
    const data = JSON.parse(fs.readFileSync(abs, 'utf8')) as {
      thresholds?: {
        sustainedEps?: number;
        durationMin?: number;
        p99DetectionSec?: number;
        maxFpPerAppDay?: number;
      };
      environment?: Record<string, unknown>;
      collector?: Record<string, unknown>;
      soak?: Record<string, unknown>;
      fpDay?: { apps?: Array<Record<string, unknown>> };
      signOff?: Record<string, unknown>;
    };
    const thr = data.thresholds ?? {};
    const epsMin = typeof thr.sustainedEps === 'number' ? thr.sustainedEps : 5000;
    const durMin = typeof thr.durationMin === 'number' ? thr.durationMin : 10;
    const p99Max = typeof thr.p99DetectionSec === 'number' ? thr.p99DetectionSec : 60;
    const fpMax = typeof thr.maxFpPerAppDay === 'number' ? thr.maxFpPerAppDay : 1;
    const env = data.environment ?? {};
    const collector = data.collector ?? {};
    const soak = data.soak ?? {};
    const signOff = data.signOff ?? {};
    const missing: string[] = [];
    for (const [k, v] of Object.entries({
      'environment.dateUtc': env.dateUtc,
      'environment.partnerOrTenantId': env.partnerOrTenantId,
      'environment.clickhouseHost': env.clickhouseHost,
      'environment.collectorType': env.collectorType,
      'signOff.partner': signOff.partner,
      'signOff.dateUtc': signOff.dateUtc,
    })) {
      if (typeof v !== 'string' || !String(v).trim()) missing.push(k);
    }
    for (const [k, v] of Object.entries({
      'collector.ingestOk': collector.ingestOk,
      'collector.authRevoked401Ok': collector.authRevoked401Ok,
      'collector.privacyStripOk': collector.privacyStripOk,
      'collector.edgemapSampleOk': collector.edgemapSampleOk,
    })) {
      if (v !== true) missing.push(k);
    }
    for (const [k, v] of Object.entries({
      'soak.sustainedEps': soak.sustainedEps,
      'soak.durationMin': soak.durationMin,
      'soak.p99DetectionSec': soak.p99DetectionSec,
    })) {
      if (typeof v !== 'number' || !(v >= 0)) missing.push(k);
    }
    const apps = Array.isArray(data.fpDay?.apps) ? data.fpDay!.apps! : [];
    const filledApps = apps.filter(
      (a) =>
        a &&
        typeof a.app === 'string' &&
        String(a.app).trim() &&
        typeof a.fpPerAppDay === 'number' &&
        typeof a.daysObserved === 'number' &&
        (a.daysObserved as number) > 0,
    );
    if (filledApps.length < 1) missing.push('fpDay.apps[0]');
    const complete = missing.length === 0;
    const soakOk =
      complete &&
      (soak.sustainedEps as number) >= epsMin &&
      (soak.durationMin as number) >= durMin &&
      (soak.p99DetectionSec as number) <= p99Max;
    const fpOk =
      complete && filledApps.every((a) => (a.fpPerAppDay as number) <= fpMax);
    const exitClaim = complete && soakOk && fpOk;
    return {
      filePresent: true,
      complete,
      exitClaim,
      missing,
      cmds: ['npm run eval:pulse-soak:partner'],
      templatePath,
      measurementsPath,
      missingMdPath: 'evals/pulse-soak/MISSING.md',
      note: complete
        ? exitClaim
          ? 'Partner soak exitClaim true — Phase 3 badge still Preview until human scorecard flip.'
          : 'Measurements complete but soak/FP thresholds not met — exitClaim false.'
        : 'Partner soak measurements incomplete — does not invent soak numbers or flip Built.',
    };
  } catch {
    return {
      ...base,
      filePresent: true,
      missing: ['unreadable partner-measurements.json'],
      note: 'partner-measurements.json unreadable — fix JSON; does not invent soak numbers.',
    };
  }
}

/** Read-only Phase 2 customers+OCI closeout snapshot — never invents commercial/ops evidence. */
export function readPhase2PartnerCloseoutProgress(root = repoRoot()): Phase2PartnerCloseoutProgress {
  const templatePath = 'evals/phase2-closeout/partner-template.json';
  const measurementsPath = 'evals/phase2-closeout/partner-measurements.json';
  const abs = path.join(root, measurementsPath);
  const base: Phase2PartnerCloseoutProgress = {
    filePresent: false,
    complete: false,
    exitClaim: false,
    missing: ['partner-measurements.json'],
    cmds: [
      'copy evals/phase2-closeout/partner-template.json → partner-measurements.json',
      'npm run eval:phase2-closeout:partner',
    ],
    templatePath,
    measurementsPath,
    missingMdPath: 'evals/phase2-closeout/MISSING.md',
    note: 'No partner-measurements.json yet — does not invent customers/OCI or flip Phase 2 Built.',
  };
  if (!fs.existsSync(abs)) return base;
  try {
    const data = JSON.parse(fs.readFileSync(abs, 'utf8')) as {
      customers?: { payingCount?: unknown; tenants?: Array<Record<string, unknown>> };
      ociSoak?: Record<string, unknown>;
      signOff?: Record<string, unknown>;
    };
    const customers = data.customers ?? {};
    const oci = data.ociSoak ?? {};
    const signOff = data.signOff ?? {};
    const missing: string[] = [];
    const payingCount =
      typeof customers.payingCount === 'number' ? customers.payingCount : null;
    if (payingCount === null || payingCount < 3) missing.push('customers.payingCount>=3');
    const tenants = Array.isArray(customers.tenants) ? customers.tenants : [];
    const filledTenants = tenants.filter(
      (t) =>
        t &&
        typeof t.tenantIdOrName === 'string' &&
        String(t.tenantIdOrName).trim() &&
        typeof t.sinceUtc === 'string' &&
        String(t.sinceUtc).trim(),
    );
    if (filledTenants.length < 3) missing.push('customers.tenants[0..2]');
    if (oci.completed !== true) missing.push('ociSoak.completed');
    if (typeof oci.dateUtc !== 'string' || !String(oci.dateUtc).trim()) missing.push('ociSoak.dateUtc');
    if (oci.prepareOk !== true) missing.push('ociSoak.prepareOk');
    if (oci.verifyOk !== true) missing.push('ociSoak.verifyOk');
    if (typeof oci.artifactPath !== 'string' || !String(oci.artifactPath).trim()) {
      missing.push('ociSoak.artifactPath');
    }
    if (typeof signOff.partnerOrCommercial !== 'string' || !String(signOff.partnerOrCommercial).trim()) {
      missing.push('signOff.partnerOrCommercial');
    }
    if (typeof signOff.ops !== 'string' || !String(signOff.ops).trim()) missing.push('signOff.ops');
    if (typeof signOff.dateUtc !== 'string' || !String(signOff.dateUtc).trim()) {
      missing.push('signOff.dateUtc');
    }
    const complete = missing.length === 0;
    return {
      filePresent: true,
      complete,
      exitClaim: complete,
      missing,
      cmds: ['npm run eval:phase2-closeout:partner'],
      templatePath,
      measurementsPath,
      missingMdPath: 'evals/phase2-closeout/MISSING.md',
      note: complete
        ? 'Customers + OCI exitClaim true — still need blind/dual exitClaim + scorecard for Built.'
        : 'Phase 2 closeout incomplete — does not invent customers/OCI or flip Built.',
    };
  } catch {
    return {
      ...base,
      filePresent: true,
      missing: ['unreadable partner-measurements.json'],
      note: 'partner-measurements.json unreadable — fix JSON; does not invent customers/OCI.',
    };
  }
}

/** Read-only Phase 5 partner adoption fill snapshot — never invents MCP/weekly use. */
export function readPhase5PartnerAdoptionProgress(root = repoRoot()): Phase5PartnerAdoptionProgress {
  const templatePath = 'evals/agent-adoption/partner-template.json';
  const measurementsPath = 'evals/agent-adoption/partner-measurements.json';
  const abs = path.join(root, measurementsPath);
  const base: Phase5PartnerAdoptionProgress = {
    filePresent: false,
    complete: false,
    exitClaim: false,
    missing: ['partner-measurements.json'],
    cmds: [
      'copy evals/agent-adoption/partner-template.json → partner-measurements.json',
      'npm run eval:agent-adoption:partner',
    ],
    templatePath,
    measurementsPath,
    missingMdPath: 'evals/agent-adoption/MISSING.md',
    note: 'No partner-measurements.json yet — does not invent MCP/weekly adoption or flip Phase 5 Built.',
  };
  if (!fs.existsSync(abs)) return base;
  try {
    const data = JSON.parse(fs.readFileSync(abs, 'utf8')) as {
      mcp?: Record<string, unknown>;
      weeklyUse?: { weeks?: Array<Record<string, unknown>>; unpromptedWeeklyUse?: unknown };
      signOff?: Record<string, unknown>;
    };
    const mcp = data.mcp ?? {};
    const weekly = data.weeklyUse ?? {};
    const signOff = data.signOff ?? {};
    const missing: string[] = [];
    for (const [k, v] of Object.entries({
      'mcp.client': mcp.client,
      'mcp.firstLiveInvokeUtc': mcp.firstLiveInvokeUtc,
      'mcp.toolUsed': mcp.toolUsed,
      'signOff.partner': signOff.partner,
      'signOff.dateUtc': signOff.dateUtc,
    })) {
      if (typeof v !== 'string' || !String(v).trim()) missing.push(k);
    }
    if (mcp.tokenConfiguredNonDemo !== true) missing.push('mcp.tokenConfiguredNonDemo');
    if (mcp.successfulToolCall !== true) missing.push('mcp.successfulToolCall');
    if (weekly.unpromptedWeeklyUse !== true) missing.push('weeklyUse.unpromptedWeeklyUse');
    const weeks = Array.isArray(weekly.weeks) ? weekly.weeks : [];
    const filledWeeks = weeks.filter(
      (w) =>
        w &&
        typeof w.weekUtc === 'string' &&
        String(w.weekUtc).trim() &&
        typeof w.incidentsOrRuns === 'number' &&
        (w.incidentsOrRuns as number) >= 0,
    );
    if (filledWeeks.length < 1) missing.push('weeklyUse.weeks[0]');
    const complete = missing.length === 0;
    return {
      filePresent: true,
      complete,
      exitClaim: complete,
      missing,
      cmds: ['npm run eval:agent-adoption:partner'],
      templatePath,
      measurementsPath,
      missingMdPath: 'evals/agent-adoption/MISSING.md',
      note: complete
        ? 'Partner adoption exitClaim true — Phase 5 badge still Preview until human scorecard flip.'
        : 'Partner adoption measurements incomplete — does not invent MCP/weekly use or flip Built.',
    };
  } catch {
    return {
      ...base,
      filePresent: true,
      missing: ['unreadable partner-measurements.json'],
      note: 'partner-measurements.json unreadable — fix JSON; does not invent adoption.',
    };
  }
}

/** Read-only partner compression fill snapshot — never invents measurements. */
export function readPhase4PartnerCompressionProgress(
  root = repoRoot(),
): Phase4PartnerCompressionProgress {
  const templatePath = 'evals/compression/partner-template.json';
  const measurementsPath = 'evals/compression/partner-measurements.json';
  const abs = path.join(root, measurementsPath);
  const base = {
    filePresent: false,
    complete: false,
    exitClaim: false,
    missing: ['partner-measurements.json'] as string[],
    alerts: null as number | null,
    incidents: null as number | null,
    ratio: null as number | null,
    threshold: 10,
    letterAttached: false,
    partnerNamePresent: false,
    cmds: [
      'copy evals/compression/partner-template.json → partner-measurements.json',
      'npm run eval:compression:partner',
    ],
    templatePath,
    measurementsPath,
    note: 'No partner-measurements.json yet — does not invent counts or flip Phase 4 Built.',
  };
  if (!fs.existsSync(abs)) return base;
  try {
    const data = JSON.parse(fs.readFileSync(abs, 'utf8')) as {
      threshold?: number;
      measuredCounts?: { alerts?: unknown; incidents?: unknown };
      partner?: { name?: unknown };
      signOff?: { partner?: unknown; dateUtc?: unknown; letterAttached?: unknown };
    };
    const threshold = typeof data.threshold === 'number' ? data.threshold : 10;
    const alerts = typeof data.measuredCounts?.alerts === 'number' ? data.measuredCounts.alerts : null;
    const incidents =
      typeof data.measuredCounts?.incidents === 'number' ? data.measuredCounts.incidents : null;
    const partnerNamePresent =
      typeof data.partner?.name === 'string' && data.partner.name.trim().length > 0;
    const signOffPartner =
      typeof data.signOff?.partner === 'string' && data.signOff.partner.trim().length > 0;
    const signOffDate =
      typeof data.signOff?.dateUtc === 'string' && data.signOff.dateUtc.trim().length > 0;
    const letterAttached = data.signOff?.letterAttached === true;
    const missing: string[] = [];
    if (alerts === null || alerts <= 0) missing.push('measuredCounts.alerts');
    if (incidents === null || incidents <= 0) missing.push('measuredCounts.incidents');
    if (!partnerNamePresent) missing.push('partner.name');
    if (!signOffPartner) missing.push('signOff.partner');
    if (!signOffDate) missing.push('signOff.dateUtc');
    if (!letterAttached) missing.push('signOff.letterAttached');
    const complete = missing.length === 0;
    const ratio = complete && alerts && incidents ? alerts / incidents : null;
    const exitClaim = complete && ratio !== null && ratio >= threshold;
    return {
      filePresent: true,
      complete,
      exitClaim,
      missing,
      alerts,
      incidents,
      ratio,
      threshold,
      letterAttached,
      partnerNamePresent,
      cmds: ['npm run eval:compression:partner'],
      templatePath,
      measurementsPath,
      note: complete
        ? exitClaim
          ? 'Partner compression exitClaim true — still need time-saved letter on evidence pack for Built.'
          : `Measurements complete but ratio below ≥${threshold}:1 — exitClaim false.`
        : 'Partner measurements incomplete — does not invent counts or flip Phase 4 Built.',
    };
  } catch {
    return {
      ...base,
      filePresent: true,
      missing: ['invalid partner-measurements.json'],
      note: 'partner-measurements.json unreadable — fix JSON; does not invent counts.',
    };
  }
}

export const PHASE_GATE_ROWS: PhaseGateRow[] = [
  {
    id: 0,
    name: 'Foundations',
    status: 'built',
    engProved: ['AUD tip-anchor', 'tenancy RLS', 'audit chain'],
    partnerBlockers: [],
    engCommands: ['npm test', 'npm run test:tenancy'],
  },
  {
    id: 1,
    name: 'MVP scanner',
    status: 'built',
    engProved: ['Multi-language scan', 'PR comments on new findings'],
    partnerBlockers: [],
    engCommands: ['npm run test:scan', 'npm run e2e'],
  },
  {
    id: 2,
    name: 'Noise reduction',
    status: 'built',
    engProved: [
      'Risk v2 / feeds',
      'T-P2-SBX-01…06 FakeSandbox',
      'T-P2-INJ-01…50 + eval:injection',
      'twin / fix / REA-20',
      'eval:blind harness + 20 packets + progress/smoke-import',
      'eval:dual-reach packets + progress/smoke-import (no engExpected leak)',
      'OCI soak runbook stub',
      'eval:phase2-closeout:partner harness',
      'T-P2-PARTNER-STUB honesty',
      'Human waiver 2026-12-06 (blind/dual judgments + customers + OCI deferred)',
    ],
    partnerBlockers: [],
    engCommands: [
      'npm run eval:wp210',
      'npm run eval:blind:worksheets',
      'npm run eval:blind:progress',
      'npm run eval:blind:smoke-import',
      'npm run eval:blind:import',
      'npm run eval:blind',
      'npm run eval:dual-reach:worksheets',
      'npm run eval:dual-reach:progress',
      'npm run eval:dual-reach:smoke-import',
      'npm run eval:dual-reach:import',
      'npm run eval:dual-reach',
      'npm run eval:phase2-closeout:partner',
      'npm run test:phase2',
    ],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/02-noise-reduction.md',
    chatStarter: 'diligence/phase-plan/chat-starters/02-noise-reduction.md',
    partnerEvidence: 'diligence/ops/phase2-partner-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-06)',
  },
  {
    id: 3,
    name: 'EDGEMAP / runtime',
    status: 'built',
    engProved: [
      'EDGEMAP/DET/PULSE/PRV',
      'eval:discovery ≥90%',
      'eval:attacklab ≥90%',
      'eval:route-match ≥85%',
      'eval:fp-day labelled benign FP=0',
      'pulse-load L1/L2-local',
      'collector runbook contract',
      'ingest_limits 4MiB/32MiB gzip bounds',
      'ingest EPS soft cap (SPECTRA_INGEST_MAX_EPS)',
      'eval:pulse-soak:partner harness',
      'T-P3-PARTNER-STUB honesty',
      'Human waiver 2026-12-06 (live CH soak + collector + production FP deferred)',
    ],
    partnerBlockers: [],
    engCommands: [
      'npm run eval:discovery',
      'npm run eval:attacklab',
      'npm run eval:route-match',
      'npm run eval:fp-day',
      'npm run bench:pulse-load',
      'npm run eval:pulse-soak:partner',
    ],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/03-runtime.md',
    chatStarter: 'diligence/phase-plan/chat-starters/03-api-discovery.md',
    partnerEvidence: 'diligence/ops/phase3-partner-soak-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-06)',
  },
  {
    id: 4,
    name: 'CONSTELLATE',
    status: 'built',
    engProved: [
      '20 scenarios + lab:scenarios',
      'B³ CONST-01…08 + wrong-merge',
      'linked_by + attach/reopen + SQL walk',
      'bench:graph-walk L1/L2 + T-P4-GR-05 synthetic 10M',
      'eval:compression ≥10:1 synthetic floor',
      'T-P4-PARTNER-STUB honesty',
      'Human waiver 2026-12-05 (partner letter + partner compression deferred)',
    ],
    partnerBlockers: [],
    engCommands: [
      'npm run test:algorithms',
      'npm run lab:scenarios',
      'npm run bench:graph-walk',
      'npm run bench:graph-walk-10m',
      'npm run eval:compression',
      'npm run eval:compression:partner',
    ],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/04-constellate.md',
    chatStarter: 'diligence/phase-plan/chat-starters/04-entity-graph.md',
    partnerEvidence: 'diligence/ops/phase4-partner-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-05)',
  },
  {
    id: 5,
    name: 'AI agent',
    status: 'built',
    engProved: [
      'ToolRegistry + SEAL + MCP',
      'FakeWaf zero-unapproved',
      'eval:agent ASR0 / RC≥70% / median≤$0.50',
      'scripted investigate T-P5-LOOP-01…03',
      'BUD/PROV/TRUNC/EXP/DBL/QUERY',
      'eval:agent-adoption:partner harness',
      'T-P5-PARTNER-STUB honesty',
      'Human waiver 2026-12-06 (weekly partner use + live MCP deferred)',
    ],
    partnerBlockers: [],
    engCommands: [
      'npm run eval:agent',
      'npm run test:agent',
      'npm run test:mcp',
      'npm run eval:agent-adoption:partner',
    ],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/05-ai-security-agent.md',
    chatStarter: 'diligence/phase-plan/chat-starters/05-ai-security-agent.md',
    partnerEvidence: 'diligence/ops/phase5-partner-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-06)',
  },
  {
    id: 6,
    name: 'Approved response',
    status: 'built',
    engProved: [
      'SCH/SEC/PROT/KILL/PARITY',
      'T-P6-SEC-03b scrub',
      'game-day API (apply≠rollback)',
      'dry-run ledger stub + CSV/JSON export (partnerExitClaim:false)',
      'RATE maxActionsPerHour + page stub',
      'TRACE alertId→approval→providerRef',
      'COMP mid-apply compensateInReverseOrder',
      'EXP/DRIFT sweep + ttlSeconds→FakeWaf plan',
      'T-P6-PARTNER-STUB honesty',
      'Human waiver 2026-12-05 (partner dry-run + staging game-day deferred)',
    ],
    partnerBlockers: [],
    engCommands: ['npm run test:response'],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/06-response.md',
    chatStarter: 'diligence/phase-plan/chat-starters/06-approved-response.md',
    partnerEvidence: 'diligence/ops/phase6-partner-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-05)',
  },
  {
    id: 7,
    name: 'Enterprise',
    status: 'built',
    engProved: [
      'SES/SCIM/SSO-mock/RES/RUN/RBAC/AUD',
      'T-P7-SSO-01…15 (OIDC_*≠liveRp; LIVE_RP + code exchange; fixture CI)',
      'roleBindings list GET + console table',
      'RUN-05 poll queueStatus stub_empty',
      'AUD requireLatest tip_mismatch opt-in',
      'OIDC + WORM runbooks + phase7 evidence pack',
      'T-P7-WORM-STUB schedule honesty (never durable)',
      'T-P7-PARTNER-STUB honesty',
      'diligence/phase-7 drop + liveOidcRp scaffolding',
      'Human waiver 2026-12-05 (partner/founder/ops evidence deferred)',
    ],
    partnerBlockers: [],
    engCommands: ['npm run test:enterprise'],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/07-enterprise.md',
    chatStarter: 'diligence/phase-plan/chat-starters/07-enterprise.md',
    partnerEvidence: 'diligence/ops/phase7-partner-evidence.md',
    nextPartnerAction: 'Diligence follow-ups only — do not reopen Built badge (waiver 2026-12-05)',
  },
  {
    id: 8,
    name: 'Exit readiness',
    status: 'built',
    engProved: [
      'ISO/MET/CHK',
      'T-P8-DIL-01 CLI',
      'DR-01…04 inventory / gaps / verify / gitleaks stub',
      'gameDayMirror on mockDiligence (stays planned)',
      'booksConnectivity keys-only stub (never live OK)',
      'T-P8-FIN-01 identity keys-only (no MRR/amounts)',
      'T-P8-DEAL-01 synthetic deal math (planned)',
      'T-P8-KEY-01 bus-factor score (diligence-only)',
      'T-P8-LIC SPDX policy self-test',
      'T-P8-IP-01…03 author / alias / bot-AI inventory',
      'T-P8-CON-01/02 contract slot inventory + diff',
      'T-P8-PARTNER-STUB honesty',
      'Human waiver 2026-12-05 (founder/partner diligence evidence deferred)',
    ],
    partnerBlockers: [],
    engCommands: ['npm run test:exit', 'npm run exit:probe -w @aisecurity/api'],
    partnerHandoff: 'diligence/phase-plan/partner-handoffs/08-exit.md',
    chatStarter: 'diligence/phase-plan/chat-starters/08-exit-readiness.md',
    partnerEvidence: 'diligence/ops/phase8-partner-evidence.md',
    nextPartnerAction:
      'Recommended (non-blocking): founder diligence pack + KEY-02 drill + partner letter + live books',
  },
];

function liveNextPartnerAction(
  phaseId: number,
  base: string | undefined,
  ctx: {
    worksheetProgress: Phase2WorksheetProgress;
    partnerCloseoutProgress: Phase2PartnerCloseoutProgress;
    partnerSoakProgress: Phase3PartnerSoakProgress;
    partnerAdoptionProgress: Phase5PartnerAdoptionProgress;
  },
): string | undefined {
  // Built phases (including human-waiver Built) keep static diligence nextPartnerAction.
  if (PHASE_GATE_ROWS.find((r) => r.id === phaseId)?.status === 'built') {
    return base;
  }
  if (phaseId === 2) {
    const { worksheetProgress: wp, partnerCloseoutProgress: closeout } = ctx;
    const judgmentsImported = wp.blind.reviewed >= 20 && wp.dualReach.reviewed >= 20;
    const templatesReady =
      (wp.blind.readyToImport ?? 0) >= 20 && (wp.dualReach.readyToImport ?? 0) >= 20;
    if (!judgmentsImported) {
      if (templatesReady) {
        return 'Templates ready — npm run eval:blind:import && eval:blind; npm run eval:dual-reach:import && eval:dual-reach';
      }
      return 'Fill blind + dual-reach worksheets → progress → import → exitClaim';
    }
    if (!closeout.complete) {
      if (!closeout.filePresent) {
        return 'npm run eval:partner-templates:init; fill phase2-closeout customers+OCI → eval:phase2-closeout:partner';
      }
      return `Fill phase2-closeout fields (${closeout.missing.slice(0, 3).join(', ') || 'incomplete'}) → eval:phase2-closeout:partner`;
    }
    return 'Blind/dual + customers/OCI exitClaim green — human flips Phase 2 on scorecard (do not invent waiver)';
  }
  if (phaseId === 3) {
    const soak = ctx.partnerSoakProgress;
    if (!soak.filePresent) {
      return 'npm run eval:partner-templates:init; fill pulse-soak partner-measurements → eval:pulse-soak:partner';
    }
    if (!soak.complete) {
      return `Fill pulse-soak fields (${soak.missing.slice(0, 3).join(', ') || 'incomplete'}) → eval:pulse-soak:partner`;
    }
    if (!soak.exitClaim) {
      return 'pulse-soak measurements complete but thresholds failed — remeasure live CH soak/FP; diligence still open';
    }
    return 'Partner soak exitClaim green — human flips Phase 3 on scorecard (do not invent waiver)';
  }
  if (phaseId === 5) {
    const adopt = ctx.partnerAdoptionProgress;
    if (!adopt.filePresent) {
      return 'npm run eval:partner-templates:init; fill agent-adoption partner-measurements → eval:agent-adoption:partner';
    }
    if (!adopt.complete) {
      return `Fill agent-adoption fields (${adopt.missing.slice(0, 3).join(', ') || 'incomplete'}) → eval:agent-adoption:partner`;
    }
    return 'Partner adoption exitClaim green — human flips Phase 5 on scorecard (do not invent waiver)';
  }
  return base;
}

export function listPhaseGates(): {
  phases: PhaseGateRow[];
  previewOpen: number[];
  note: string;
  partnerCloseout: string;
  engExhaustedForPreview: boolean;
} {
  const worksheetProgress = readPhase2WorksheetProgress();
  const partnerCloseoutProgress = readPhase2PartnerCloseoutProgress();
  const partnerSoakProgress = readPhase3PartnerSoakProgress();
  const partnerCompressionProgress = readPhase4PartnerCompressionProgress();
  const partnerAdoptionProgress = readPhase5PartnerAdoptionProgress();
  const liveCtx = {
    worksheetProgress,
    partnerCloseoutProgress,
    partnerSoakProgress,
    partnerAdoptionProgress,
  };
  const phases = PHASE_GATE_ROWS.map((p) => {
    const nextPartnerAction = liveNextPartnerAction(p.id, p.nextPartnerAction, liveCtx);
    if (p.id === 2) {
      return { ...p, worksheetProgress, partnerCloseoutProgress, nextPartnerAction };
    }
    if (p.id === 3) return { ...p, partnerSoakProgress, nextPartnerAction };
    if (p.id === 4) return { ...p, partnerCompressionProgress };
    if (p.id === 5) return { ...p, partnerAdoptionProgress, nextPartnerAction };
    return p;
  });
  const previewOpen = phases.filter((p) => p.status === 'preview').map((p) => p.id);
  return {
    phases,
    previewOpen,
    partnerCloseout: 'diligence/phase-plan/preview-partner-closeout.md',
    engExhaustedForPreview: previewOpen.length === 0,
    note:
      'Preview while partnerBlockers are non-empty, unless a human waiver is recorded on exit-gates-status.md (Phase 2+3+5 Built 2026-12-06; Phase 4 Built 2026-12-05; Phase 6 Built 2026-12-05; Phase 7 Built 2026-12-05; Phase 8 Built 2026-12-05). Eng commands alone never flip status. All phases 0–8 Built — diligence fill via diligence/phase-plan/preview-partner-closeout.md remains recommended.',
  };
}

export function settingsPhaseRows(): Array<{
  id: number;
  name: string;
  status: PhaseGateStatus;
  partnerBlockers: string[];
  partnerHandoff?: string;
  chatStarter?: string;
  partnerEvidence?: string;
  nextPartnerAction?: string;
  worksheetProgress?: Phase2WorksheetProgress;
  partnerCloseoutProgress?: Phase2PartnerCloseoutProgress;
  partnerSoakProgress?: Phase3PartnerSoakProgress;
  partnerCompressionProgress?: Phase4PartnerCompressionProgress;
  partnerAdoptionProgress?: Phase5PartnerAdoptionProgress;
}> {
  return listPhaseGates().phases.map((p) => ({
    id: p.id,
    name: p.name,
    status: p.status,
    partnerBlockers: p.partnerBlockers,
    partnerHandoff: p.partnerHandoff,
    chatStarter: p.chatStarter,
    partnerEvidence: p.partnerEvidence,
    nextPartnerAction: p.nextPartnerAction,
    ...(p.id === 2
      ? { worksheetProgress: p.worksheetProgress, partnerCloseoutProgress: p.partnerCloseoutProgress }
      : {}),
    ...(p.id === 3 ? { partnerSoakProgress: p.partnerSoakProgress } : {}),
    ...(p.id === 4 ? { partnerCompressionProgress: p.partnerCompressionProgress } : {}),
    ...(p.id === 5 ? { partnerAdoptionProgress: p.partnerAdoptionProgress } : {}),
  }));
}
