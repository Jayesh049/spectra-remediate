/**
 * Settings and flags for the algorithm programme (P1, 13 October 2026; P2 added 22 October 2026).
 *
 * Each algorithm ships behind a flag that defaults to off, read as the AI flags are read: the exact
 * text `true` turns it on, anything else leaves it off. Its thresholds live in data/algorithms/<name>.yaml,
 * read the way the risk engine reads data/risk/risk-v2.yaml: found from this module's own location,
 * checked against a strict schema, cached by the file's modification time, and hashed so the version
 * recorded with the algorithm's output can be traced back to the settings that produced it.
 *
 * With a flag off its settings file is never read, so a missing or broken file cannot touch a scan.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';

export type AlgorithmName = 'quarantine-gate' | 'cleanse-infer' | 'verdict-memory';

const FLAG: Record<AlgorithmName, string> = {
  'quarantine-gate': 'ALG_QUARANTINE_GATE_ENABLED',
  'cleanse-infer': 'ALG_CLEANSE_INFER_ENABLED',
  'verdict-memory': 'ALG_VERDICT_MEMORY_ENABLED',
};

/** The flag, read fresh each time so a test can turn an algorithm on and off. */
export function algorithmEnabled(name: AlgorithmName, env: NodeJS.ProcessEnv = process.env): boolean {
  return env[FLAG[name]] === 'true';
}

/** apps/api/src/services/algorithms (or dist/services/algorithms) is five folders below the repository root. */
export function defaultSettingsPath(name: AlgorithmName): string {
  return path.resolve(__dirname, `../../../../../data/algorithms/${name}.yaml`);
}

const QuarantineGateSchema = z
  .object({
    likelihood: z.object({ flag: z.number().min(0).max(1), neutralise: z.number().min(0).max(1) }).strict(),
    maxSpanChars: z.number().int().positive(),
    sidecarTimeoutMs: z.number().int().positive(),
    schemaRetries: z.number().int().min(0).max(3),
    dailyBudgetPerTenant: z.number().int().min(0),
    promptVersion: z.string().min(1),
  })
  .strict()
  .refine((s) => s.likelihood.neutralise <= s.likelihood.flag, { message: 'likelihood.neutralise must not be above likelihood.flag' });

/** The same keys the Python ledger reads (apps/ml-python/spectra_analysis/sanitizers/score.py). */
const CleanseInferSchema = z
  .object({
    version: z.string().min(1),
    threshold: z.number().min(0).max(1),
    weights: z
      .object({
        knownCall: z.number(),
        genericCall: z.number(),
        strictValidator: z.number(),
        validationShape: z.number(),
        naming: z.number(),
        consistentUse: z.number(),
        negative: z.number(),
      })
      .strict(),
    minCallSitesForUse: z.number().int().min(1),
    maxFunctionLines: z.number().int().positive(),
  })
  .strict();

const VerdictMemorySchema = z
  .object({
    version: z.string().min(1),
    base: z
      .object({
        false_positive: z.number().min(0).max(1),
        mitigated_elsewhere: z.number().min(0).max(1),
        test_code: z.number().min(0).max(1),
        accepted_risk: z.number().min(0).max(1),
        confirmed: z.number().min(0).max(1),
      })
      .strict(),
    halfLifeDays: z.number().positive(),
    countForFullWeight: z.number().int().positive(),
    nearFactor: z.number().min(0).max(1),
    nearJaccard: z.number().min(0).max(1),
    adjustThreshold: z.number().min(0).max(1),
    minhashSize: z.number().int().min(16).max(256),
  })
  .strict();

type Versioned = {
  /** `<version>+cfg.<hash of the file>`: what a stored result records as its settings version. */
  version: string;
  file: string;
};

export type QuarantineGateSettings = z.infer<typeof QuarantineGateSchema> & Versioned;
export type CleanseInferSettings = z.infer<typeof CleanseInferSchema> & Versioned;
export type VerdictMemorySettings = z.infer<typeof VerdictMemorySchema> & Versioned;

const SCHEMAS = { 'quarantine-gate': QuarantineGateSchema, 'cleanse-infer': CleanseInferSchema, 'verdict-memory': VerdictMemorySchema } as const;

const cached = new Map<string, { mtimeMs: number; settings: unknown }>();

function load<T>(name: AlgorithmName, file: string): T & Versioned {
  const { mtimeMs } = fs.statSync(file);
  const hit = cached.get(file);
  if (hit && hit.mtimeMs === mtimeMs) return hit.settings as T & Versioned;

  const text = fs.readFileSync(file, 'utf8');
  let parsed: unknown;
  try {
    parsed = YAML.parse(text, { uniqueKeys: true, prettyErrors: true });
  } catch (error) {
    throw new Error(`${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const result = SCHEMAS[name].safeParse(parsed);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new Error(`${file}: ${issue.path.join('.') || '(top level)'}: ${issue.message}`);
  }
  const hash = crypto.createHash('sha256').update(text).digest('hex').slice(0, 8);
  const data = result.data as unknown as T & { promptVersion?: string; version?: string };
  const label = data.promptVersion ?? data.version ?? name;
  const settings = { ...data, version: `${label}+cfg.${hash}`, file };
  cached.set(file, { mtimeMs, settings });
  return settings;
}

/** The gate's settings. Read only when its flag is on; callers check the flag first. */
export function loadQuarantineGateSettings(file = process.env.ALG_QUARANTINE_GATE_SETTINGS || defaultSettingsPath('quarantine-gate')): QuarantineGateSettings {
  return load<z.infer<typeof QuarantineGateSchema>>('quarantine-gate', file);
}

export function loadCleanseInferSettings(file = process.env.ALG_CLEANSE_INFER_SETTINGS || defaultSettingsPath('cleanse-infer')): CleanseInferSettings {
  return load<z.infer<typeof CleanseInferSchema>>('cleanse-infer', file);
}

export function loadVerdictMemorySettings(file = process.env.ALG_VERDICT_MEMORY_SETTINGS || defaultSettingsPath('verdict-memory')): VerdictMemorySettings {
  return load<z.infer<typeof VerdictMemorySchema>>('verdict-memory', file);
}
