/**
 * The risk engine's settings file (data/risk/risk-v2.yaml), checked before it is used.
 *
 * The file is found from this module's own location, not the working directory, so the API, the feed
 * import and the tests all read the same one. AISE_RISK_CONFIG points somewhere else when needed.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { z } from 'zod';
import { ENGINE_VERSION } from './engine';

const ConfigSchema = z
  .object({
    readilyExploitableCwes: z.array(z.number().int().positive()).min(1),
  })
  .strict();

export interface RiskConfig {
  readilyExploitableCwes: ReadonlySet<number>;
  /** The engine version plus a short hash of the settings, stored with every score. */
  engineVersion: string;
  file: string;
}

/** apps/api/src/services/risk (or dist/services/risk) is five folders below the repository root. */
export function defaultRiskConfigPath(): string {
  return path.resolve(__dirname, '../../../../../data/risk/risk-v2.yaml');
}

let cached: { file: string; mtimeMs: number; config: RiskConfig } | null = null;

export function loadRiskConfig(file = process.env.AISE_RISK_CONFIG || defaultRiskConfigPath()): RiskConfig {
  const { mtimeMs } = fs.statSync(file);
  if (cached && cached.file === file && cached.mtimeMs === mtimeMs) return cached.config;

  const text = fs.readFileSync(file, 'utf8');
  let parsed: unknown;
  try {
    parsed = YAML.parse(text, { uniqueKeys: true, prettyErrors: true });
  } catch (error) {
    throw new Error(`${file}: ${error instanceof Error ? error.message : String(error)}`);
  }
  const result = ConfigSchema.safeParse(parsed);
  if (!result.success) {
    const issue = result.error.issues[0];
    throw new Error(`${file}: ${issue.path.join('.') || '(top level)'}: ${issue.message}`);
  }

  const hash = crypto.createHash('sha256').update(text).digest('hex').slice(0, 8);
  const config: RiskConfig = {
    readilyExploitableCwes: new Set(result.data.readilyExploitableCwes),
    engineVersion: `${ENGINE_VERSION}+cfg.${hash}`,
    file,
  };
  cached = { file, mtimeMs, config };
  return config;
}
