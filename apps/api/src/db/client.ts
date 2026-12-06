/**
 * Database access for the API.
 *
 * Phase 0 moved the product from SQLite to PostgreSQL so that tenants are kept apart by the
 * database itself. Everything goes through `pg.ts`: `withTenant` opens one transaction per request
 * and sets the tenant, and `q`, `q1` and `exec` run inside it.
 */
import fs from 'fs';
import path from 'path';
import dotenv from 'dotenv';

dotenv.config({ path: path.resolve(process.cwd(), '../../.env') });
dotenv.config();

export {
  q,
  q1,
  exec,
  withSavepoint,
  withTenant,
  withoutTenant,
  withAdmin,
  currentTenantId,
  currentScope,
  closePools,
  getAppPool,
  getAdminPool,
  getFinancePool,
  withFinanceClient,
  pgSettings,
} from './pg';

function resolveFromRepo(p: string): string {
  const repoRoot = path.resolve(process.cwd(), '../..');
  return path.isAbsolute(p) ? p : path.resolve(repoRoot, p);
}

export function getArtifactsDir(): string {
  const dir = resolveFromRepo(process.env.ARTIFACTS_DIR || 'artifacts');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}
