/**
 * Writes the audited ASP.NET fixture application (aspnetApp.ts) as a ZIP, for the browser tests,
 * which run as plain JavaScript: node --import tsx test/fixtures/writeAspnetZip.ts <out.zip>
 */
import fs from 'node:fs';
import path from 'node:path';
import { auditedAppZip } from './aspnetApp';

const out = process.argv[2];
if (!out) {
  console.error('usage: writeAspnetZip.ts <out.zip>');
  process.exit(2);
}
fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true });
fs.writeFileSync(out, auditedAppZip());
