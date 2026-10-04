import fs from 'fs';
import path from 'path';
import { detectStackFromManifest, type StackProfile } from '@aisecurity/finding-schema';

export function walkFiles(root: string, base = root): Record<string, string> {
  const out: Record<string, string> = {};
  if (!fs.existsSync(root)) return out;

  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name === '.git' || entry.name === 'dist') continue;
    const full = path.join(root, entry.name);
    const rel = path.relative(base, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      Object.assign(out, walkFiles(full, base));
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (
        ['.js', '.jsx', '.ts', '.tsx', '.cs', '.cshtml', '.html', '.json', '.csproj', '.vue'].includes(ext) ||
        entry.name === 'package.json' ||
        entry.name === 'angular.json' ||
        entry.name === 'Web.config'
      ) {
        try {
          const buf = fs.readFileSync(full);
          if (buf.length < 1_500_000) out[rel] = buf.toString('utf8');
        } catch {
          /* skip */
        }
      }
    }
  }
  return out;
}

export function detectStack(files: Record<string, string>): StackProfile {
  const pkgKey = Object.keys(files).find((k) => k.endsWith('package.json'));
  let hasMongoose = false;
  let hasReact = false;
  let hasAngular = false;
  let hasPackageJson = Boolean(pkgKey);
  let hasCsproj = Object.keys(files).some((k) => k.endsWith('.csproj'));
  let hasEfCore = false;

  if (pkgKey) {
    try {
      const pkg = JSON.parse(files[pkgKey]);
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      hasMongoose = Boolean(deps.mongoose || deps.mongodb);
      hasReact = Boolean(deps.react);
      hasAngular = Boolean(deps['@angular/core']);
    } catch {
      /* ignore */
    }
  }

  if (Object.values(files).some((c) => c.includes('@angular/core'))) hasAngular = true;
  if (Object.values(files).some((c) => c.includes('Microsoft.EntityFrameworkCore'))) hasEfCore = true;
  if (Object.keys(files).some((k) => k.includes('angular.json'))) hasAngular = true;

  return detectStackFromManifest({
    hasPackageJson,
    hasMongoose,
    hasReact,
    hasAngular,
    hasCsproj,
    hasEfCore,
  });
}
