import type { StackProfile } from '@aisecurity/finding-schema';
import type { CodebaseInventory, FileInventoryItem } from './types';

function roleForFile(file: string, stack: StackProfile): string {
  const f = file.replace(/\\/g, '/').toLowerCase();
  if (f.endsWith('package.json') || f.endsWith('.csproj') || f.endsWith('angular.json')) return 'manifest';
  if (f.includes('server') || f.includes('app.') || f.includes('program.cs') || f.includes('startup')) {
    return 'entry';
  }
  if (f.includes('controller') || f.includes('route') || f.includes('/api/')) return 'api';
  if (stack.frontend === 'react' && /\.(jsx|tsx)$/.test(f)) return 'ui-react';
  if (stack.frontend === 'angular' && /\.component\.(ts|html)$/.test(f)) return 'ui-angular';
  if (/\.cs$/.test(f)) return 'dotnet';
  if (/\.(js|ts)$/.test(f)) return 'backend-js';
  return 'source';
}

export function buildStackLabels(stack: StackProfile): string[] {
  const labels: string[] = [];
  if (stack.backend === 'node-mongo' && stack.frontend === 'react') labels.push('MERN');
  else if (stack.backend === 'node-mongo' && stack.frontend === 'angular') labels.push('MEAN');
  else if (stack.backend === 'dotnet-ef') labels.push('.NET + EF');
  if (stack.frontend === 'angular' && !labels.includes('MEAN')) labels.push('Angular');
  if (stack.frontend === 'react' && !labels.some((s) => s.includes('MERN'))) labels.push('React');
  if (stack.backend === 'node-mongo' && !labels.length) labels.push('Node + Mongo');
  if (!labels.length) labels.push('Unknown / mixed');
  return labels;
}

/** Task 1 — Inventory & stack detect (SRP). */
export function buildInventory(
  files: Record<string, string>,
  stack: StackProfile
): CodebaseInventory {
  const stackLabels = buildStackLabels(stack);
  const fileList: FileInventoryItem[] = Object.entries(files)
    .map(([p, content]) => ({
      path: p,
      lines: content.split(/\r?\n/).length,
      role: roleForFile(p, stack),
    }))
    .sort((a, b) => a.path.localeCompare(b.path));

  return {
    fileCount: fileList.length,
    files: fileList,
    stackProfile: stack,
    stackLabels,
  };
}
