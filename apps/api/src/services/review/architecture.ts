import type { ArchitectureMap, CodebaseInventory } from './types';

/** Task 2 — Architecture map from inventory signals only (no invented edges). */
export function buildArchitectureMap(inventory: CodebaseInventory): ArchitectureMap {
  const { stackProfile: stack, stackLabels, files } = inventory;
  const entryPoints = files.filter((f) => f.role === 'entry' || f.role === 'api').map((f) => f.path);

  const dataStores: string[] = [];
  if (stack.backend === 'node-mongo') dataStores.push('MongoDB');
  if (stack.backend === 'dotnet-ef') dataStores.push('SQL via EF Core');

  const layers = ['Client UI', 'API / Controllers', 'Data access', 'Database'].filter((_, i) => {
    if (i === 0) return stack.frontend !== 'none';
    if (i === 3) return dataStores.length > 0;
    return true;
  });

  const nodes = [
    { id: 'client', label: stack.frontend !== 'none' ? stack.frontend : 'client', kind: 'ui' },
    { id: 'api', label: stack.backend !== 'none' ? stack.backend : 'api', kind: 'api' },
    ...dataStores.map((d, i) => ({ id: `db${i}`, label: d, kind: 'db' })),
  ];
  const edges = [
    { from: 'client', to: 'api' },
    ...dataStores.map((_, i) => ({ from: 'api', to: `db${i}` })),
  ];

  const summaryParts = [
    `Detected ${stackLabels.join(' / ')}.`,
    `${files.length} source files inventoried.`,
    entryPoints.length
      ? `Entry/API surfaces: ${entryPoints.slice(0, 5).join(', ')}.`
      : 'No clear entry file named; inspect manifests.',
    dataStores.length ? `Data: ${dataStores.join(', ')}.` : 'No datastore signal from manifests.',
  ];

  return {
    summary: summaryParts.join(' '),
    layers,
    entryPoints,
    dataStores,
    nodes,
    edges,
  };
}
