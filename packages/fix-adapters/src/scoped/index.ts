/**
 * Scoped fix engine: minimal, guarded, per-finding fixes.
 * Pure functions and classes only; callers own all file and database I/O.
 */
export * from './types';
export { LineIndex } from './lineIndex';
export { languageOf, isScriptLanguage, isTypeScript } from './language';
export { lexMasks, maskAt, type MaskKind, type MaskSpan } from './lexer';
export { IntervalSet, mergeOverlapping } from './intervals';
export { ScopeLocator } from './scope';
export {
  DEFAULT_GUARDS,
  exportsGuard,
  parseGuard,
  runGuards,
  scopeGuard,
  type FileCheck,
  type FileGuard,
} from './guards';
export { composeFile, declares, helperAnchor, type ComposeInput, type ComposeResult, type ScopedProposal } from './composer';
export { filePatch, type FilePatch, type PatchHunk } from './patch';
export { StrategyRegistry, createDefaultRegistry, rankStrategies } from './registry';
export { ScopedFixEngine, checkAlone, type ProposeOptions } from './engine';
export { activeXml, findElement, deepestSection, type XmlElement } from './strategies/xmlEdit';
