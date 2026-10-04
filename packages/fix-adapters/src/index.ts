export {
  applyFixForFinding,
  applyFixes,
  findFile,
  fixAngularXss,
  fixDotnetEfInjection,
  fixNodeMongoInjection,
  fixReactXss,
  normalizePath,
} from './coreFixes';
export type { FileMap, FixResult } from './coreFixes';
export {
  FIX_VARIANT_CATALOG,
  applyFixVariant,
  applyFixesWithStrategy,
  listFixVariantsForFinding,
} from './variants';
export type { FixStrategyId, FixVariantDef } from './variants';
export * from './scoped';
