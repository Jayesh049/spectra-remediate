/**
 * Compatibility facade — prefer importing from `./review`.
 * Kept so existing route imports continue to work (ISP / stable boundary).
 */
export type { CodebaseReview, ReviewLine } from './review';
export { buildCodebaseReview } from './review';
