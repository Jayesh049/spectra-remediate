/**
 * Playbook JSON schema gates (WP-6.1): refuse unsafe designs.
 * - block without TTL refused
 * - irreversible without adminApproval refused
 */
export type PlaybookStep = {
  adapter?: string;
  action?: string;
  target?: string;
  args?: Record<string, unknown>;
  ttlSeconds?: number;
  expiresAt?: string;
  irreversible?: boolean;
  adminApproval?: boolean;
};

export type PlaybookBody = {
  steps?: PlaybookStep[];
  name?: string;
  /** WP-6.3 — optional per-playbook limits (eng stub). */
  limits?: {
    maxActionsPerHour?: number;
    max_actions_per_hour?: number;
  };
};

export class PlaybookSchemaError extends Error {
  status = 400;
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const BLOCK_ACTIONS = new Set(['block_ip', 'block', 'temp_block', 'permanent_block']);
const IRREVERSIBLE_ACTIONS = new Set(['disable_user', 'delete_user', 'revoke_all_sessions', 'permanent_block']);

function ttlOf(step: PlaybookStep): number | null {
  if (typeof step.ttlSeconds === 'number' && step.ttlSeconds > 0) return step.ttlSeconds;
  if (typeof step.args?.ttlSeconds === 'number' && Number(step.args.ttlSeconds) > 0) {
    return Number(step.args.ttlSeconds);
  }
  if (step.expiresAt && Date.parse(step.expiresAt) > Date.now()) return 1;
  if (typeof step.args?.expiresAt === 'string' && Date.parse(String(step.args.expiresAt)) > Date.now()) {
    return 1;
  }
  return null;
}

export function validatePlaybookBody(body: unknown): PlaybookBody & { steps: PlaybookStep[] } {
  if (body == null || typeof body !== 'object' || Array.isArray(body)) {
    throw new PlaybookSchemaError('schema', 'Playbook body must be an object');
  }
  const raw = body as PlaybookBody;
  const steps = Array.isArray(raw.steps) ? raw.steps : [];
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i] ?? {};
    const action = String(step.action ?? step.args?.action ?? '').toLowerCase();
    if (BLOCK_ACTIONS.has(action) && ttlOf(step) == null) {
      throw new PlaybookSchemaError(
        'block_wo_ttl',
        `Step ${i}: block actions require ttlSeconds or expiresAt`,
      );
    }
    const irreversible =
      step.irreversible === true ||
      IRREVERSIBLE_ACTIONS.has(action) ||
      action === 'permanent_block';
    if (irreversible && step.adminApproval !== true && step.args?.adminApproval !== true) {
      throw new PlaybookSchemaError(
        'irreversible_wo_admin',
        `Step ${i}: irreversible actions require adminApproval: true`,
      );
    }
  }
  return { ...raw, steps };
}

/** Targets planned by dry-run must match live apply targets (parity helper). */
export function plannedTargets(steps: PlaybookStep[]): string[] {
  return steps.map((s) =>
    String(s.target ?? s.args?.ip ?? s.args?.target ?? s.args?.cidr ?? s.action ?? 'stub'),
  );
}
