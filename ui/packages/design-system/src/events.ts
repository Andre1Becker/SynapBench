/**
 * Typed read-only event contract binding for the ImpKeeper WP12 shell.
 *
 * The UI consumes the WP01 event envelope verbatim and never writes task
 * state, approvals, configuration or authority. The constants below are
 * verified against the Rust source in `tests/events.test.ts`; a mismatch
 * fails the contract test.
 */

export const UI_CONTRACT_VERSION = 46;
export const EVENT_SCHEMA_VERSION = 1;
export const API_SCHEMA_VERSION = 1;
export const CURSOR_VERSION = 1;

export const EVENT_TYPES = [
  'task_created',
  'task_status_changed',
  'task_steered',
  'task_strategy_changed',
  'task_goal_recorded',
  'resource_lease_changed',
  'impact_budget_changed',
  'task_handover_recorded',
  'eta_updated',
  'failover_decision_recorded',
  'route_selection_explained',
  'cost_evidence_recorded',
  'context_rotated',
  'checkpoint_saved',
  'effect_prepared',
  'effect_dispatched',
  'effect_confirmed',
  'effect_rejected',
  'effect_uncertain',
  'effect_reconciled',
  'effect_compensated',
  'owner_interaction_recorded',
  'restart_recovery_recorded',
  'achievement_unlocked',
] as const;
export type EventType = (typeof EVENT_TYPES)[number];

export const TASK_STATUSES = [
  'draft',
  'queued',
  'planning',
  'running',
  'waiting',
  'waiting_for_approval',
  'waiting_for_quota',
  'retrying',
  'verifying',
  'paused',
  'reconciling',
  'stopped',
  'completed',
  'failed',
  'cancelled',
  'blocked',
] as const;
export type TaskStatus = (typeof TASK_STATUSES)[number];

export const WAIT_REASONS = [
  'input',
  'approval',
  'credential',
  'quota',
  'budget',
  'dependency',
  'resource',
] as const;
export type WaitReason = (typeof WAIT_REASONS)[number];

export interface EventEnvelope {
  seq: number;
  project_id: string;
  task_id: string;
  type: EventType;
  payload: Record<string, unknown>;
  state_version: number;
  created_at: number;
  schema_version: number;
}

export type ParseResult<T> = { ok: true; value: T } | { ok: false; label: string };

export const EVENT_ENVELOPE_INVALID = 'interface_event_envelope';
export const EVENT_SCHEMA_UNSUPPORTED = 'interface_event_schema_version';
export const EVENT_TYPE_UNKNOWN = 'interface_unknown_event_type';
export const CURSOR_MALFORMED = 'interface_cursor_malformed';
export const CURSOR_UNSUPPORTED_VERSION = 'interface_cursor_unsupported_version';
export const CURSOR_TAMPERED = 'interface_cursor_tampered';
export const CURSOR_CROSS_PROJECT = 'interface_cursor_cross_project';
export const CURSOR_CROSS_TASK = 'interface_cursor_cross_task';
export const CURSOR_FUTURE = 'interface_cursor_future';
export const CURSOR_KEY_INVALID = 'interface_cursor_key';
export const RESYNC_REQUIRED = 'interface_resync_required';
export const REPLAY_STREAM_INVALID = 'interface_replay_stream';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

export function parseEventEnvelope(input: unknown): ParseResult<EventEnvelope> {
  if (!isRecord(input)) {
    return { ok: false, label: EVENT_ENVELOPE_INVALID };
  }
  if (
    !isNonNegativeInteger(input.seq) ||
    !isNonEmptyString(input.project_id) ||
    !isNonEmptyString(input.task_id) ||
    typeof input.type !== 'string' ||
    !isRecord(input.payload) ||
    !isNonNegativeInteger(input.state_version) ||
    typeof input.created_at !== 'number' ||
    !Number.isInteger(input.created_at) ||
    !isNonNegativeInteger(input.schema_version)
  ) {
    return { ok: false, label: EVENT_ENVELOPE_INVALID };
  }
  if (input.schema_version !== EVENT_SCHEMA_VERSION) {
    return { ok: false, label: EVENT_SCHEMA_UNSUPPORTED };
  }
  if (!(EVENT_TYPES as readonly string[]).includes(input.type)) {
    return { ok: false, label: EVENT_TYPE_UNKNOWN };
  }
  return {
    ok: true,
    value: {
      seq: input.seq,
      project_id: input.project_id,
      task_id: input.task_id,
      type: input.type as EventType,
      payload: input.payload,
      state_version: input.state_version,
      created_at: input.created_at,
      schema_version: input.schema_version,
    },
  };
}

export interface ParsedCursorShape {
  version: number;
  payloadHex: string;
  signatureHex: string;
}

/**
 * Structural cursor check for the `v1.<hex payload>.<hex signature>` string
 * format. HMAC verification, binding, replay and resync handling live in
 * `replay.ts`; this parser rejects malformed and unsupported-version strings.
 */
export function parseCursorShape(cursor: string): ParseResult<ParsedCursorShape> {
  const parts = cursor.split('.');
  if (parts.length !== 3) {
    return { ok: false, label: CURSOR_MALFORMED };
  }
  const [prefix, payloadHex, signatureHex] = parts as [string, string, string];
  if (!/^v[0-9]+$/.test(prefix)) {
    return { ok: false, label: CURSOR_MALFORMED };
  }
  const version = Number.parseInt(prefix.slice(1), 10);
  if (!Number.isInteger(version) || version < 0 || version > 255) {
    return { ok: false, label: CURSOR_MALFORMED };
  }
  if (version !== CURSOR_VERSION) {
    return { ok: false, label: CURSOR_UNSUPPORTED_VERSION };
  }
  const hex = /^[0-9a-fA-F]*$/;
  if (
    payloadHex.length % 2 !== 0 ||
    signatureHex.length % 2 !== 0 ||
    !hex.test(payloadHex) ||
    !hex.test(signatureHex)
  ) {
    return { ok: false, label: CURSOR_MALFORMED };
  }
  return {
    ok: true,
    value: {
      version,
      payloadHex: payloadHex.toLowerCase(),
      signatureHex: signatureHex.toLowerCase(),
    },
  };
}

export type StatusTone = 'neutral' | 'active' | 'live' | 'waiting' | 'danger' | 'success';

export interface StatusPresentation {
  status: TaskStatus | null;
  label: string;
  icon: string;
  tone: StatusTone;
  unknown: boolean;
}

const STATUS_PRESENTATIONS: Record<TaskStatus, Omit<StatusPresentation, 'status' | 'unknown'>> = {
  draft: { label: 'Draft', icon: 'ph-pencil-simple-line', tone: 'neutral' },
  queued: { label: 'Queued', icon: 'ph-clock', tone: 'neutral' },
  planning: { label: 'Planning', icon: 'ph-tree-structure', tone: 'active' },
  running: { label: 'Running', icon: 'ph-play', tone: 'live' },
  waiting: { label: 'Waiting', icon: 'ph-hourglass', tone: 'waiting' },
  waiting_for_approval: { label: 'Waiting for approval', icon: 'ph-hand-palm', tone: 'waiting' },
  waiting_for_quota: { label: 'Waiting for quota', icon: 'ph-gauge', tone: 'waiting' },
  retrying: { label: 'Retrying', icon: 'ph-arrow-clockwise', tone: 'waiting' },
  verifying: { label: 'Verifying', icon: 'ph-seal-check', tone: 'active' },
  paused: { label: 'Paused', icon: 'ph-pause', tone: 'neutral' },
  reconciling: { label: 'Reconciling', icon: 'ph-arrows-clockwise', tone: 'waiting' },
  stopped: { label: 'Stopped', icon: 'ph-stop', tone: 'neutral' },
  completed: { label: 'Completed', icon: 'ph-check-circle', tone: 'success' },
  failed: { label: 'Failed', icon: 'ph-x-circle', tone: 'danger' },
  cancelled: { label: 'Cancelled', icon: 'ph-x', tone: 'neutral' },
  blocked: { label: 'Blocked', icon: 'ph-warning-circle', tone: 'danger' },
};

/** Unknown statuses are rendered as an explicit unknown state, never guessed. */
export function taskStatusPresentation(status: string): StatusPresentation {
  if ((TASK_STATUSES as readonly string[]).includes(status)) {
    const key = status as TaskStatus;
    return { status: key, ...STATUS_PRESENTATIONS[key], unknown: false };
  }
  return {
    status: null,
    label: 'Unknown status',
    icon: 'ph-question',
    tone: 'neutral',
    unknown: true,
  };
}

const WAIT_REASON_LABELS: Record<WaitReason, string> = {
  input: 'Input',
  approval: 'Approval',
  credential: 'Credential',
  quota: 'Quota',
  budget: 'Budget',
  dependency: 'Dependency',
  resource: 'Resource',
};

export function waitReasonLabel(reason: string): string | null {
  if ((WAIT_REASONS as readonly string[]).includes(reason)) {
    return WAIT_REASON_LABELS[reason as WaitReason];
  }
  return null;
}
