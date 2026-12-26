/**
 * WP12 live product API connection: fail-closed parsers, an incremental SSE
 * decoder, a read-only stream state machine and same-origin fetch helpers for
 * the WP13 product API contract version 17.
 *
 * The client submits one task id and its required bounded goal, sends
 * explicit stop, cancel and resume control actions and steering with an
 * optional note plus optional invalidated steps and approvals, reads the
 * pending approval inbox on demand and sends explicit owner
 * approval decisions bound to the expected scope hash, reads stored
 * route-scope settings on demand and sends confirmed exact-key route-scope
 * set/clear and pin-approval requests, each after an explicit confirmation,
 * and reads and revokes the pairing of this browser; it never creates approvals, writes
 * pause and never renders payload free text: activity labels come from the
 * shared whitelist in `activity.ts`. The signed replay cursor of one task is
 * retained in local storage per project and task (never the enrollment token,
 * CSRF token or session cookie) and restored on an
 * explicit connect or reload so the stored event stream resumes without gaps
 * or duplicates.
 */

import {
  EVENT_SCHEMA_VERSION,
  TASK_STATUSES,
  WAIT_REASONS,
  parseEventEnvelope,
  type EventEnvelope,
  type ParseResult,
} from './events';
import { legacyStorageKey, readWithLegacyTakeover, removeLegacyStorageKey } from './storage';

export const LIVE_PRODUCT_API_CONTRACT_VERSION = 18;
export const LIVE_TASK_LIST_LIMIT = 256;
export const LIVE_TASK_KEYS = [
  'task_id',
  'status',
  'step',
  'version',
  'attempt',
  'wait_reason',
  'resume_policy',
  'next_eligible_at',
  'updated_at',
] as const;
export const LIVE_EVENT_KEYS = [
  'seq',
  'project_id',
  'task_id',
  'type',
  'payload',
  'state_version',
  'created_at',
  'schema_version',
] as const;
export const LIVE_FRAME_KEYS = ['contract_version', 'cursor', 'event'] as const;
export const LIVE_RESYNC_KEYS = ['contract_version', 'error', 'min_seq'] as const;
export const LIVE_WRITE_RESPONSE_KEYS = ['contract_version', 'task'] as const;
export const LIVE_RESUME_POLICIES = ['auto', 'manual'] as const;
export type LiveResumePolicy = (typeof LIVE_RESUME_POLICIES)[number];
export const LIVE_CONTROL_ACTIONS = ['pause', 'stop', 'cancel', 'resume'] as const;
export type LiveControlAction = (typeof LIVE_CONTROL_ACTIONS)[number];
/** Task statuses that can be paused; mirrors the storage `pausable` guard. */
export const LIVE_PAUSABLE_STATUSES: readonly string[] = [
  'queued',
  'planning',
  'running',
  'waiting',
  'waiting_for_approval',
  'waiting_for_quota',
  'retrying',
  'verifying',
];
export const LIVE_EXPECTED_VERSION_MAX = 1_000_000;
export const LIVE_STEER_MAX_ITEMS = 16;
export const LIVE_NOTE_MAX_CHARS = 256;
export const LIVE_STEP_MAX = 1_000_000;
export const LIVE_STEER_BODY_KEYS = [
  'expected_version',
  'from_step',
  'invalidated_steps',
  'invalidated_approvals',
  'note',
] as const;
export const LIVE_APPROVAL_KEYS = [
  'approval_id',
  'project_id',
  'task_id',
  'tool',
  'operation',
  'target',
  'parameters',
  'credential_scope',
  'risk',
  'scope_hash',
  'status',
  'created_at',
  'expires_at',
  'one_time',
  'decided_at',
  'decided_by',
] as const;
export const LIVE_APPROVAL_LIST_KEYS = [
  'contract_version',
  'project_id',
  'approvals',
  'truncated',
] as const;
export const LIVE_APPROVAL_RESPONSE_KEYS = ['contract_version', 'approval'] as const;
export const LIVE_APPROVAL_LIST_LIMIT = 256;
export const LIVE_APPROVAL_HASH_CHARS = 64;
export const LIVE_APPROVAL_STATUSES = [
  'pending',
  'approved',
  'denied',
  'invalidated',
  'consumed',
  'expired',
] as const;
export type LiveApprovalStatus = (typeof LIVE_APPROVAL_STATUSES)[number];
export const LIVE_APPROVAL_RISK_LABELS = [
  'R0_observe',
  'R1_low',
  'R2_modify',
  'R3_sensitive',
  'R4_critical',
] as const;
export const LIVE_APPROVAL_DECISIONS = ['approve', 'deny'] as const;
export type LiveApprovalDecision = (typeof LIVE_APPROVAL_DECISIONS)[number];
export const LIVE_APPROVAL_DECISION_BODY_KEYS = ['decision', 'expected_scope_hash'] as const;
export const LIVE_ROUTE_SCOPE_LIST_LIMIT = 256;
export const LIVE_ROUTE_SCOPE_PROVIDER_LIMIT = 32;
export const LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS = 64;
export const LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS = 64;
export const LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS = 128;
export const LIVE_ROUTE_SCOPE_REF_CHARS = 128;
export const LIVE_PIN_APPROVAL_ID_CHARS = 64;
export const LIVE_ROUTE_SCOPES = ['project', 'agent', 'task'] as const;
export type LiveRouteScopeScope = (typeof LIVE_ROUTE_SCOPES)[number];
export const LIVE_ROUTE_MODES = [
  'automatic',
  'quality',
  'balanced',
  'economy',
  'subscription_first',
  'local_first',
  'manual',
  'pinned',
] as const;
export type LiveRouteScopeMode = (typeof LIVE_ROUTE_MODES)[number];
export const LIVE_ROUTE_POLICIES = [
  'local_only',
  'approved_providers',
  'standard',
  'restricted',
  'custom',
] as const;
export type LiveRouteScopePolicy = (typeof LIVE_ROUTE_POLICIES)[number];
export const LIVE_ROUTE_SCOPE_SETTING_KEYS = [
  'scope',
  'scope_ref',
  'route_mode',
  'policy',
  'local_only',
  'allowed_providers',
  'pinned_provider',
  'pinned_model',
  'paid_fallback_authorized',
  'updated_at',
] as const;
export const LIVE_ROUTE_SCOPE_LIST_KEYS = [
  'contract_version',
  'project_id',
  'settings',
  'truncated',
] as const;
export const LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS = [
  'contract_version',
  'action',
  'setting',
] as const;
export const LIVE_ROUTE_SCOPE_SET_BODY_KEYS = [
  'action',
  'scope',
  'scope_ref',
  'route_mode',
  'policy',
  'local_only',
  'allowed_providers',
  'pinned_provider',
  'pinned_model',
  'paid_fallback_authorized',
  'approval_id',
] as const;
export const LIVE_ROUTE_SCOPE_CLEAR_BODY_KEYS = [
  'action',
  'scope',
  'scope_ref',
  'approval_id',
] as const;
export const LIVE_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS = [
  'action',
  'scope',
  'scope_ref',
  'pinned_provider',
  'pinned_model',
] as const;
export const LIVE_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS = [
  'action',
  'scope',
  'scope_ref',
] as const;
export const LIVE_EMERGENCY_STOP_KEYS = [
  'active',
  'version',
  'stop_epoch',
  'last_actor',
  'activated_at',
  'released_at',
  'updated_at',
] as const;
export const LIVE_EMERGENCY_REPORT_RESPONSE_KEYS = [
  'contract_version',
  'emergency_stop',
  'report',
] as const;
export const LIVE_EMERGENCY_REPORT_KEYS = [
  'halted_tasks',
  'halted_triggers',
  'uncertain_effects',
  'truncated',
] as const;
export const LIVE_EMERGENCY_HALTED_TASK_KEYS = [
  'project_id',
  'task_id',
  'status',
  'wait_reason',
  'released',
  'uncertain_effect',
] as const;
export const LIVE_EMERGENCY_TRIGGER_KEYS = ['project_id', 'trigger_id'] as const;
export const LIVE_EMERGENCY_EFFECT_KEYS = [
  'project_id',
  'task_id',
  'idem_key',
  'effect_id',
] as const;
export const LIVE_EMERGENCY_WRITE_RESPONSE_KEYS = ['contract_version', 'emergency_stop'] as const;
export const LIVE_EMERGENCY_RELEASE_BODY_KEYS = ['expected_version', 'selected'] as const;
export const LIVE_EMERGENCY_REPORT_LIMIT = 256;
export const LIVE_EMERGENCY_MAX_SELECTED = 64;
export const LIVE_EMERGENCY_TOKEN_CHARS = 128;

export const LIVE_EXTENSIONS_LIMIT = 256;
export const LIVE_EXTENSIONS_RESPONSE_KEYS = [
  'contract_version',
  'project_id',
  'extensions',
  'truncated',
] as const;
export const LIVE_EXTENSION_KEYS = [
  'extension_id',
  'version',
  'extension_type',
  'name',
  'install_scope',
  'install_state',
  'requested_permissions',
  'credential_names',
  'permission_digest',
  'review_state',
  'project_activation_state',
] as const;
export const LIVE_EXTENSION_PERMISSION_KEYS = ['kind', 'target'] as const;
export const LIVE_EXTENSION_TYPES = [
  'skill',
  'tool',
  'plugin',
  'mcp_server',
  'hook',
  'agent_template',
  'workflow_template',
  'provider_adapter',
  'context_processor',
  'output_filter',
  'knowledge_connector',
  'notification_connector',
  'evaluator',
  'ui_extension',
  'theme',
] as const;
export const LIVE_EXTENSION_PERMISSION_KINDS = [
  'file_read',
  'file_write',
  'network',
  'credential',
  'shell',
  'process',
  'mcp',
  'browser',
  'env',
] as const;
export const LIVE_EXTENSION_INSTALL_SCOPES = ['global', 'project'] as const;
export const LIVE_EXTENSION_INSTALL_STATES = ['installed_disabled', 'disabled'] as const;
export const LIVE_EXTENSION_REVIEW_STATES = ['unreviewed', 'reviewed'] as const;
export const LIVE_EXTENSION_ACTIVATION_STATES = ['active', 'inactive', 'denied'] as const;
export const LIVE_EXTENSION_ID_MAX_CHARS = 64;
export const LIVE_EXTENSION_NAME_MAX_CHARS = 80;
export const LIVE_EXTENSION_PERMISSION_LIMIT = 32;
export const LIVE_EXTENSION_TARGET_MAX_CHARS = 256;
export const LIVE_EXTENSION_CREDENTIAL_LIMIT = 16;
export const LIVE_EXTENSION_CREDENTIAL_MAX_CHARS = 64;
export const LIVE_EXTENSION_DIGEST_CHARS = 64;

export const LIVE_SOURCE_LABEL = 'Live product API';
export const LIVE_ERROR_RESYNC_REQUIRED = 'resync_required';
export const LIVE_ERROR_ALREADY_EXISTS = 'task_already_exists';
export const LIVE_ERROR_INVALID_BODY = 'invalid_body';
export const LIVE_ERROR_VERSION_CONFLICT = 'version_conflict';
export const LIVE_ERROR_INVALID_TRANSITION = 'invalid_transition';
export const LIVE_ERROR_MISSING_CHECKPOINT = 'missing_checkpoint';
export const LIVE_ERROR_CONTROL_BLOCKED = 'control_blocked';
export const LIVE_ERROR_EMERGENCY_STOP_ACTIVE = 'emergency_stop_active';
export const LIVE_ERROR_EMERGENCY_STOP_NOT_RELEASED = 'emergency_stop_not_released';
export const LIVE_ERROR_INVALID_QUERY = 'invalid_query';
export const LIVE_ERROR_SCOPE_MISMATCH = 'scope_mismatch';
export const LIVE_ERROR_APPROVAL_EXPIRED = 'approval_expired';
export const LIVE_ERROR_PIN_APPROVAL_REQUIRED = 'pin_approval_required';
export const LIVE_ERROR_PIN_APPROVAL_MISSING = 'pin_approval_missing';
export const LIVE_ERROR_PIN_APPROVAL_PENDING = 'pin_approval_pending';
export const LIVE_ERROR_PIN_APPROVAL_DENIED = 'pin_approval_denied';
export const LIVE_ERROR_PIN_APPROVAL_EXPIRED = 'pin_approval_expired';
export const LIVE_ERROR_PIN_APPROVAL_CONSUMED = 'pin_approval_consumed';
export const LIVE_ERROR_PIN_APPROVAL_MISMATCH = 'pin_approval_mismatch';
export const LIVE_ERROR_PIN_APPROVAL_NOT_ONE_TIME = 'pin_approval_not_one_time';
export const LIVE_ERROR_PIN_APPROVAL_LIMIT = 'pin_approval_limit';
export const LIVE_GOAL_MAX_CHARS = 512;
export const LIVE_PAYLOAD_INVALID = 'interface_live_payload';
export const LIVE_CONTRACT_VERSION = 'interface_live_contract_version';
export const LIVE_STREAM_PROTOCOL = 'interface_live_stream_protocol';
export const LIVE_STREAM_EVENT_LIMIT = 'interface_live_stream_limit';
export const LIVE_DRAFT_INVALID = 'interface_live_draft';
export const LIVE_GOAL_DRAFT_INVALID = 'interface_live_goal_draft';
export const LIVE_CURSOR_STORE_INVALID = 'interface_live_cursor';
export const LIVE_API_BASE_INVALID = 'interface_live_api_base';

export const LIVE_SSE_BUFFER_MAX_CHARS = 262_144;
export const LIVE_STREAM_MAX_EVENTS = 10_000;
export const LIVE_DRAFT_KEY_PREFIX = 'impkeeper.live.draft.v1';
export const LIVE_DRAFT_MAX_CHARS = 4000;
export const LIVE_GOAL_DRAFT_KEY_PREFIX = 'impkeeper.live.goal.v1';
export const LIVE_CURSOR_KEY_PREFIX = ['impkeeper', 'live', 'cursor', 'v1'].join('.');
export const LIVE_CURSOR_STORE_KEYS = ['version', 'cursor'] as const;
export const LIVE_DEFAULT_RETRY_BASE_MS = 250;
export const LIVE_DEFAULT_RETRY_MAX_MS = 2000;

const TASK_ID_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;
const PROJECT_ID_TOKEN = /^[A-Za-z0-9_-]{1,64}$/;
const CURSOR_TOKEN = /^[A-Za-z0-9._-]{1,512}$/;
const APPROVAL_ID_TOKEN = /^[A-Za-z0-9_.:-]{1,64}$/;
const EMERGENCY_TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;
const APPROVAL_TOKEN = /^[A-Za-z0-9_.:-]{1,128}$/;
const APPROVAL_TASK_TOKEN = /^[A-Za-z0-9_.:-]{0,128}$/;
const APPROVAL_TARGET_TOKEN = /^[A-Za-z0-9_.:/@+-]{1,1024}$/;
const APPROVAL_SCOPE_HASH = /^[0-9a-f]{64}$/;
const ERROR_LABELS: Record<string, { status: number; kind: LiveErrorKind }> = {
  'authentication required': { status: 401, kind: 'auth' },
  'session expired or revoked': { status: 401, kind: 'auth' },
  'invalid or already used enrollment token': { status: 401, kind: 'auth' },
  'too many authentication failures': { status: 429, kind: 'auth' },
  'project not allowed': { status: 403, kind: 'denied' },
  route_not_allowed: { status: 403, kind: 'denied' },
  owner_required: { status: 403, kind: 'denied' },
  'csrf or origin check failed': { status: 403, kind: 'denied' },
  cursor_binding_mismatch: { status: 403, kind: 'protocol' },
  not_found: { status: 404, kind: 'denied' },
  invalid_cursor: { status: 400, kind: 'protocol' },
  invalid_query: { status: 400, kind: 'protocol' },
  invalid_body: { status: 400, kind: 'protocol' },
  'malformed json': { status: 400, kind: 'protocol' },
  task_already_exists: { status: 409, kind: 'protocol' },
  version_conflict: { status: 409, kind: 'protocol' },
  invalid_transition: { status: 409, kind: 'protocol' },
  missing_checkpoint: { status: 409, kind: 'protocol' },
  control_blocked: { status: 409, kind: 'protocol' },
  emergency_stop_active: { status: 409, kind: 'protocol' },
  emergency_stop_not_released: { status: 409, kind: 'protocol' },
  scope_mismatch: { status: 409, kind: 'protocol' },
  approval_expired: { status: 409, kind: 'protocol' },
  result_unsupported: { status: 409, kind: 'protocol' },
  emergency_stop_authority: { status: 409, kind: 'protocol' },
  pin_approval_required: { status: 409, kind: 'protocol' },
  pin_approval_missing: { status: 409, kind: 'protocol' },
  pin_approval_pending: { status: 409, kind: 'protocol' },
  pin_approval_denied: { status: 409, kind: 'protocol' },
  pin_approval_expired: { status: 409, kind: 'protocol' },
  pin_approval_consumed: { status: 409, kind: 'protocol' },
  pin_approval_mismatch: { status: 409, kind: 'protocol' },
  pin_approval_not_one_time: { status: 409, kind: 'protocol' },
  pin_approval_limit: { status: 409, kind: 'protocol' },
  source_unavailable: { status: 503, kind: 'unavailable' },
  emergency_stop_grant_revoke_failed: { status: 503, kind: 'unavailable' },
};

export type LiveErrorKind = 'auth' | 'denied' | 'protocol' | 'unavailable';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function ownKeys(value: Record<string, unknown>): string[] {
  return Object.keys(value).sort();
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const keys = ownKeys(value);
  if (keys.length !== expected.length) {
    return false;
  }
  const sorted = [...expected].sort();
  return keys.every((key, index) => key === sorted[index]);
}

function isSafeNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

export function isLiveProjectToken(value: unknown): value is string {
  return typeof value === 'string' && PROJECT_ID_TOKEN.test(value);
}

export function isLiveTaskToken(value: unknown): value is string {
  return typeof value === 'string' && TASK_ID_TOKEN.test(value);
}

export function isLiveCursorToken(value: unknown): value is string {
  return typeof value === 'string' && CURSOR_TOKEN.test(value);
}

export interface LiveTaskSummary {
  task_id: string;
  status: string;
  step: number;
  version: number;
  attempt: number;
  wait_reason: string | null;
  resume_policy: LiveResumePolicy;
  next_eligible_at: number | null;
  updated_at: number;
}

export interface LiveTaskList {
  project_id: string;
  tasks: LiveTaskSummary[];
  truncated: boolean;
}

export function parseLiveTaskSummary(input: unknown): ParseResult<LiveTaskSummary> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_TASK_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveTaskToken(input.task_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.status !== 'string' ||
    !(TASK_STATUSES as readonly string[]).includes(input.status)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isSafeNonNegativeInteger(input.step) || input.step > 1_000_000) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !isSafeNonNegativeInteger(input.version) ||
    input.version < 1 ||
    input.version > 4_294_967_295
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isSafeNonNegativeInteger(input.attempt) || input.attempt > 4_294_967_295) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const waitReason = input.wait_reason;
  if (
    waitReason !== null &&
    (typeof waitReason !== 'string' || !(WAIT_REASONS as readonly string[]).includes(waitReason))
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.resume_policy !== 'string' ||
    !(LIVE_RESUME_POLICIES as readonly string[]).includes(input.resume_policy)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const nextEligible = input.next_eligible_at;
  if (nextEligible !== null && !isSafeNonNegativeInteger(nextEligible)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isSafeNonNegativeInteger(input.updated_at)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      task_id: input.task_id,
      status: input.status,
      step: input.step,
      version: input.version,
      attempt: input.attempt,
      wait_reason: waitReason,
      resume_policy: input.resume_policy as LiveResumePolicy,
      next_eligible_at: nextEligible,
      updated_at: input.updated_at,
    },
  };
}

export function parseLiveTaskList(
  input: unknown,
  expectedProjectId: string,
): ParseResult<LiveTaskList> {
  if (
    !isRecord(input) ||
    !hasExactKeys(input, ['contract_version', 'project_id', 'tasks', 'truncated'])
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.project_id !== expectedProjectId || !isLiveProjectToken(input.project_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.truncated !== 'boolean' || !Array.isArray(input.tasks)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.tasks.length > LIVE_TASK_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.truncated && input.tasks.length !== LIVE_TASK_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const tasks: LiveTaskSummary[] = [];
  let previous = '';
  for (const raw of input.tasks) {
    const parsed = parseLiveTaskSummary(raw);
    if (!parsed.ok) {
      return parsed;
    }
    if (tasks.length > 0 && parsed.value.task_id <= previous) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    previous = parsed.value.task_id;
    tasks.push(parsed.value);
  }
  return {
    ok: true,
    value: { project_id: input.project_id, tasks, truncated: input.truncated },
  };
}

export function parseLiveTaskDetail(
  input: unknown,
  expected: { projectId: string; taskId: string },
): ParseResult<LiveTaskSummary> {
  if (!isRecord(input) || !hasExactKeys(input, ['contract_version', 'task'])) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  const task = parseLiveTaskSummary(input.task);
  if (!task.ok) {
    return task;
  }
  if (task.value.task_id !== expected.taskId || !isLiveProjectToken(expected.projectId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return task;
}

/**
 * Parses the `201` task-submission response (`contract_version` plus the
 * nine-key task summary). The returned task id must echo the submitted id.
 */
export function parseLiveSubmitResponse(
  input: unknown,
  expectedTaskId: string,
): ParseResult<LiveTaskSummary> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_WRITE_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  const task = parseLiveTaskSummary(input.task);
  if (!task.ok) {
    return task;
  }
  if (!isLiveTaskToken(expectedTaskId) || task.value.task_id !== expectedTaskId) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return task;
}

/**
 * True for any Unicode Cc control character (C0, DEL or C1), including LF and
 * tab, or the U+2028/U+2029 line/paragraph separators. Unicode Cf format
 * characters (for example bidi controls) are not rejected.
 */
function hasForbiddenGoalCharacter(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f) || code === 0x2028 || code === 0x2029) {
      return true;
    }
  }
  return false;
}

/**
 * Validates the contract-version-11 required submission goal before it is
 * sent: 1..=512 Unicode code points whose trimmed text is non-empty, with no
 * Unicode Cc control character and no U+2028/U+2029 line/paragraph separator,
 * matching the Rust `valid_product_goal` / `PRODUCT_MAX_GOAL_CHARS` rule.
 */
export function isLiveGoal(value: unknown): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const length = Array.from(value).length;
  return (
    value.trim().length > 0 &&
    length >= 1 &&
    length <= LIVE_GOAL_MAX_CHARS &&
    !hasForbiddenGoalCharacter(value)
  );
}

/**
 * Merges a parsed task summary (for example a `201` submission response) into
 * a validated task list in ascending task-id order, keeping the 256-entry cap:
 * `truncated` stays true when the list was already truncated or the cap drops
 * an entry. Returns a new object and never mutates the inputs.
 */
export function mergeLiveTask(list: LiveTaskList, task: LiveTaskSummary): LiveTaskList {
  const tasks = list.tasks.filter((entry) => entry.task_id !== task.task_id);
  tasks.push(task);
  tasks.sort((left, right) =>
    left.task_id < right.task_id ? -1 : left.task_id > right.task_id ? 1 : 0,
  );
  const dropped = tasks.length > LIVE_TASK_LIST_LIMIT;
  const capped = dropped ? tasks.slice(0, LIVE_TASK_LIST_LIMIT) : tasks;
  return {
    project_id: list.project_id,
    tasks: capped,
    truncated: list.truncated || dropped,
  };
}

export interface LiveEventFrame {
  contract_version: number;
  cursor: string;
  event: EventEnvelope;
}

export function parseLiveEventFrame(
  input: unknown,
  expected: { projectId: string; taskId: string },
): ParseResult<LiveEventFrame> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_FRAME_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (!isLiveCursorToken(input.cursor)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isRecord(input.event) || !hasExactKeys(input.event, LIVE_EVENT_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.event.schema_version !== EVENT_SCHEMA_VERSION) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const event = parseEventEnvelope(input.event);
  if (!event.ok) {
    return event;
  }
  if (
    event.value.project_id !== expected.projectId ||
    event.value.task_id !== expected.taskId ||
    event.value.seq < 1
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      contract_version: LIVE_PRODUCT_API_CONTRACT_VERSION,
      cursor: input.cursor,
      event: event.value,
    },
  };
}

export interface LiveResyncFrame {
  contract_version: number;
  error: typeof LIVE_ERROR_RESYNC_REQUIRED;
  min_seq: number;
}

export function parseLiveResyncFrame(input: unknown): ParseResult<LiveResyncFrame> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_RESYNC_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (
    input.error !== LIVE_ERROR_RESYNC_REQUIRED ||
    !isSafeNonNegativeInteger(input.min_seq) ||
    input.min_seq < 1
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      contract_version: LIVE_PRODUCT_API_CONTRACT_VERSION,
      error: LIVE_ERROR_RESYNC_REQUIRED,
      min_seq: input.min_seq,
    },
  };
}

export type LiveErrorResponse =
  | { kind: 'resync'; status: 409; minSeq: number }
  | { kind: LiveErrorKind; status: number; error: string };

/**
 * Maps a non-2xx product API response to a fixed client outcome. The body is
 * validated against the documented error labels and exact key sets; anything
 * else fails closed with `interface_live_payload`.
 */
export function parseLiveErrorResponse(
  status: number,
  body: unknown,
): ParseResult<LiveErrorResponse> {
  if (status === 409 && isRecord(body) && hasExactKeys(body, ['error', 'min_seq'])) {
    // The HTTP 409 resync error body carries only `error` and `min_seq`; the
    // `contract_version` key belongs to the SSE resync frame. Other 409 bodies
    // (for example `task_already_exists`) carry only the fixed `error` label.
    if (
      body.error !== LIVE_ERROR_RESYNC_REQUIRED ||
      !isSafeNonNegativeInteger(body.min_seq) ||
      body.min_seq < 1
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    return { ok: true, value: { kind: 'resync', status: 409, minSeq: body.min_seq } };
  }
  if (!isRecord(body) || !hasExactKeys(body, ['error']) || typeof body.error !== 'string') {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const entry = ERROR_LABELS[body.error];
  if (!entry || entry.status !== status) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return { ok: true, value: { kind: entry.kind, status, error: body.error } };
}

export function liveErrorLabel(error: string): string {
  const entry = ERROR_LABELS[error];
  if (!entry) {
    return 'Unexpected response';
  }
  switch (error) {
    case 'authentication required':
      return 'Not signed in';
    case 'session expired or revoked':
      return 'Session expired or revoked';
    case 'invalid or already used enrollment token':
      return 'Enrollment token not accepted (wrong or already used)';
    case 'too many authentication failures':
      return 'Too many authentication attempts';
    case 'project not allowed':
      return 'Project not allowed';
    case 'route_not_allowed':
      return 'Route not allowed';
    case 'owner_required':
      return 'Owner session required';
    case 'csrf or origin check failed':
      return 'Origin or CSRF check failed';
    case 'invalid_body':
    case 'malformed json':
      return 'Request body rejected';
    case 'task_already_exists':
      return 'Task already exists';
    case 'version_conflict':
      return 'Task changed; reload required';
    case 'invalid_transition':
      return 'Task status does not allow this action';
    case 'missing_checkpoint':
      return 'No retained checkpoint for this task';
    case 'control_blocked':
      return 'Refused by a safety guard of this task (for example loop, drift or budget limits)';
    case 'emergency_stop_active':
      return 'Blocked: the emergency stop is active. Release the emergency stop first.';
    case 'emergency_stop_not_released':
      return 'Blocked: the emergency stop halted this task and the release did not include it';
    case 'invalid_query':
      return 'Request query rejected';
    case 'scope_mismatch':
      return 'Approval scope changed; reload required';
    case 'approval_expired':
      return 'Approval expired';
    case 'emergency_stop_authority':
      return 'Approval predates the latest emergency stop; request a fresh approval';
    case 'pin_approval_required':
      return 'Pin change requires an approval';
    case 'pin_approval_missing':
      return 'Pin approval not found';
    case 'pin_approval_pending':
      return 'Pin approval is still pending; decide it in the approval inbox';
    case 'pin_approval_denied':
      return 'Pin approval was denied';
    case 'pin_approval_expired':
      return 'Pin approval expired';
    case 'pin_approval_consumed':
      return 'Pin approval was already consumed';
    case 'pin_approval_mismatch':
      return 'Pin approval does not match this change';
    case 'pin_approval_not_one_time':
      return 'Pin approval is not one-time';
    case 'pin_approval_limit':
      return 'Pin approval limit reached';
    case 'not_found':
      return 'Not found';
    case 'source_unavailable':
      return 'Product API source unavailable';
    case 'emergency_stop_grant_revoke_failed':
      return 'Emergency stop is active, but temporary grants were not all revoked; activate it again';
    default:
      return 'Product API refused the request';
  }
}

/**
 * Fixed approval-decision visible text: a decision `invalid_transition` means
 * the approval is no longer pending rather than the task-control wording, so
 * the route-specific label is mapped here while every other label reuses
 * `liveErrorLabel`.
 */
export function liveApprovalDecisionErrorLabel(error: string): string {
  if (error === LIVE_ERROR_INVALID_TRANSITION) {
    return 'Approval is no longer pending';
  }
  return liveErrorLabel(error);
}

/* ------------------------------------------------------------------ */
/* Server-Sent Events decoding                                         */
/* ------------------------------------------------------------------ */

export interface LiveSseFrame {
  id: string | null;
  event: 'task_event' | 'resync';
  data: string;
}

export interface LiveSseDecoder {
  push(chunk: string): ParseResult<LiveSseFrame[]>;
  finish(): ParseResult<LiveSseFrame[]>;
}

const SSE_FIELD = /^(id|event|data): ?(.*)$/;

function parseSseBlock(block: string): ParseResult<LiveSseFrame> {
  const lines = block.split('\n');
  let id: string | null = null;
  let event: string | null = null;
  let data: string | null = null;
  for (const line of lines) {
    if (line.length === 0) {
      return { ok: false, label: LIVE_STREAM_PROTOCOL };
    }
    const match = SSE_FIELD.exec(line);
    if (!match) {
      return { ok: false, label: LIVE_STREAM_PROTOCOL };
    }
    const [, field, value] = match as unknown as [string, string, string];
    if (field === 'id') {
      if (id !== null || !/^[1-9][0-9]{0,18}$/.test(value)) {
        return { ok: false, label: LIVE_STREAM_PROTOCOL };
      }
      id = value;
    } else if (field === 'event') {
      if (event !== null) {
        return { ok: false, label: LIVE_STREAM_PROTOCOL };
      }
      event = value;
    } else {
      if (data !== null) {
        return { ok: false, label: LIVE_STREAM_PROTOCOL };
      }
      data = value;
    }
  }
  if (event === null || data === null) {
    return { ok: false, label: LIVE_STREAM_PROTOCOL };
  }
  if (event === 'task_event') {
    if (id === null) {
      return { ok: false, label: LIVE_STREAM_PROTOCOL };
    }
    return { ok: true, value: { id, event, data } };
  }
  if (event === 'resync') {
    if (id !== null) {
      return { ok: false, label: LIVE_STREAM_PROTOCOL };
    }
    return { ok: true, value: { id: null, event, data } };
  }
  return { ok: false, label: LIVE_STREAM_PROTOCOL };
}

/**
 * Incremental SSE decoder for the product API wire format. It accepts only
 * the documented `id`/`event`/`data` fields, single-line JSON data and the
 * `task_event` and `resync` event names; any other input fails closed.
 */
export function createSseDecoder(): LiveSseDecoder {
  let buffer = '';
  let failed: string | null = null;

  const drain = (final: boolean): ParseResult<LiveSseFrame[]> => {
    if (failed !== null) {
      return { ok: false, label: failed };
    }
    buffer = buffer.replace(/\r\n/g, '\n');
    const frames: LiveSseFrame[] = [];
    let boundary = buffer.indexOf('\n\n');
    while (boundary !== -1) {
      const block = buffer.slice(0, boundary);
      buffer = buffer.slice(boundary + 2);
      const parsed = parseSseBlock(block);
      if (!parsed.ok) {
        failed = parsed.label;
        return parsed;
      }
      frames.push(parsed.value);
      boundary = buffer.indexOf('\n\n');
    }
    if (final && buffer.length > 0) {
      failed = LIVE_STREAM_PROTOCOL;
      return { ok: false, label: LIVE_STREAM_PROTOCOL };
    }
    return { ok: true, value: frames };
  };

  return {
    push(chunk: string): ParseResult<LiveSseFrame[]> {
      buffer += chunk;
      if (buffer.length > LIVE_SSE_BUFFER_MAX_CHARS) {
        failed = LIVE_STREAM_EVENT_LIMIT;
        return { ok: false, label: LIVE_STREAM_EVENT_LIMIT };
      }
      return drain(false);
    },
    finish(): ParseResult<LiveSseFrame[]> {
      return drain(true);
    },
  };
}

/* ------------------------------------------------------------------ */
/* Read-only stream state machine                                      */
/* ------------------------------------------------------------------ */

export type LiveStreamPhase = 'idle' | 'connecting' | 'live' | 'reconnecting' | 'resync' | 'failed';

export interface LiveStreamSnapshot {
  phase: LiveStreamPhase;
  cursor: string | null;
  lastSeq: number;
  events: LiveEventFrame[];
  resyncMinSeq: number | null;
  failure: string | null;
  attempt: number;
}

export function initialLiveStreamState(): LiveStreamSnapshot {
  return {
    phase: 'idle',
    cursor: null,
    lastSeq: 0,
    events: [],
    resyncMinSeq: null,
    failure: null,
    attempt: 0,
  };
}

export function liveStreamConnecting(state: LiveStreamSnapshot): LiveStreamSnapshot {
  return { ...state, phase: 'connecting', failure: null, resyncMinSeq: null };
}

export function liveStreamOpen(state: LiveStreamSnapshot): LiveStreamSnapshot {
  return { ...state, phase: 'live', failure: null };
}

/**
 * Applies one task event frame. The stored event sequence is global (SQLite
 * AUTOINCREMENT across projects and tasks), so a single task's delivered
 * sequences may be sparse and may start above 1; the reducer requires strictly
 * increasing sequences (a duplicate or out-of-order frame fails closed) and a
 * bounded event list. Gap semantics are defined by the server cursor and
 * resync state, never by skipping a frame on the client.
 */
export function liveStreamFrame(
  state: LiveStreamSnapshot,
  frame: LiveEventFrame,
): ParseResult<LiveStreamSnapshot> {
  if (state.phase !== 'live') {
    return { ok: false, label: LIVE_STREAM_PROTOCOL };
  }
  if (frame.event.seq <= state.lastSeq || frame.event.seq < 1) {
    return { ok: false, label: LIVE_STREAM_PROTOCOL };
  }
  if (state.events.length >= LIVE_STREAM_MAX_EVENTS) {
    return { ok: false, label: LIVE_STREAM_EVENT_LIMIT };
  }
  return {
    ok: true,
    value: {
      ...state,
      cursor: frame.cursor,
      lastSeq: frame.event.seq,
      events: [...state.events, frame],
      resyncMinSeq: null,
      failure: null,
      attempt: 0,
    },
  };
}

export function liveStreamResync(state: LiveStreamSnapshot, minSeq: number): LiveStreamSnapshot {
  return { ...state, phase: 'resync', resyncMinSeq: minSeq, failure: null };
}

export function liveStreamClosed(state: LiveStreamSnapshot): LiveStreamSnapshot {
  return { ...state, phase: 'reconnecting', attempt: state.attempt + 1 };
}

export function liveStreamFailed(state: LiveStreamSnapshot, failure: string): LiveStreamSnapshot {
  return { ...state, phase: 'failed', failure };
}

export function liveStreamRetryDelayMs(attempt: number): number {
  if (!Number.isInteger(attempt) || attempt < 1) {
    return LIVE_DEFAULT_RETRY_BASE_MS;
  }
  const delay = LIVE_DEFAULT_RETRY_BASE_MS * 2 ** (attempt - 1);
  return Math.min(delay, LIVE_DEFAULT_RETRY_MAX_MS);
}

/* ------------------------------------------------------------------ */
/* Same-origin API base and fetch helpers                              */
/* ------------------------------------------------------------------ */

/**
 * The live binding is same-origin only: the API base is the page origin
 * (relative `/api/v1` paths) or an explicit same-origin path prefix without a
 * scheme, host, whitespace or control characters. Cross-origin endpoints are
 * refused rather than silently requiring a CORS change.
 */
export function validateLiveApiBase(base: string): ParseResult<string> {
  if (base === '') {
    return { ok: true, value: '' };
  }
  if (
    base.length > 64 ||
    !base.startsWith('/') ||
    base.startsWith('//') ||
    /[\s\\?#@]/.test(base) ||
    !/^\/[A-Za-z0-9/_-]*$/.test(base)
  ) {
    return { ok: false, label: LIVE_API_BASE_INVALID };
  }
  const trimmed = base.endsWith('/') ? base.slice(0, -1) : base;
  const segments = trimmed.slice(1).split('/');
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) {
    return { ok: false, label: LIVE_API_BASE_INVALID };
  }
  return { ok: true, value: trimmed };
}

function apiPath(base: string, path: string): string {
  return base === '' ? path : `${base}${path}`;
}

export interface LiveFetchOptions {
  fetchImpl?: typeof fetch;
}

export interface LiveEnrollment {
  session_id: string;
  csrf_token: string;
}

export function parseLiveEnrollment(input: unknown): ParseResult<LiveEnrollment> {
  if (!isRecord(input) || !hasExactKeys(input, ['session_id', 'cookie_value', 'csrf_token'])) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.session_id !== 'string' ||
    input.session_id.length === 0 ||
    typeof input.cookie_value !== 'string' ||
    input.cookie_value.length === 0 ||
    typeof input.csrf_token !== 'string' ||
    !/^[A-Za-z0-9._-]{8,256}$/.test(input.csrf_token)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: { session_id: input.session_id, csrf_token: input.csrf_token },
  };
}

/**
 * Enrolls this browser device with the one-time enrollment token in the
 * `X-Enrollment-Token` header (never a URL or body). The session cookie is set
 * by the server as `HttpOnly`; only the session id and CSRF token are
 * returned, and callers keep the CSRF token in memory only.
 */
export async function enrollLiveDevice(input: {
  apiBase: string;
  enrollmentToken: string;
  deviceName?: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveEnrollment> & { failureStatus?: number }> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    input.enrollmentToken.length < 16 ||
    input.enrollmentToken.length > 512 ||
    hasForbiddenControl(input.enrollmentToken) ||
    /[\r\n]/.test(input.enrollmentToken)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const deviceName = input.deviceName ?? '';
  if (deviceName.length > 128 || hasForbiddenControl(deviceName) || /[\r\n]/.test(deviceName)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Enrollment-Token': input.enrollmentToken,
  };
  if (deviceName.length > 0) {
    headers['X-Device-Name'] = deviceName;
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(apiPath(base.value, '/api/v1/auth/enroll'), {
      method: 'POST',
      credentials: 'same-origin',
      headers,
    });
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!response.ok) {
    const mapped = parseLiveErrorResponse(response.status, body.value);
    return mapped.ok && mapped.value.kind !== 'resync'
      ? { ok: false, label: mapped.value.error }
      : { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveEnrollment(body.value);
}

export interface LivePairedSession {
  session_id: string;
  csrf_token: string;
  projects: string[];
}

/**
 * Asks whether this browser is already paired (`GET /api/v1/auth/session`,
 * answered to the service's own page only). The CSRF token is kept in memory.
 */
export async function fetchLivePairedSession(input: {
  apiBase: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LivePairedSession> & { failureStatus?: number }> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(apiPath(base.value, '/api/v1/auth/session'), {
      method: 'GET',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { Accept: 'application/json' },
    });
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  const value = body.ok ? body.value : null;
  if (
    response.status !== 200 ||
    !isRecord(value) ||
    !hasExactKeys(value, ['session_id', 'csrf_token', 'projects']) ||
    typeof value.session_id !== 'string' ||
    value.session_id.length === 0 ||
    typeof value.csrf_token !== 'string' ||
    !/^[A-Za-z0-9._-]{8,256}$/.test(value.csrf_token) ||
    !Array.isArray(value.projects) ||
    !value.projects.every((project) => typeof project === 'string')
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID, failureStatus: response.status };
  }
  return {
    ok: true,
    value: {
      session_id: value.session_id,
      csrf_token: value.csrf_token,
      projects: value.projects as string[],
    },
  };
}

/** Revokes this device's pairing (`POST /api/v1/auth/revoke-session`). */
export async function revokeLiveSession(input: {
  apiBase: string;
  sessionId: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<true>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, '/api/v1/auth/revoke-session'),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify({ session_id: input.sessionId }),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  // 401: the service already refuses this session, so nothing is left to revoke.
  return response.status === 200 || response.status === 401
    ? { ok: true, value: true }
    : { ok: false, label: LIVE_PAYLOAD_INVALID };
}

type JsonBodyResult = { ok: true; value: unknown } | { ok: false; label: string };

export interface LiveToolReport {
  test: string;
  file: string;
  line: number;
}

const LIVE_TOOL_RESULT_KEYS = ['contract_version', 'project_id', 'task_id', 'seq', 'report'];
const LIVE_TOOL_REPORT_KEYS = ['test', 'file', 'line'];

/** The report citation rules of the product API contract. */
function parseLiveToolReport(value: unknown): LiveToolReport | null {
  if (!isRecord(value) || !hasExactKeys(value, LIVE_TOOL_REPORT_KEYS)) {
    return null;
  }
  const { test, file, line } = value;
  if (
    typeof test !== 'string' ||
    !/^[A-Za-z0-9_:]{1,160}$/.test(test) ||
    typeof file !== 'string' ||
    !/^[A-Za-z0-9_./-]{1,160}$/.test(file) ||
    file.split('/').some((part) => part === '' || part === '.' || part === '..') ||
    !isSafeNonNegativeInteger(line) ||
    line < 1 ||
    line > 4_294_967_295
  ) {
    return null;
  }
  return { test, file, line };
}

export const LIVE_TOOL_RESULT_TIMEOUT_MS = 15_000;

/**
 * Reads the result of the effect confirmed by event `seq`. Never retried. A
 * request without an answer is aborted and reported as `network_error`.
 */
export async function fetchLiveToolResult(input: {
  apiBase: string;
  projectId: string;
  taskId: string;
  seq: number;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveToolReport>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveTaskToken(input.taskId) ||
    !isSafeNonNegativeInteger(input.seq)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const abort = new AbortController();
  const timeout = setTimeout(() => abort.abort(), LIVE_TOOL_RESULT_TIMEOUT_MS);
  let response: Response;
  let body: JsonBodyResult;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(
        base.value,
        `/api/v1/projects/${input.projectId}/tasks/${input.taskId}/results/${input.seq}`,
      ),
      {
        method: 'GET',
        credentials: 'same-origin',
        headers: { Accept: 'application/json' },
        signal: abort.signal,
      },
    );
    body = await readJsonBody(response);
  } catch {
    return { ok: false, label: 'network_error' };
  } finally {
    clearTimeout(timeout);
  }
  if (abort.signal.aborted) {
    return { ok: false, label: 'network_error' };
  }
  if (!body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!response.ok) {
    const mapped = parseLiveErrorResponse(response.status, body.value);
    return mapped.ok && mapped.value.kind !== 'resync'
      ? { ok: false, label: mapped.value.error }
      : { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const value = body.value;
  const report =
    isRecord(value) &&
    hasExactKeys(value, LIVE_TOOL_RESULT_KEYS) &&
    value.contract_version === LIVE_PRODUCT_API_CONTRACT_VERSION &&
    value.project_id === input.projectId &&
    value.task_id === input.taskId &&
    value.seq === input.seq
      ? parseLiveToolReport(value.report)
      : null;
  return report ? { ok: true, value: report } : { ok: false, label: LIVE_PAYLOAD_INVALID };
}

async function readJsonBody(response: Response): Promise<JsonBodyResult> {
  let text: string;
  try {
    text = await response.text();
  } catch {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (text.length > 1_000_000) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
}

export async function fetchLiveTaskList(input: {
  apiBase: string;
  projectId: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveTaskList>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (!isLiveProjectToken(input.projectId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/tasks`),
      { method: 'GET', credentials: 'same-origin', headers: { Accept: 'application/json' } },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    if (!body.ok) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const mapped = parseLiveErrorResponse(response.status, body.value);
    if (!mapped.ok) {
      return mapped;
    }
    return {
      ok: false,
      label: mapped.value.kind === 'resync' ? LIVE_PAYLOAD_INVALID : mapped.value.error,
    };
  }
  if (!body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveTaskList(body.value, input.projectId);
}

function mapLiveWriteFailure(status: number, body: JsonBodyResult): { ok: false; label: string } {
  if (!body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const mapped = parseLiveErrorResponse(status, body.value);
  if (!mapped.ok) {
    return mapped;
  }
  return {
    ok: false,
    label: mapped.value.kind === 'resync' ? LIVE_PAYLOAD_INVALID : mapped.value.error,
  };
}

/**
 * Submits one task id and its required bounded goal
 * (`POST /api/v1/projects/{project}/tasks`) with the session CSRF token in the
 * header and the exact-key JSON body. Called only after an explicit
 * confirmation; performs exactly one request and never retries automatically.
 */
export async function submitLiveTask(input: {
  apiBase: string;
  projectId: string;
  taskId: string;
  goal: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveTaskSummary>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveTaskToken(input.taskId) ||
    !isLiveGoal(input.goal) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/tasks`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify({ task_id: input.taskId, goal: input.goal }),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 201 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveSubmitResponse(body.value, input.taskId);
}

/** True only for the control actions this slice offers (`pause`, `stop`, `cancel`, `resume`). */
export function isLiveControlAction(value: unknown): value is LiveControlAction {
  return typeof value === 'string' && (LIVE_CONTROL_ACTIONS as readonly string[]).includes(value);
}

/**
 * Validates a steering note before it is sent: 1..=256 Unicode scalar values
 * with no Unicode control character of any kind (C0, DEL and C1), mirroring
 * the Rust `!note.is_empty() && chars <= PRODUCT_MAX_NOTE_CHARS &&
 * !chars.any(char::is_control)` rule. Whitespace-only notes are accepted by
 * the server, so the client accepts them too. Unpaired UTF-16 surrogates
 * (0xD800..0xDFFF) are not Unicode scalar values, cannot be encoded as UTF-8
 * and are refused by the server's JSON parser, so they fail closed here.
 */
export function isLiveSteerNote(value: unknown): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const chars = Array.from(value);
  if (chars.length === 0 || chars.length > LIVE_NOTE_MAX_CHARS) {
    return false;
  }
  for (const char of chars) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      return false;
    }
    if (code >= 0xd800 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** Validates `from_step` against the accepted `0..=1_000_000` range. */
export function isLiveSteerStep(value: unknown): value is number {
  return (
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= LIVE_STEP_MAX
  );
}

/**
 * Validates `invalidated_steps`: an array of at most `LIVE_STEER_MAX_ITEMS`
 * unique whole step numbers in `0..=LIVE_STEP_MAX`, mirroring the Rust
 * `handle_product_steer` / `validate_steer` item bound, uniqueness rule and
 * step range. The `step >= from_step` rule is checked against the request's
 * own `from_step` by `steerLiveTask`.
 */
export function isLiveSteerInvalidatedSteps(value: unknown): value is number[] {
  if (!Array.isArray(value) || value.length > LIVE_STEER_MAX_ITEMS) {
    return false;
  }
  const seen = new Set<number>();
  for (const step of value) {
    if (
      typeof step !== 'number' ||
      !Number.isSafeInteger(step) ||
      step < 0 ||
      step > LIVE_STEP_MAX ||
      seen.has(step)
    ) {
      return false;
    }
    seen.add(step);
  }
  return true;
}

/**
 * Validates `invalidated_approvals`: an array of at most `LIVE_STEER_MAX_ITEMS`
 * approval-id tokens `[A-Za-z0-9_.:-]` of 1..=64 ASCII bytes, mirroring the
 * Rust `valid_product_control_token` / storage `validate_token` rule. The
 * server accepts duplicate ids in this list, so the client does not refuse
 * them either.
 */
export function isLiveSteerInvalidatedApprovals(value: unknown): value is string[] {
  if (!Array.isArray(value) || value.length > LIVE_STEER_MAX_ITEMS) {
    return false;
  }
  return value.every((id) => isLiveApprovalToken(id));
}

/** Validates `expected_version` against the accepted `1..=1_000_000` range. */
export function isLiveExpectedVersion(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= LIVE_EXPECTED_VERSION_MAX
  );
}

/**
 * Parses the `200` task-control response (`contract_version` plus the
 * nine-key task summary). The control route returns the same exact shape as
 * the task-submission response, so the parser is shared; the returned task id
 * must echo the task in the control path.
 */
export function parseLiveControlResponse(
  input: unknown,
  expectedTaskId: string,
): ParseResult<LiveTaskSummary> {
  return parseLiveSubmitResponse(input, expectedTaskId);
}

/**
 * Sends one explicit task control action (`pause`, `stop`, `cancel` or `resume`) to
 * `POST /api/v1/projects/{project}/tasks/{task}/control` with the exact-key
 * JSON body `{action, expected_version}`, the session `X-CSRF-Token` header
 * and same-origin credentials. Pause is sent without a checkpoint; the helper performs
 * exactly one request per explicit call and never retries automatically.
 */
export async function controlLiveTask(input: {
  apiBase: string;
  projectId: string;
  taskId: string;
  action: LiveControlAction;
  expectedVersion: number;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveTaskSummary>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveTaskToken(input.taskId) ||
    !isLiveControlAction(input.action) ||
    !isLiveExpectedVersion(input.expectedVersion) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/tasks/${input.taskId}/control`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify({
          action: input.action,
          expected_version: input.expectedVersion,
        }),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveControlResponse(body.value, input.taskId);
}

/**
 * Parses the `200` steering response (`contract_version` plus the nine-key
 * task summary). The steer route returns the same exact shape as the
 * task-submission and control responses, so the parser is shared; the
 * returned task id must echo the task in the steer path.
 */
export function parseLiveSteerResponse(
  input: unknown,
  expectedTaskId: string,
): ParseResult<LiveTaskSummary> {
  return parseLiveControlResponse(input, expectedTaskId);
}

/**
 * Sends one explicit steering request to
 * `POST /api/v1/projects/{project}/tasks/{task}/steer` with the exact-key
 * JSON body `{expected_version, from_step, invalidated_steps,
 * invalidated_approvals}` plus `note` only when a note is present (an absent
 * `note` key means "no note"; an explicit `null` is refused by the server),
 * the session `X-CSRF-Token` header and same-origin credentials. The note,
 * expected version, from step and both invalidation lists are validated
 * before any request, including `step >= from_step` and the rule that at
 * least one of note, invalidated step or invalidated approval is present; the
 * helper performs exactly one request per explicit call and never retries
 * automatically.
 */
export async function steerLiveTask(input: {
  apiBase: string;
  projectId: string;
  taskId: string;
  expectedVersion: number;
  fromStep: number;
  note?: string;
  invalidatedSteps?: number[];
  invalidatedApprovals?: string[];
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveTaskSummary>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  const steps = input.invalidatedSteps ?? [];
  const approvals = input.invalidatedApprovals ?? [];
  const note = input.note;
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveTaskToken(input.taskId) ||
    !isLiveExpectedVersion(input.expectedVersion) ||
    !isLiveSteerStep(input.fromStep) ||
    !isLiveSteerInvalidatedSteps(steps) ||
    !isLiveSteerInvalidatedApprovals(approvals) ||
    (note !== undefined && !isLiveSteerNote(note)) ||
    steps.some((step) => step < input.fromStep) ||
    (steps.length === 0 && approvals.length === 0 && note === undefined) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const payload: Record<string, unknown> = {
    expected_version: input.expectedVersion,
    from_step: input.fromStep,
    invalidated_steps: steps,
    invalidated_approvals: approvals,
  };
  if (note !== undefined) {
    payload.note = note;
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/tasks/${input.taskId}/steer`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify(payload),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveSteerResponse(body.value, input.taskId);
}

/**
 * Validates an approval-id token `[A-Za-z0-9_.:-]` of 1..=64 characters,
 * mirroring the Rust approval route path token rule.
 */
export function isLiveApprovalToken(value: unknown): value is string {
  return typeof value === 'string' && APPROVAL_ID_TOKEN.test(value);
}

/** True only for the fixed approval decision values (`approve`, `deny`). */
export function isLiveApprovalDecision(value: unknown): value is LiveApprovalDecision {
  return (
    typeof value === 'string' && (LIVE_APPROVAL_DECISIONS as readonly string[]).includes(value)
  );
}

/** Validates the lowercase hexadecimal approval scope hash (64 characters). */
export function isLiveApprovalScopeHash(value: unknown): value is string {
  return typeof value === 'string' && APPROVAL_SCOPE_HASH.test(value);
}

export interface LiveApprovalSummary {
  approval_id: string;
  project_id: string;
  task_id: string;
  tool: string;
  operation: string;
  target: string;
  parameters: Record<string, unknown>;
  credential_scope: string[];
  risk: string;
  scope_hash: string;
  status: LiveApprovalStatus;
  created_at: number;
  expires_at: number | null;
  one_time: boolean;
  decided_at: number | null;
  decided_by: string | null;
}

export interface LiveApprovalList {
  project_id: string;
  approvals: LiveApprovalSummary[];
  truncated: boolean;
}

const APPROVAL_PARAMETERS_MAX_BYTES = 65_536;
const APPROVAL_CREDENTIAL_SCOPE_MAX_ITEMS = 32;
const APPROVAL_CREDENTIAL_SCOPE_MAX_BYTES = 4_096;

/** Serialized UTF-8 byte length, mirroring the Rust `String::len` bounds. */
function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * Parses the exact sixteen-key approval summary returned by the approval
 * inbox and decision routes. Every field bound mirrors the accepted Rust
 * product API contract version 12 shape: tokens, a JSON object `parameters`
 * within the storage byte bound, an array of at most 32 credential-scope
 * tokens within the storage aggregate byte bound, the fixed risk labels, a
 * 64-character lowercase hexadecimal `scope_hash`, the six fixed statuses,
 * integer timestamps and `decided_at`/`decided_by` set only for a decided
 * approval (`decided_by` only for an approval). Both serialized bounds are
 * measured in UTF-8 bytes, matching the storage validation of
 * `MAX_APPROVAL_PARAMETERS_BYTES` and `MAX_APPROVAL_CREDENTIAL_SCOPE_BYTES`.
 */
export function parseLiveApprovalSummary(input: unknown): ParseResult<LiveApprovalSummary> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_APPROVAL_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveApprovalToken(input.approval_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveProjectToken(input.project_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.task_id !== 'string' || !APPROVAL_TASK_TOKEN.test(input.task_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.tool !== 'string' || !APPROVAL_TOKEN.test(input.tool)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.operation !== 'string' || !APPROVAL_TOKEN.test(input.operation)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.target !== 'string' || !APPROVAL_TARGET_TOKEN.test(input.target)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isRecord(input.parameters)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let serializedParameters: string;
  try {
    serializedParameters = JSON.stringify(input.parameters);
  } catch {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof serializedParameters !== 'string') {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const parameterBytes = utf8ByteLength(serializedParameters);
  if (parameterBytes < 2 || parameterBytes > APPROVAL_PARAMETERS_MAX_BYTES) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !Array.isArray(input.credential_scope) ||
    input.credential_scope.length > APPROVAL_CREDENTIAL_SCOPE_MAX_ITEMS
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const credentialScope: string[] = [];
  for (const item of input.credential_scope) {
    if (typeof item !== 'string' || !APPROVAL_TOKEN.test(item)) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    credentialScope.push(item);
  }
  if (utf8ByteLength(JSON.stringify(credentialScope)) > APPROVAL_CREDENTIAL_SCOPE_MAX_BYTES) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.risk !== 'string' ||
    !(LIVE_APPROVAL_RISK_LABELS as readonly string[]).includes(input.risk)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveApprovalScopeHash(input.scope_hash)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.status !== 'string' ||
    !(LIVE_APPROVAL_STATUSES as readonly string[]).includes(input.status)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isSafeNonNegativeInteger(input.created_at)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const expiresAt = input.expires_at;
  if (expiresAt !== null && !isSafeNonNegativeInteger(expiresAt)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.one_time !== 'boolean') {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const decidedAt = input.decided_at;
  const decidedBy = input.decided_by;
  if (input.status === 'approved') {
    if (
      !isSafeNonNegativeInteger(decidedAt) ||
      typeof decidedBy !== 'string' ||
      !APPROVAL_TOKEN.test(decidedBy)
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
  } else if (input.status === 'denied') {
    if (!isSafeNonNegativeInteger(decidedAt) || decidedBy !== null) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
  } else if (decidedAt !== null || decidedBy !== null) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      approval_id: input.approval_id,
      project_id: input.project_id,
      task_id: input.task_id,
      tool: input.tool,
      operation: input.operation,
      target: input.target,
      parameters: input.parameters,
      credential_scope: credentialScope,
      risk: input.risk,
      scope_hash: input.scope_hash,
      status: input.status as LiveApprovalStatus,
      created_at: input.created_at,
      expires_at: expiresAt,
      one_time: input.one_time,
      decided_at: decidedAt,
      decided_by: decidedBy,
    },
  };
}

/**
 * Parses the `200` approval inbox response (`{contract_version, project_id,
 * approvals, truncated}`): exact keys, the project echo must equal the
 * requested project, every summary must belong to that project and be
 * `pending` (the route returns pending approvals only), approvals are strictly
 * ascending by `approval_id` without duplicates, at most 256 entries and
 * `truncated: true` only with 256 entries.
 */
export function parseLiveApprovalList(
  input: unknown,
  expectedProjectId: string,
): ParseResult<LiveApprovalList> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_APPROVAL_LIST_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.project_id !== expectedProjectId || !isLiveProjectToken(input.project_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.truncated !== 'boolean' || !Array.isArray(input.approvals)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.approvals.length > LIVE_APPROVAL_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.truncated && input.approvals.length !== LIVE_APPROVAL_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const approvals: LiveApprovalSummary[] = [];
  let previous = '';
  for (const raw of input.approvals) {
    const parsed = parseLiveApprovalSummary(raw);
    if (!parsed.ok) {
      return parsed;
    }
    if (parsed.value.project_id !== input.project_id) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (parsed.value.status !== 'pending') {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (approvals.length > 0 && parsed.value.approval_id <= previous) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    previous = parsed.value.approval_id;
    approvals.push(parsed.value);
  }
  return {
    ok: true,
    value: { project_id: input.project_id, approvals, truncated: input.truncated },
  };
}

/**
 * Parses the `200` approval decision response (`{contract_version, approval}`).
 * The returned approval id must echo the decision path approval, the project
 * must match the decision path project and the status must be `approved` or
 * `denied`.
 */
export function parseLiveApprovalDecisionResponse(
  input: unknown,
  expected: { projectId: string; approvalId: string },
): ParseResult<LiveApprovalSummary> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_APPROVAL_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  const approval = parseLiveApprovalSummary(input.approval);
  if (!approval.ok) {
    return approval;
  }
  if (!isLiveProjectToken(expected.projectId) || !isLiveApprovalToken(expected.approvalId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    approval.value.approval_id !== expected.approvalId ||
    approval.value.project_id !== expected.projectId
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (approval.value.status !== 'approved' && approval.value.status !== 'denied') {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return approval;
}

/**
 * Reads the pending approval inbox (`GET /api/v1/projects/{project}/approvals`)
 * with same-origin credentials, `Accept: application/json` and no request
 * parameters. Reading the inbox never authorizes anything; the helper performs
 * exactly one request and never retries automatically.
 */
export async function listLiveApprovals(input: {
  apiBase: string;
  projectId: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveApprovalList>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (!isLiveProjectToken(input.projectId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/approvals`),
      { method: 'GET', credentials: 'same-origin', headers: { Accept: 'application/json' } },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    if (!body.ok) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const mapped = parseLiveErrorResponse(response.status, body.value);
    if (!mapped.ok) {
      return mapped;
    }
    return {
      ok: false,
      label: mapped.value.kind === 'resync' ? LIVE_PAYLOAD_INVALID : mapped.value.error,
    };
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveApprovalList(body.value, input.projectId);
}

export interface LiveExtensionPermission {
  kind: string;
  target: string;
}

export interface LiveExtension {
  extension_id: string;
  version: string;
  extension_type: string;
  name: string;
  install_scope: string;
  install_state: string;
  requested_permissions: LiveExtensionPermission[];
  credential_names: string[];
  permission_digest: string;
  review_state: string;
  project_activation_state: string;
}

export interface LiveExtensionsList {
  project_id: string;
  extensions: LiveExtension[];
  truncated: boolean;
}

const EXTENSION_ID_TOKEN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const EXTENSION_TARGET_TOKEN = /^[A-Za-z0-9._:/*@%=,+~-]{1,256}$/;
const EXTENSION_CREDENTIAL_TOKEN = /^[A-Za-z0-9_][A-Za-z0-9._:-]{0,63}$/;
const EXTENSION_DIGEST_TOKEN = /^[0-9a-f]{64}$/;
const EXTENSION_SEMVER_PART = /^(0|[1-9][0-9]{0,8})$/;

function isValidLiveSemver(value: unknown): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const parts = value.split('.');
  return (
    parts.length === 3 &&
    parts.every((part) => EXTENSION_SEMVER_PART.test(part) && Number(part) <= 999_999_999)
  );
}

function hasControlCharacters(value: string): boolean {
  for (const character of value) {
    const code = character.codePointAt(0)!;
    if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) {
      return true;
    }
  }
  return false;
}

function isExtensionText(value: unknown, maxChars: number): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    [...value].length <= maxChars &&
    !hasControlCharacters(value) &&
    value.trim() === value
  );
}

/**
 * Parses the exact eleven-key contract-version-13 extension overview row.
 * Mirrors the Rust route gate: extension id grammar, `major.minor.patch`
 * semantic version, the fifteen WP09 extension types, a bounded trimmed
 * control-free name, install scope and state enums, at most 32 requested
 * permissions strictly sorted by permission-kind order then target, at most
 * 16 strictly ascending credential names, a 64-lowercase-hex permission
 * digest, and the review and project activation state enums.
 */
export function parseLiveExtension(input: unknown): ParseResult<LiveExtension> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EXTENSION_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.extension_id !== 'string' || !EXTENSION_ID_TOKEN.test(input.extension_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isValidLiveSemver(input.version)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.extension_type !== 'string' ||
    !(LIVE_EXTENSION_TYPES as readonly string[]).includes(input.extension_type)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isExtensionText(input.name, LIVE_EXTENSION_NAME_MAX_CHARS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.install_scope !== 'string' ||
    !(LIVE_EXTENSION_INSTALL_SCOPES as readonly string[]).includes(input.install_scope)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.install_state !== 'string' ||
    !(LIVE_EXTENSION_INSTALL_STATES as readonly string[]).includes(input.install_state)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !Array.isArray(input.requested_permissions) ||
    input.requested_permissions.length > LIVE_EXTENSION_PERMISSION_LIMIT
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const permissions: LiveExtensionPermission[] = [];
  let previousPermission: [number, string] | null = null;
  for (const raw of input.requested_permissions) {
    if (!isRecord(raw) || !hasExactKeys(raw, LIVE_EXTENSION_PERMISSION_KEYS)) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (typeof raw.kind !== 'string' || typeof raw.target !== 'string') {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const rank = (LIVE_EXTENSION_PERMISSION_KINDS as readonly string[]).indexOf(raw.kind);
    if (rank < 0) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (raw.target.length === 0 || !EXTENSION_TARGET_TOKEN.test(raw.target)) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (
      previousPermission !== null &&
      (rank < previousPermission[0] ||
        (rank === previousPermission[0] && raw.target <= previousPermission[1]))
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    previousPermission = [rank, raw.target];
    permissions.push({ kind: raw.kind, target: raw.target });
  }
  if (
    !Array.isArray(input.credential_names) ||
    input.credential_names.length > LIVE_EXTENSION_CREDENTIAL_LIMIT
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const credentialNames: string[] = [];
  let previousCredential: string | null = null;
  for (const raw of input.credential_names) {
    if (typeof raw !== 'string' || !EXTENSION_CREDENTIAL_TOKEN.test(raw)) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (previousCredential !== null && raw <= previousCredential) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    previousCredential = raw;
    credentialNames.push(raw);
  }
  if (
    typeof input.permission_digest !== 'string' ||
    input.permission_digest.length !== LIVE_EXTENSION_DIGEST_CHARS ||
    !EXTENSION_DIGEST_TOKEN.test(input.permission_digest)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.review_state !== 'string' ||
    !(LIVE_EXTENSION_REVIEW_STATES as readonly string[]).includes(input.review_state)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.project_activation_state !== 'string' ||
    !(LIVE_EXTENSION_ACTIVATION_STATES as readonly string[]).includes(
      input.project_activation_state,
    )
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      extension_id: input.extension_id,
      version: input.version,
      extension_type: input.extension_type,
      name: input.name,
      install_scope: input.install_scope,
      install_state: input.install_state,
      requested_permissions: permissions,
      credential_names: credentialNames,
      permission_digest: input.permission_digest,
      review_state: input.review_state,
      project_activation_state: input.project_activation_state,
    },
  };
}

/**
 * Parses the `200` extensions listing response (`{contract_version, project_id,
 * extensions, truncated}`): exact keys, the project echo must equal the
 * requested project, at most 256 rows with no duplicate
 * `(extension_id, version, install_scope)` identity and `truncated: true` only
 * at 256 rows.
 */
export function parseLiveExtensionsList(
  input: unknown,
  expectedProjectId: string,
): ParseResult<LiveExtensionsList> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EXTENSIONS_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.project_id !== expectedProjectId || !isLiveProjectToken(input.project_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.truncated !== 'boolean' || !Array.isArray(input.extensions)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.extensions.length > LIVE_EXTENSIONS_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.truncated && input.extensions.length !== LIVE_EXTENSIONS_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const extensions: LiveExtension[] = [];
  const seen = new Set<string>();
  for (const raw of input.extensions) {
    const parsed = parseLiveExtension(raw);
    if (!parsed.ok) {
      return parsed;
    }
    const identity = `${parsed.value.extension_id}\u0000${parsed.value.version}\u0000${parsed.value.install_scope}`;
    if (seen.has(identity)) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    seen.add(identity);
    extensions.push(parsed.value);
  }
  return {
    ok: true,
    value: { project_id: input.project_id, extensions, truncated: input.truncated },
  };
}

/**
 * Reads the project's live extension overview (`GET
 * /api/v1/projects/{project}/extensions`) with same-origin credentials,
 * `Accept: application/json` and no request parameters. The project token is
 * validated before any request; the helper performs exactly one request per
 * explicit call and never retries automatically.
 */
export async function listLiveExtensions(input: {
  apiBase: string;
  projectId: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveExtensionsList>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (!isLiveProjectToken(input.projectId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/extensions`),
      { method: 'GET', credentials: 'same-origin', headers: { Accept: 'application/json' } },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    if (!body.ok) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const mapped = parseLiveErrorResponse(response.status, body.value);
    if (!mapped.ok) {
      return mapped;
    }
    return {
      ok: false,
      label: mapped.value.kind === 'resync' ? LIVE_PAYLOAD_INVALID : mapped.value.error,
    };
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveExtensionsList(body.value, input.projectId);
}

/**
 * Sends one explicit owner approval decision to
 * `POST /api/v1/projects/{project}/approvals/{approval}/decision` with the
 * exact-key JSON body `{decision, expected_scope_hash}`, same-origin
 * credentials, `Accept`/`Content-Type: application/json` and the in-memory
 * `X-CSRF-Token` header. The decision, scope hash and approval token are
 * validated before any request; the helper requires the documented `200`
 * success status, performs exactly one request per explicit call and never
 * retries automatically.
 */
export async function decideLiveApproval(input: {
  apiBase: string;
  projectId: string;
  approvalId: string;
  decision: LiveApprovalDecision;
  expectedScopeHash: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveApprovalSummary>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveApprovalToken(input.approvalId) ||
    !isLiveApprovalDecision(input.decision) ||
    !isLiveApprovalScopeHash(input.expectedScopeHash) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(
        base.value,
        `/api/v1/projects/${input.projectId}/approvals/${input.approvalId}/decision`,
      ),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify({
          decision: input.decision,
          expected_scope_hash: input.expectedScopeHash,
        }),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveApprovalDecisionResponse(body.value, {
    projectId: input.projectId,
    approvalId: input.approvalId,
  });
}

/** True only for the accepted route-scope scope values (`project`, `agent`, `task`). */
export function isLiveRouteScopeScope(value: unknown): value is LiveRouteScopeScope {
  return typeof value === 'string' && (LIVE_ROUTE_SCOPES as readonly string[]).includes(value);
}

/** True only for the accepted route-mode values. */
export function isLiveRouteScopeMode(value: unknown): value is LiveRouteScopeMode {
  return typeof value === 'string' && (LIVE_ROUTE_MODES as readonly string[]).includes(value);
}

/** True only for the accepted route-scope policy values. */
export function isLiveRouteScopePolicy(value: unknown): value is LiveRouteScopePolicy {
  return typeof value === 'string' && (LIVE_ROUTE_POLICIES as readonly string[]).includes(value);
}

/**
 * Validates a route-scope token: 1..=max characters, ASCII alphanumeric or
 * `_`, `-`, `.` or `:` only. Non-ASCII input is refused, mirroring the Rust
 * `valid_product_route_scope_token` byte/character rule.
 */
export function isLiveRouteScopeToken(value: unknown, maxChars: number): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const chars = Array.from(value);
  if (chars.length === 0 || chars.length > maxChars) {
    return false;
  }
  for (const char of chars) {
    const code = char.codePointAt(0) ?? 0;
    const allowed =
      (code >= 0x30 && code <= 0x39) ||
      (code >= 0x41 && code <= 0x5a) ||
      (code >= 0x61 && code <= 0x7a) ||
      code === 0x5f ||
      code === 0x2d ||
      code === 0x2e ||
      code === 0x3a;
    if (!allowed) {
      return false;
    }
  }
  return true;
}

export interface LiveRouteScopeSetting {
  scope: LiveRouteScopeScope;
  scope_ref: string;
  route_mode: LiveRouteScopeMode;
  policy: LiveRouteScopePolicy;
  local_only: boolean;
  allowed_providers: string[] | null;
  pinned_provider: string | null;
  pinned_model: string | null;
  paid_fallback_authorized: boolean | null;
  updated_at: number;
}

export interface LiveRouteScopeList {
  project_id: string;
  settings: LiveRouteScopeSetting[];
  truncated: boolean;
}

/**
 * Parses the exact ten-key stored route-scope setting row fail-closed. A
 * `project` scope row must reference the authorized project itself; provider
 * lists are at most 32 unique bounded tokens; pin tokens and the booleans
 * are null or bounded. `updated_at` must be a non-negative safe integer.
 */
export function parseLiveRouteScopeSetting(
  input: unknown,
  expectedProjectId: string,
): ParseResult<LiveRouteScopeSetting> {
  if (
    !isRecord(input) ||
    !hasExactKeys(input, LIVE_ROUTE_SCOPE_SETTING_KEYS) ||
    !isLiveProjectToken(expectedProjectId)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveRouteScopeScope(input.scope)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !isLiveRouteScopeToken(input.scope_ref, LIVE_ROUTE_SCOPE_REF_CHARS) ||
    (input.scope === 'project' && input.scope_ref !== expectedProjectId)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveRouteScopeMode(input.route_mode) || !isLiveRouteScopePolicy(input.policy)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.local_only !== 'boolean') {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let allowedProviders: string[] | null;
  if (input.allowed_providers === null) {
    allowedProviders = null;
  } else if (Array.isArray(input.allowed_providers)) {
    if (input.allowed_providers.length > LIVE_ROUTE_SCOPE_PROVIDER_LIMIT) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const seen: string[] = [];
    for (const item of input.allowed_providers) {
      if (
        !isLiveRouteScopeToken(item, LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS) ||
        seen.includes(item)
      ) {
        return { ok: false, label: LIVE_PAYLOAD_INVALID };
      }
      seen.push(item);
    }
    allowedProviders = seen;
  } else {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let pinnedProvider: string | null;
  if (input.pinned_provider === null) {
    pinnedProvider = null;
  } else if (isLiveRouteScopeToken(input.pinned_provider, LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS)) {
    pinnedProvider = input.pinned_provider;
  } else {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let pinnedModel: string | null;
  if (input.pinned_model === null) {
    pinnedModel = null;
  } else if (isLiveRouteScopeToken(input.pinned_model, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS)) {
    pinnedModel = input.pinned_model;
  } else {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let paidFallback: boolean | null;
  if (input.paid_fallback_authorized === null) {
    paidFallback = null;
  } else if (typeof input.paid_fallback_authorized === 'boolean') {
    paidFallback = input.paid_fallback_authorized;
  } else {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isSafeNonNegativeInteger(input.updated_at)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      scope: input.scope,
      scope_ref: input.scope_ref,
      route_mode: input.route_mode,
      policy: input.policy,
      local_only: input.local_only,
      allowed_providers: allowedProviders,
      pinned_provider: pinnedProvider,
      pinned_model: pinnedModel,
      paid_fallback_authorized: paidFallback,
      updated_at: input.updated_at,
    },
  };
}

/**
 * Parses the `200` route-scope listing response (`{contract_version,
 * project_id, settings, truncated}`): exact keys, the project echo equal to
 * the requested project, at most 256 rows in strictly ascending
 * `(scope, scope_ref)` ASCII order without duplicates, and `truncated: true`
 * only with 256 rows.
 */
export function parseLiveRouteScopeList(
  input: unknown,
  expectedProjectId: string,
): ParseResult<LiveRouteScopeList> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_ROUTE_SCOPE_LIST_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.project_id !== expectedProjectId || !isLiveProjectToken(input.project_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (typeof input.truncated !== 'boolean' || !Array.isArray(input.settings)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.settings.length > LIVE_ROUTE_SCOPE_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.truncated && input.settings.length !== LIVE_ROUTE_SCOPE_LIST_LIMIT) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const settings: LiveRouteScopeSetting[] = [];
  let previousScope = '';
  let previousRef = '';
  for (const raw of input.settings) {
    const parsed = parseLiveRouteScopeSetting(raw, expectedProjectId);
    if (!parsed.ok) {
      return parsed;
    }
    const { scope, scope_ref: scopeRef } = parsed.value;
    if (
      settings.length > 0 &&
      (scope < previousScope || (scope === previousScope && scopeRef <= previousRef))
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    previousScope = scope;
    previousRef = scopeRef;
    settings.push(parsed.value);
  }
  return {
    ok: true,
    value: { project_id: input.project_id, settings, truncated: input.truncated },
  };
}

/**
 * Parses the `200` route-scope set response (`{contract_version, action:
 * "set", setting: <ten-key row>}`) with the requested scope and scope_ref
 * echoed by the returned setting.
 */
export function parseLiveRouteScopeSetResponse(
  input: unknown,
  expected: { projectId: string; scope: LiveRouteScopeScope; scopeRef: string },
): ParseResult<LiveRouteScopeSetting> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.action !== 'set' || !isRouteScopeEchoExpected(expected)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const setting = parseLiveRouteScopeSetting(input.setting, expected.projectId);
  if (!setting.ok) {
    return setting;
  }
  if (setting.value.scope !== expected.scope || setting.value.scope_ref !== expected.scopeRef) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return setting;
}

/**
 * Parses the `200` route-scope clear response (`{contract_version, action:
 * "clear", setting: <ten-key row> | null}`); when a removed row is returned
 * its scope and scope_ref must echo the request.
 */
export function parseLiveRouteScopeClearResponse(
  input: unknown,
  expected: { projectId: string; scope: LiveRouteScopeScope; scopeRef: string },
): ParseResult<LiveRouteScopeSetting | null> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (input.action !== 'clear' || !isRouteScopeEchoExpected(expected)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.setting === null) {
    return { ok: true, value: null };
  }
  const setting = parseLiveRouteScopeSetting(input.setting, expected.projectId);
  if (!setting.ok) {
    return setting;
  }
  if (setting.value.scope !== expected.scope || setting.value.scope_ref !== expected.scopeRef) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return setting;
}

function isRouteScopeEchoExpected(expected: {
  projectId: string;
  scope: LiveRouteScopeScope;
  scopeRef: string;
}): boolean {
  return (
    isLiveProjectToken(expected.projectId) &&
    isLiveRouteScopeScope(expected.scope) &&
    isLiveRouteScopeToken(expected.scopeRef, LIVE_ROUTE_SCOPE_REF_CHARS) &&
    (expected.scope !== 'project' || expected.scopeRef === expected.projectId)
  );
}

/**
 * Parses the `200` pin-approval request response (`{contract_version,
 * approval}`) reusing the accepted sixteen-key approval summary parser and
 * requiring the pending one-time pin-change invariants bound to the requested
 * project, scope reference and pin pair.
 */
export function parseLivePinApprovalResponse(
  input: unknown,
  expected: {
    projectId: string;
    scope: LiveRouteScopeScope;
    scopeRef: string;
    pinnedProvider: string | null;
    pinnedModel: string | null;
  },
): ParseResult<LiveApprovalSummary> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_APPROVAL_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  if (!isRouteScopeEchoExpected(expected)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    expected.pinnedProvider !== null &&
    !isLiveRouteScopeToken(expected.pinnedProvider, LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    expected.pinnedModel !== null &&
    !isLiveRouteScopeToken(expected.pinnedModel, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const approval = parseLiveApprovalSummary(input.approval);
  if (!approval.ok) {
    return approval;
  }
  const value = approval.value;
  if (
    value.project_id !== expected.projectId ||
    value.status !== 'pending' ||
    !value.one_time ||
    value.expires_at !== null ||
    value.decided_at !== null ||
    value.decided_by !== null ||
    value.tool !== 'route_scope' ||
    value.operation !== 'pin_change' ||
    value.target !== `${expected.scope}:${expected.scopeRef}` ||
    value.risk !== 'R2_modify' ||
    value.credential_scope.length !== 0 ||
    !isRecord(value.parameters) ||
    !hasExactKeys(value.parameters, ['scope', 'scope_ref', 'pinned_provider', 'pinned_model']) ||
    value.parameters.scope !== expected.scope ||
    value.parameters.scope_ref !== expected.scopeRef ||
    value.parameters.pinned_provider !== expected.pinnedProvider ||
    value.parameters.pinned_model !== expected.pinnedModel
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return approval;
}

/**
 * Reads the stored route-scope setting listing
 * (`GET /api/v1/projects/{project}/route-scope`) with same-origin
 * credentials, `Accept: application/json` and no request parameters. The
 * helper performs exactly one request per explicit call and never retries
 * automatically.
 */
export async function listLiveRouteScope(input: {
  apiBase: string;
  projectId: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveRouteScopeList>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (!isLiveProjectToken(input.projectId)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/route-scope`),
      { method: 'GET', credentials: 'same-origin', headers: { Accept: 'application/json' } },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    if (!body.ok) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    const mapped = parseLiveErrorResponse(response.status, body.value);
    if (!mapped.ok) {
      return mapped;
    }
    return {
      ok: false,
      label: mapped.value.kind === 'resync' ? LIVE_PAYLOAD_INVALID : mapped.value.error,
    };
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveRouteScopeList(body.value, input.projectId);
}

export interface LiveRouteScopeSetInput {
  apiBase: string;
  projectId: string;
  scope: LiveRouteScopeScope;
  scopeRef: string;
  routeMode: LiveRouteScopeMode;
  policy: LiveRouteScopePolicy;
  localOnly: boolean;
  allowedProviders?: string[] | null;
  pinnedProvider?: string | null;
  pinnedModel?: string | null;
  paidFallbackAuthorized?: boolean | null;
  approvalId?: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}

/**
 * Sends one explicit route-scope set request to
 * `POST /api/v1/projects/{project}/route-scope` with the exact-key JSON body
 * containing `action: "set"`, the six required keys and only the optional
 * keys actually supplied (`approval_id` only when non-empty; explicit `null`
 * only for the four nullable optionals), same-origin credentials,
 * `Accept`/`Content-Type: application/json` and the in-memory `X-CSRF-Token`
 * header. Values are validated before any request; the helper performs
 * exactly one request per explicit call and never retries automatically.
 */
export async function setLiveRouteScope(
  input: LiveRouteScopeSetInput,
): Promise<ParseResult<LiveRouteScopeSetting>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveRouteScopeScope(input.scope) ||
    !isLiveRouteScopeToken(input.scopeRef, LIVE_ROUTE_SCOPE_REF_CHARS) ||
    (input.scope === 'project' && input.scopeRef !== input.projectId) ||
    !isLiveRouteScopeMode(input.routeMode) ||
    !isLiveRouteScopePolicy(input.policy) ||
    typeof input.localOnly !== 'boolean' ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const body: Record<string, unknown> = {
    action: 'set',
    scope: input.scope,
    scope_ref: input.scopeRef,
    route_mode: input.routeMode,
    policy: input.policy,
    local_only: input.localOnly,
  };
  if (input.allowedProviders !== undefined) {
    if (input.allowedProviders === null) {
      body.allowed_providers = null;
    } else if (Array.isArray(input.allowedProviders)) {
      if (input.allowedProviders.length > LIVE_ROUTE_SCOPE_PROVIDER_LIMIT) {
        return { ok: false, label: LIVE_PAYLOAD_INVALID };
      }
      const seen: string[] = [];
      for (const item of input.allowedProviders) {
        if (
          !isLiveRouteScopeToken(item, LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS) ||
          seen.includes(item)
        ) {
          return { ok: false, label: LIVE_PAYLOAD_INVALID };
        }
        seen.push(item);
      }
      body.allowed_providers = seen;
    } else {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
  }
  if (input.pinnedProvider !== undefined) {
    if (
      input.pinnedProvider !== null &&
      !isLiveRouteScopeToken(input.pinnedProvider, LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS)
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    body.pinned_provider = input.pinnedProvider;
  }
  if (input.pinnedModel !== undefined) {
    if (
      input.pinnedModel !== null &&
      !isLiveRouteScopeToken(input.pinnedModel, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS)
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    body.pinned_model = input.pinnedModel;
  }
  if (input.paidFallbackAuthorized !== undefined) {
    if (
      input.paidFallbackAuthorized !== null &&
      typeof input.paidFallbackAuthorized !== 'boolean'
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    body.paid_fallback_authorized = input.paidFallbackAuthorized;
  }
  if (input.approvalId !== undefined) {
    if (typeof input.approvalId !== 'string') {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (input.approvalId.length > 0) {
      if (!isLiveRouteScopeToken(input.approvalId, LIVE_PIN_APPROVAL_ID_CHARS)) {
        return { ok: false, label: LIVE_PAYLOAD_INVALID };
      }
      body.approval_id = input.approvalId;
    }
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/route-scope`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify(body),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const responseBody = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, responseBody);
  }
  if (response.status !== 200 || !responseBody.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveRouteScopeSetResponse(responseBody.value, {
    projectId: input.projectId,
    scope: input.scope,
    scopeRef: input.scopeRef,
  });
}

/**
 * Sends one explicit route-scope clear request to
 * `POST /api/v1/projects/{project}/route-scope` with the exact-key JSON body
 * `{action: "clear", scope, scope_ref}` plus `approval_id` only when
 * non-empty, same-origin credentials, `Accept`/`Content-Type:
 * application/json` and the in-memory `X-CSRF-Token` header. Performs
 * exactly one request per explicit call and never retries automatically.
 */
export async function clearLiveRouteScope(input: {
  apiBase: string;
  projectId: string;
  scope: LiveRouteScopeScope;
  scopeRef: string;
  approvalId?: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveRouteScopeSetting | null>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveRouteScopeScope(input.scope) ||
    !isLiveRouteScopeToken(input.scopeRef, LIVE_ROUTE_SCOPE_REF_CHARS) ||
    (input.scope === 'project' && input.scopeRef !== input.projectId) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const body: Record<string, unknown> = {
    action: 'clear',
    scope: input.scope,
    scope_ref: input.scopeRef,
  };
  if (input.approvalId !== undefined) {
    if (typeof input.approvalId !== 'string') {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    if (input.approvalId.length > 0) {
      if (!isLiveRouteScopeToken(input.approvalId, LIVE_PIN_APPROVAL_ID_CHARS)) {
        return { ok: false, label: LIVE_PAYLOAD_INVALID };
      }
      body.approval_id = input.approvalId;
    }
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/route-scope`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify(body),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const responseBody = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, responseBody);
  }
  if (response.status !== 200 || !responseBody.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveRouteScopeClearResponse(responseBody.value, {
    projectId: input.projectId,
    scope: input.scope,
    scopeRef: input.scopeRef,
  });
}

/**
 * Sends one explicit pin-approval request to
 * `POST /api/v1/projects/{project}/route-scope/pin-approval` with the
 * exact-key JSON body `{action: "set", scope, scope_ref, pinned_provider,
 * pinned_model}` (nullable pins) or `{action: "clear", scope, scope_ref}`,
 * same-origin credentials, `Accept`/`Content-Type: application/json` and the
 * in-memory `X-CSRF-Token` header. Performs exactly one request per explicit
 * call and never retries automatically.
 */
export async function requestLivePinApproval(
  input: {
    apiBase: string;
    projectId: string;
    scope: LiveRouteScopeScope;
    scopeRef: string;
    csrfToken: string;
    fetchImpl?: typeof fetch;
  } & (
    | {
        action: 'set';
        pinnedProvider: string | null;
        pinnedModel: string | null;
      }
    | { action: 'clear' }
  ),
): Promise<ParseResult<LiveApprovalSummary>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveProjectToken(input.projectId) ||
    !isLiveRouteScopeScope(input.scope) ||
    !isLiveRouteScopeToken(input.scopeRef, LIVE_ROUTE_SCOPE_REF_CHARS) ||
    (input.scope === 'project' && input.scopeRef !== input.projectId) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let body: Record<string, unknown>;
  let pinnedProvider: string | null = null;
  let pinnedModel: string | null = null;
  if (input.action === 'set') {
    pinnedProvider = input.pinnedProvider ?? null;
    pinnedModel = input.pinnedModel ?? null;
    if (
      input.pinnedProvider === undefined ||
      input.pinnedModel === undefined ||
      (pinnedProvider !== null &&
        !isLiveRouteScopeToken(pinnedProvider, LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS)) ||
      (pinnedModel !== null &&
        !isLiveRouteScopeToken(pinnedModel, LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS))
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    body = {
      action: 'set',
      scope: input.scope,
      scope_ref: input.scopeRef,
      pinned_provider: pinnedProvider,
      pinned_model: pinnedModel,
    };
  } else if (input.action === 'clear') {
    body = { action: 'clear', scope: input.scope, scope_ref: input.scopeRef };
  } else {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, `/api/v1/projects/${input.projectId}/route-scope/pin-approval`),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify(body),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const responseBody = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, responseBody);
  }
  if (response.status !== 200 || !responseBody.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLivePinApprovalResponse(responseBody.value, {
    projectId: input.projectId,
    scope: input.scope,
    scopeRef: input.scopeRef,
    pinnedProvider,
    pinnedModel,
  });
}

/**
 * Merges one parsed route-scope setting into a validated listing in strictly
 * ascending `(scope, scope_ref)` ASCII order, keeping the 256-entry cap:
 * `truncated` stays true when the list was already truncated or the cap drops
 * an entry. Returns a new object and never mutates the inputs.
 */
export function mergeLiveRouteScopeSetting(
  list: LiveRouteScopeList,
  setting: LiveRouteScopeSetting,
): LiveRouteScopeList {
  const settings = list.settings.filter(
    (entry) => !(entry.scope === setting.scope && entry.scope_ref === setting.scope_ref),
  );
  settings.push(setting);
  settings.sort((left, right) => {
    if (left.scope !== right.scope) {
      return left.scope < right.scope ? -1 : 1;
    }
    if (left.scope_ref === right.scope_ref) {
      return 0;
    }
    return left.scope_ref < right.scope_ref ? -1 : 1;
  });
  const dropped = settings.length > LIVE_ROUTE_SCOPE_LIST_LIMIT;
  const capped = dropped ? settings.slice(0, LIVE_ROUTE_SCOPE_LIST_LIMIT) : settings;
  return {
    project_id: list.project_id,
    settings: capped,
    truncated: list.truncated || dropped,
  };
}

function isLiveEmergencyToken(value: unknown): value is string {
  return typeof value === 'string' && EMERGENCY_TOKEN.test(value);
}

function isLiveEmergencyU32(value: unknown): value is number {
  return (
    typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 0xffff_ffff
  );
}

function isLiveEmergencyNonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isLiveEmergencyOptionalInteger(value: unknown): value is number | null {
  return value === null || isLiveEmergencyNonNegativeInteger(value);
}

function isLiveEmergencyBoundedText(value: unknown, allowEmpty: boolean): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const chars = Array.from(value);
  if ((!allowEmpty && chars.length === 0) || chars.length > 256) {
    return false;
  }
  for (const char of chars) {
    const code = char.codePointAt(0) ?? 0;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) {
      return false;
    }
  }
  return true;
}

export interface LiveEmergencyStopState {
  active: boolean;
  version: number;
  stop_epoch: number;
  last_actor: string;
  activated_at: number | null;
  released_at: number | null;
  updated_at: number;
}

export function parseLiveEmergencyStopState(input: unknown): ParseResult<LiveEmergencyStopState> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_STOP_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    typeof input.active !== 'boolean' ||
    !isLiveEmergencyU32(input.version) ||
    !isLiveEmergencyU32(input.stop_epoch) ||
    !isLiveEmergencyBoundedText(input.last_actor, true) ||
    !isLiveEmergencyOptionalInteger(input.activated_at) ||
    !isLiveEmergencyOptionalInteger(input.released_at) ||
    !isLiveEmergencyNonNegativeInteger(input.updated_at)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      active: input.active,
      version: input.version,
      stop_epoch: input.stop_epoch,
      last_actor: input.last_actor,
      activated_at: input.activated_at,
      released_at: input.released_at,
      updated_at: input.updated_at,
    },
  };
}

export interface LiveEmergencyHaltedTask {
  project_id: string;
  task_id: string;
  status: string;
  wait_reason: string | null;
  released: boolean;
  uncertain_effect: boolean;
}

export interface LiveEmergencyTrigger {
  project_id: string;
  trigger_id: string;
}

export interface LiveEmergencyEffect {
  project_id: string;
  task_id: string;
  idem_key: string;
  effect_id: string;
}

export interface LiveEmergencyStopReport {
  contract_version: number;
  emergency_stop: LiveEmergencyStopState;
  report: {
    halted_tasks: LiveEmergencyHaltedTask[];
    halted_triggers: LiveEmergencyTrigger[];
    uncertain_effects: LiveEmergencyEffect[];
    truncated: boolean;
  };
}

export interface LiveEmergencyStopWrite {
  contract_version: number;
  emergency_stop: LiveEmergencyStopState;
}

function parseLiveEmergencyHaltedTask(input: unknown): ParseResult<LiveEmergencyHaltedTask> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_HALTED_TASK_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !isLiveEmergencyToken(input.project_id) ||
    !isLiveEmergencyToken(input.task_id) ||
    typeof input.status !== 'string' ||
    !(TASK_STATUSES as readonly string[]).includes(input.status) ||
    (input.wait_reason !== null &&
      (typeof input.wait_reason !== 'string' ||
        !(WAIT_REASONS as readonly string[]).includes(input.wait_reason))) ||
    typeof input.released !== 'boolean' ||
    typeof input.uncertain_effect !== 'boolean'
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      project_id: input.project_id,
      task_id: input.task_id,
      status: input.status,
      wait_reason: input.wait_reason as string | null,
      released: input.released,
      uncertain_effect: input.uncertain_effect,
    },
  };
}

function parseLiveEmergencyTrigger(input: unknown): ParseResult<LiveEmergencyTrigger> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_TRIGGER_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (!isLiveEmergencyToken(input.project_id) || !isLiveEmergencyToken(input.trigger_id)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: { project_id: input.project_id, trigger_id: input.trigger_id },
  };
}

function parseLiveEmergencyEffect(input: unknown): ParseResult<LiveEmergencyEffect> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_EFFECT_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (
    !isLiveEmergencyToken(input.project_id) ||
    !isLiveEmergencyToken(input.task_id) ||
    !isLiveEmergencyBoundedText(input.idem_key, false) ||
    !isLiveEmergencyBoundedText(input.effect_id, false)
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      project_id: input.project_id,
      task_id: input.task_id,
      idem_key: input.idem_key,
      effect_id: input.effect_id,
    },
  };
}

/** Parses the `200` emergency-stop write response (`{contract_version, emergency_stop}`). */
export function parseLiveEmergencyStopWriteResponse(
  input: unknown,
): ParseResult<LiveEmergencyStopWrite> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_WRITE_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  const state = parseLiveEmergencyStopState(input.emergency_stop);
  if (!state.ok) {
    return state;
  }
  return {
    ok: true,
    value: { contract_version: LIVE_PRODUCT_API_CONTRACT_VERSION, emergency_stop: state.value },
  };
}

/**
 * Parses the `200` instance-level emergency-stop report
 * (`{contract_version, emergency_stop, report}`) fail-closed: exact key sets,
 * the seven-key state, the four-key report, entry key sets, bounded tokens
 * and status/wait-reason values, ascending unique halted tasks and the
 * truncated rule (`truncated` is true exactly when a list holds 256 rows).
 */
export function parseLiveEmergencyStopReportResponse(
  input: unknown,
): ParseResult<LiveEmergencyStopReport> {
  if (!isRecord(input) || !hasExactKeys(input, LIVE_EMERGENCY_REPORT_RESPONSE_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  if (input.contract_version !== LIVE_PRODUCT_API_CONTRACT_VERSION) {
    return { ok: false, label: LIVE_CONTRACT_VERSION };
  }
  const state = parseLiveEmergencyStopState(input.emergency_stop);
  if (!state.ok) {
    return state;
  }
  if (!isRecord(input.report) || !hasExactKeys(input.report, LIVE_EMERGENCY_REPORT_KEYS)) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const report = input.report;
  if (
    !Array.isArray(report.halted_tasks) ||
    !Array.isArray(report.halted_triggers) ||
    !Array.isArray(report.uncertain_effects) ||
    typeof report.truncated !== 'boolean' ||
    report.halted_tasks.length > LIVE_EMERGENCY_REPORT_LIMIT ||
    report.halted_triggers.length > LIVE_EMERGENCY_REPORT_LIMIT ||
    report.uncertain_effects.length > LIVE_EMERGENCY_REPORT_LIMIT
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  const halted_tasks: LiveEmergencyHaltedTask[] = [];
  for (const raw of report.halted_tasks) {
    const parsed = parseLiveEmergencyHaltedTask(raw);
    if (!parsed.ok) {
      return parsed;
    }
    const previous = halted_tasks[halted_tasks.length - 1];
    if (
      previous !== undefined &&
      (parsed.value.project_id < previous.project_id ||
        (parsed.value.project_id === previous.project_id &&
          parsed.value.task_id <= previous.task_id))
    ) {
      return { ok: false, label: LIVE_PAYLOAD_INVALID };
    }
    halted_tasks.push(parsed.value);
  }
  const halted_triggers: LiveEmergencyTrigger[] = [];
  for (const raw of report.halted_triggers) {
    const parsed = parseLiveEmergencyTrigger(raw);
    if (!parsed.ok) {
      return parsed;
    }
    halted_triggers.push(parsed.value);
  }
  const uncertain_effects: LiveEmergencyEffect[] = [];
  for (const raw of report.uncertain_effects) {
    const parsed = parseLiveEmergencyEffect(raw);
    if (!parsed.ok) {
      return parsed;
    }
    uncertain_effects.push(parsed.value);
  }
  const hitLimit =
    report.halted_tasks.length === LIVE_EMERGENCY_REPORT_LIMIT ||
    report.halted_triggers.length === LIVE_EMERGENCY_REPORT_LIMIT ||
    report.uncertain_effects.length === LIVE_EMERGENCY_REPORT_LIMIT;
  if (report.truncated !== hitLimit) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return {
    ok: true,
    value: {
      contract_version: LIVE_PRODUCT_API_CONTRACT_VERSION,
      emergency_stop: state.value,
      report: { halted_tasks, halted_triggers, uncertain_effects, truncated: report.truncated },
    },
  };
}

export interface LiveEmergencySelection {
  project_id: string;
  task_id: string;
}

/** Validates a release selection: 0..=64 unique `{project_id, task_id}` token pairs. */
export function isLiveEmergencySelection(value: unknown): value is LiveEmergencySelection[] {
  if (!Array.isArray(value) || value.length > LIVE_EMERGENCY_MAX_SELECTED) {
    return false;
  }
  const seen = new Set<string>();
  for (const item of value) {
    if (
      !isRecord(item) ||
      !hasExactKeys(item, ['project_id', 'task_id'] as const) ||
      !isLiveEmergencyToken(item.project_id) ||
      !isLiveEmergencyToken(item.task_id)
    ) {
      return false;
    }
    const key = `${item.project_id}\u0000${item.task_id}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
  }
  return true;
}

/**
 * Reads the instance-level emergency-stop state and project-scoped report
 * (`GET /api/v1/emergency-stop`) with same-origin credentials, no request
 * parameters, exactly one request and no automatic retry.
 */
export async function fetchLiveEmergencyStopReport(input: {
  apiBase: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveEmergencyStopReport>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(apiPath(base.value, '/api/v1/emergency-stop'), {
      method: 'GET',
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveEmergencyStopReportResponse(body.value);
}

/**
 * Activates the instance-global emergency stop with one explicit confirmed
 * `POST /api/v1/emergency-stop` carrying the exact empty JSON object body,
 * the in-memory CSRF header, required status 200 and no automatic retry.
 */
export async function activateLiveEmergencyStop(input: {
  apiBase: string;
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveEmergencyStopWrite>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (input.csrfToken.length === 0) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(apiPath(base.value, '/api/v1/emergency-stop'), {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'X-CSRF-Token': input.csrfToken,
      },
      body: JSON.stringify({}),
    });
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveEmergencyStopWriteResponse(body.value);
}

/**
 * Releases the instance-global emergency stop with one explicit confirmed
 * `POST /api/v1/emergency-stop/release` carrying the exact-key body
 * `{expected_version, selected}`, the in-memory CSRF header, required status
 * 200 and no automatic retry.
 */
export async function releaseLiveEmergencyStop(input: {
  apiBase: string;
  expectedVersion: number;
  selected: LiveEmergencySelection[];
  csrfToken: string;
  fetchImpl?: typeof fetch;
}): Promise<ParseResult<LiveEmergencyStopWrite>> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    return base;
  }
  if (
    !isLiveExpectedVersion(input.expectedVersion) ||
    !isLiveEmergencySelection(input.selected) ||
    input.csrfToken.length === 0
  ) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  let response: Response;
  try {
    response = await (input.fetchImpl ?? fetch)(
      apiPath(base.value, '/api/v1/emergency-stop/release'),
      {
        method: 'POST',
        credentials: 'same-origin',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'X-CSRF-Token': input.csrfToken,
        },
        body: JSON.stringify({
          expected_version: input.expectedVersion,
          selected: input.selected.map((item) => ({
            project_id: item.project_id,
            task_id: item.task_id,
          })),
        }),
      },
    );
  } catch {
    return { ok: false, label: 'network_error' };
  }
  const body = await readJsonBody(response);
  if (!response.ok) {
    return mapLiveWriteFailure(response.status, body);
  }
  if (response.status !== 200 || !body.ok) {
    return { ok: false, label: LIVE_PAYLOAD_INVALID };
  }
  return parseLiveEmergencyStopWriteResponse(body.value);
}

/**
 * Opens the task event stream over fetch so the CSRF token can be sent as the
 * `X-CSRF-Token` header (EventSource cannot set headers). The stream carries
 * the same-origin session cookie and is read-only.
 */
export async function openLiveTaskEventStream(input: {
  apiBase: string;
  projectId: string;
  taskId: string;
  csrfToken: string;
  cursor: string | null;
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}): Promise<Response> {
  const base = validateLiveApiBase(input.apiBase);
  if (!base.ok) {
    throw new Error(LIVE_API_BASE_INVALID);
  }
  if (!isLiveProjectToken(input.projectId) || !isLiveTaskToken(input.taskId)) {
    throw new Error(LIVE_PAYLOAD_INVALID);
  }
  if (input.csrfToken.length === 0) {
    throw new Error(LIVE_PAYLOAD_INVALID);
  }
  if (input.cursor !== null && !isLiveCursorToken(input.cursor)) {
    throw new Error(LIVE_PAYLOAD_INVALID);
  }
  const path = `/api/v1/projects/${input.projectId}/tasks/${input.taskId}/events`;
  const query = input.cursor === null ? '' : `?cursor=${encodeURIComponent(input.cursor)}`;
  const headers: Record<string, string> = {
    Accept: 'text/event-stream',
    'X-CSRF-Token': input.csrfToken,
  };
  return (input.fetchImpl ?? fetch)(apiPath(base.value, path) + query, {
    method: 'GET',
    credentials: 'same-origin',
    headers,
    signal: input.signal,
    cache: 'no-store',
  });
}

export interface LiveTaskStreamOptions {
  apiBase: string;
  projectId: string;
  taskId: string;
  csrfToken: string;
  /**
   * Persisted signed replay cursor to resume from; `null` or absent starts at
   * the beginning of the retained window. An invalid value fails the stream
   * closed instead of opening a request.
   */
  cursor?: string | null;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number, signal: AbortSignal) => Promise<void>;
  retryDelayMs?: (attempt: number) => number;
  signal: AbortSignal;
  onState: (state: LiveStreamSnapshot) => void;
}

function defaultSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

/**
 * Runs the read-only task event stream until the signal aborts, the server
 * requires a resync or a non-retryable refusal arrives. A closed or interrupted
 * stream reconnects carrying the last received cursor, so replay resumes
 * without duplicates or gaps; every frame is fail-closed validated.
 */
export async function runLiveTaskStream(options: LiveTaskStreamOptions): Promise<void> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const sleep = options.sleepImpl ?? defaultSleep;
  const retryDelay = options.retryDelayMs ?? liveStreamRetryDelayMs;
  let state = initialLiveStreamState();
  if (options.cursor !== undefined && options.cursor !== null) {
    if (!isLiveCursorToken(options.cursor)) {
      state = liveStreamFailed(state, LIVE_PAYLOAD_INVALID);
      options.onState(state);
      return;
    }
    // Resume from the persisted position: the server replays strictly after the
    // cursor sequence, so the reducer starts at sequence 0 without a gap.
    state = { ...state, cursor: options.cursor };
  }
  let consecutiveEmpty = 0;
  options.onState(state);
  while (!options.signal.aborted) {
    state = liveStreamConnecting(state);
    options.onState(state);
    let response: Response;
    try {
      response = await openLiveTaskEventStream({
        apiBase: options.apiBase,
        projectId: options.projectId,
        taskId: options.taskId,
        csrfToken: options.csrfToken,
        cursor: state.cursor,
        fetchImpl,
        signal: options.signal,
      });
    } catch {
      if (options.signal.aborted) {
        return;
      }
      state = liveStreamClosed(state);
      options.onState(state);
      await sleep(retryDelay(state.attempt), options.signal);
      continue;
    }
    if (!response.ok) {
      const body = await readJsonBody(response);
      if (options.signal.aborted) {
        return;
      }
      if (!body.ok) {
        state = liveStreamFailed(state, LIVE_PAYLOAD_INVALID);
        options.onState(state);
        return;
      }
      const mapped = parseLiveErrorResponse(response.status, body.value);
      if (!mapped.ok) {
        state = liveStreamFailed(state, mapped.label);
        options.onState(state);
        return;
      }
      if (mapped.value.kind === 'resync') {
        state = liveStreamResync(state, mapped.value.minSeq);
        options.onState(state);
        return;
      }
      state = liveStreamFailed(state, mapped.value.error);
      options.onState(state);
      return;
    }
    const contentType = response.headers?.get?.('content-type') ?? '';
    if (contentType.split(';')[0]!.trim().toLowerCase() !== 'text/event-stream') {
      state = liveStreamFailed(state, LIVE_STREAM_PROTOCOL);
      options.onState(state);
      return;
    }
    if (response.body === null) {
      state = liveStreamFailed(state, LIVE_STREAM_PROTOCOL);
      options.onState(state);
      return;
    }
    state = liveStreamOpen(state);
    options.onState(state);
    let framesReceived = 0;
    const reader = response.body.getReader();
    const textDecoder = new TextDecoder('utf-8', { fatal: true });
    const sse = createSseDecoder();
    let protocolFailure: string | null = null;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        let text: string;
        try {
          text = textDecoder.decode(value, { stream: true });
        } catch {
          protocolFailure = LIVE_STREAM_PROTOCOL;
          break;
        }
        const frames = sse.push(text);
        if (!frames.ok) {
          protocolFailure = frames.label;
          break;
        }
        for (const frame of frames.value) {
          const applied = applySseFrame(state, frame, options);
          if (applied.kind === 'failed') {
            protocolFailure = applied.state.failure ?? LIVE_STREAM_PROTOCOL;
            state = applied.state;
            break;
          }
          if (applied.kind === 'resync') {
            state = applied.state;
            options.onState(state);
            return;
          }
          framesReceived += 1;
          state = applied.state;
          options.onState(state);
        }
        if (protocolFailure !== null) {
          break;
        }
      }
      if (protocolFailure === null) {
        const tail = sse.finish();
        if (!tail.ok) {
          protocolFailure = tail.label;
        } else {
          for (const frame of tail.value) {
            const applied = applySseFrame(state, frame, options);
            if (applied.kind === 'failed') {
              protocolFailure = applied.state.failure ?? LIVE_STREAM_PROTOCOL;
              state = applied.state;
              break;
            }
            if (applied.kind === 'resync') {
              state = applied.state;
              options.onState(state);
              return;
            }
            framesReceived += 1;
            state = applied.state;
            options.onState(state);
          }
        }
      }
    } catch {
      if (options.signal.aborted) {
        return;
      }
    }
    if (protocolFailure !== null) {
      state = liveStreamFailed(state, protocolFailure);
      options.onState(state);
      return;
    }
    if (options.signal.aborted) {
      return;
    }
    consecutiveEmpty = framesReceived === 0 ? consecutiveEmpty + 1 : 0;
    if (consecutiveEmpty >= 3) {
      state = liveStreamFailed(state, LIVE_STREAM_PROTOCOL);
      options.onState(state);
      return;
    }
    state = liveStreamClosed(state);
    options.onState(state);
    await sleep(retryDelay(state.attempt), options.signal);
  }
}

function applySseFrame(
  state: LiveStreamSnapshot,
  frame: LiveSseFrame,
  options: LiveTaskStreamOptions,
):
  | { kind: 'applied'; state: LiveStreamSnapshot }
  | { kind: 'resync'; state: LiveStreamSnapshot }
  | { kind: 'failed'; state: LiveStreamSnapshot } {
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(frame.data);
  } catch {
    return { kind: 'failed', state: liveStreamFailed(state, LIVE_PAYLOAD_INVALID) };
  }
  if (frame.event === 'resync') {
    const resync = parseLiveResyncFrame(parsedJson);
    if (!resync.ok) {
      return { kind: 'failed', state: liveStreamFailed(state, resync.label) };
    }
    return { kind: 'resync', state: liveStreamResync(state, resync.value.min_seq) };
  }
  const parsed = parseLiveEventFrame(parsedJson, {
    projectId: options.projectId,
    taskId: options.taskId,
  });
  if (!parsed.ok) {
    return { kind: 'failed', state: liveStreamFailed(state, parsed.label) };
  }
  if (frame.id !== String(parsed.value.event.seq)) {
    return { kind: 'failed', state: liveStreamFailed(state, LIVE_STREAM_PROTOCOL) };
  }
  const next = liveStreamFrame(state, parsed.value);
  if (!next.ok) {
    return { kind: 'failed', state: liveStreamFailed(state, next.label) };
  }
  return { kind: 'applied', state: next.value };
}

/* ------------------------------------------------------------------ */
/* Composer draft retention (local storage, never sent)                */
/* ------------------------------------------------------------------ */

export interface LiveDraftStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  /**
   * Removes one stored entry. Optional so a read/write-only test double stays a
   * valid storage; a clear then fails closed with `interface_live_cursor`
   * instead of pretending the entry was removed.
   */
  removeItem?(key: string): void;
}

function hasForbiddenControl(text: string): boolean {
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    if ((code < 0x20 && code !== 0x09 && code !== 0x0a && code !== 0x0d) || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function liveDraftKey(projectId: string, taskId: string): ParseResult<string> {
  if (!isLiveProjectToken(projectId) || !isLiveTaskToken(taskId)) {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  return { ok: true, value: `${LIVE_DRAFT_KEY_PREFIX}.${projectId}.${taskId}` };
}

/** Local draft key for the live composer goal, per connected project. */
export function liveGoalDraftKey(projectId: string): ParseResult<string> {
  if (!isLiveProjectToken(projectId)) {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  return { ok: true, value: `${LIVE_GOAL_DRAFT_KEY_PREFIX}.${projectId}` };
}

/**
 * Reads the stored goal draft for a project. A missing key yields `''`; any
 * malformed record (wrong keys, version, type, over-long or control-character
 * goal) fails closed with `interface_live_goal_draft`.
 */
export function readLiveGoalDraft(
  storage: LiveDraftStorage | null,
  projectId: string,
): ParseResult<string> {
  const key = liveGoalDraftKey(projectId);
  if (!key.ok) {
    return key;
  }
  if (storage === null) {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  let raw: string | null;
  try {
    raw = readWithLegacyTakeover(storage, key.value);
  } catch {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  if (raw === null) {
    return { ok: true, value: '' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  if (
    !isRecord(parsed) ||
    !hasExactKeys(parsed, ['version', 'goal']) ||
    parsed.version !== 1 ||
    typeof parsed.goal !== 'string' ||
    Array.from(parsed.goal).length > LIVE_GOAL_MAX_CHARS ||
    hasForbiddenGoalCharacter(parsed.goal)
  ) {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  return { ok: true, value: parsed.goal };
}

export function writeLiveGoalDraft(
  storage: LiveDraftStorage | null,
  projectId: string,
  goal: string,
): ParseResult<string> {
  const key = liveGoalDraftKey(projectId);
  if (!key.ok) {
    return key;
  }
  if (
    storage === null ||
    typeof goal !== 'string' ||
    Array.from(goal).length > LIVE_GOAL_MAX_CHARS ||
    hasForbiddenGoalCharacter(goal)
  ) {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  try {
    storage.setItem(key.value, JSON.stringify({ version: 1, goal }));
  } catch {
    return { ok: false, label: LIVE_GOAL_DRAFT_INVALID };
  }
  removeLegacyStorageKey(storage, key.value);
  return { ok: true, value: goal };
}

export function readLiveDraft(
  storage: LiveDraftStorage | null,
  projectId: string,
  taskId: string,
): ParseResult<string> {
  const key = liveDraftKey(projectId, taskId);
  if (!key.ok) {
    return key;
  }
  if (storage === null) {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  let raw: string | null;
  try {
    raw = readWithLegacyTakeover(storage, key.value);
  } catch {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  if (raw === null) {
    return { ok: true, value: '' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  if (
    !isRecord(parsed) ||
    !hasExactKeys(parsed, ['version', 'text']) ||
    parsed.version !== 1 ||
    typeof parsed.text !== 'string' ||
    parsed.text.length > LIVE_DRAFT_MAX_CHARS ||
    hasForbiddenControl(parsed.text)
  ) {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  return { ok: true, value: parsed.text };
}

export function writeLiveDraft(
  storage: LiveDraftStorage | null,
  projectId: string,
  taskId: string,
  text: string,
): ParseResult<string> {
  const key = liveDraftKey(projectId, taskId);
  if (!key.ok) {
    return key;
  }
  if (
    storage === null ||
    typeof text !== 'string' ||
    text.length > LIVE_DRAFT_MAX_CHARS ||
    hasForbiddenControl(text)
  ) {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  try {
    storage.setItem(key.value, JSON.stringify({ version: 1, text }));
  } catch {
    return { ok: false, label: LIVE_DRAFT_INVALID };
  }
  removeLegacyStorageKey(storage, key.value);
  return { ok: true, value: text };
}

/* ------------------------------------------------------------------ */
/* Signed replay cursor retention (local storage, never sent)          */
/* ------------------------------------------------------------------ */

/**
 * Local storage key for one task's signed replay cursor. The key carries the
 * bounded project and task tokens only, so no path traversal or raw key
 * injection can reach the store.
 */
export function liveCursorKey(projectId: string, taskId: string): ParseResult<string> {
  if (!isLiveProjectToken(projectId) || !isLiveTaskToken(taskId)) {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  return { ok: true, value: `${LIVE_CURSOR_KEY_PREFIX}.${projectId}.${taskId}` };
}

/**
 * Reads the stored replay cursor for one task. An absent key yields `null`;
 * any malformed record (malformed JSON, wrong version, missing or extra keys,
 * a cursor outside the `CURSOR_TOKEN` rule), a null storage or a storage
 * exception fails closed with `interface_live_cursor`.
 */
export function readLiveCursor(
  storage: LiveDraftStorage | null,
  projectId: string,
  taskId: string,
): ParseResult<string | null> {
  const key = liveCursorKey(projectId, taskId);
  if (!key.ok) {
    return key;
  }
  if (storage === null) {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  let raw: string | null;
  try {
    raw = readWithLegacyTakeover(storage, key.value);
  } catch {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  if (raw === null) {
    return { ok: true, value: null };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  if (
    !isRecord(parsed) ||
    !hasExactKeys(parsed, LIVE_CURSOR_STORE_KEYS) ||
    parsed.version !== 1 ||
    !isLiveCursorToken(parsed.cursor)
  ) {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  return { ok: true, value: parsed.cursor };
}

/**
 * Writes the exact two-key cursor record `{version: 1, cursor}` for one task.
 * A null storage, an invalid cursor or a storage exception fails closed with
 * `interface_live_cursor` instead of reporting the cursor as stored.
 */
export function writeLiveCursor(
  storage: LiveDraftStorage | null,
  projectId: string,
  taskId: string,
  cursor: string,
): ParseResult<string> {
  const key = liveCursorKey(projectId, taskId);
  if (!key.ok) {
    return key;
  }
  if (storage === null || !isLiveCursorToken(cursor)) {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  try {
    storage.setItem(key.value, JSON.stringify({ version: 1, cursor }));
  } catch {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  removeLegacyStorageKey(storage, key.value);
  return { ok: true, value: cursor };
}

/**
 * Clears one task's stored cursor. A null storage, a storage without
 * `removeItem` or a storage exception fails closed with
 * `interface_live_cursor` so a failed clear is surfaced, never swallowed.
 */
export function clearLiveCursor(
  storage: LiveDraftStorage | null,
  projectId: string,
  taskId: string,
): ParseResult<true> {
  const key = liveCursorKey(projectId, taskId);
  if (!key.ok) {
    return key;
  }
  if (storage === null || typeof storage.removeItem !== 'function') {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  try {
    storage.removeItem(key.value);
    const legacyKey = legacyStorageKey(key.value);
    if (legacyKey !== null && storage.getItem(legacyKey) !== null) {
      storage.removeItem(legacyKey);
    }
  } catch {
    return { ok: false, label: LIVE_CURSOR_STORE_INVALID };
  }
  return { ok: true, value: true };
}

/** Environment-neutral UTC clock text for recorded unix seconds. */
export function formatLiveTimestamp(seconds: number): string {
  if (!isSafeNonNegativeInteger(seconds) || seconds > 253_402_300_799) {
    return 'Unknown time';
  }
  const date = new Date(seconds * 1000);
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(
    date.getUTCHours(),
  )}:${pad(date.getUTCMinutes())} UTC`;
}
