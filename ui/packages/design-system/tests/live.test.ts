import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it, vi } from 'vitest';
import {
  LIVE_APPROVAL_DECISION_BODY_KEYS,
  LIVE_APPROVAL_DECISIONS,
  LIVE_APPROVAL_HASH_CHARS,
  LIVE_APPROVAL_KEYS,
  LIVE_APPROVAL_LIST_KEYS,
  LIVE_APPROVAL_LIST_LIMIT,
  LIVE_APPROVAL_RESPONSE_KEYS,
  LIVE_APPROVAL_RISK_LABELS,
  LIVE_APPROVAL_STATUSES,
  LIVE_CONTROL_ACTIONS,
  LIVE_PAUSABLE_STATUSES,
  LIVE_CURSOR_KEY_PREFIX,
  LIVE_CURSOR_STORE_INVALID,
  LIVE_CURSOR_STORE_KEYS,
  LIVE_DRAFT_INVALID,
  LIVE_EXPECTED_VERSION_MAX,
  LIVE_GOAL_DRAFT_INVALID,
  LIVE_GOAL_MAX_CHARS,
  LIVE_ERROR_ALREADY_EXISTS,
  LIVE_ERROR_APPROVAL_EXPIRED,
  LIVE_ERROR_CONTROL_BLOCKED,
  LIVE_ERROR_INVALID_BODY,
  LIVE_ERROR_INVALID_QUERY,
  LIVE_ERROR_INVALID_TRANSITION,
  LIVE_ERROR_MISSING_CHECKPOINT,
  LIVE_ERROR_PIN_APPROVAL_CONSUMED,
  LIVE_ERROR_PIN_APPROVAL_DENIED,
  LIVE_ERROR_PIN_APPROVAL_EXPIRED,
  LIVE_ERROR_PIN_APPROVAL_LIMIT,
  LIVE_ERROR_PIN_APPROVAL_MISMATCH,
  LIVE_ERROR_PIN_APPROVAL_MISSING,
  LIVE_ERROR_PIN_APPROVAL_NOT_ONE_TIME,
  LIVE_ERROR_PIN_APPROVAL_PENDING,
  LIVE_ERROR_PIN_APPROVAL_REQUIRED,
  LIVE_ERROR_SCOPE_MISMATCH,
  LIVE_ERROR_VERSION_CONFLICT,
  LIVE_NOTE_MAX_CHARS,
  LIVE_PIN_APPROVAL_ID_CHARS,
  LIVE_ROUTE_MODES,
  LIVE_ROUTE_POLICIES,
  LIVE_ROUTE_SCOPES,
  LIVE_ROUTE_SCOPE_CLEAR_BODY_KEYS,
  LIVE_ROUTE_SCOPE_LIST_KEYS,
  LIVE_ROUTE_SCOPE_LIST_LIMIT,
  LIVE_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS,
  LIVE_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS,
  LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS,
  LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS,
  LIVE_ROUTE_SCOPE_PROVIDER_LIMIT,
  LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS,
  LIVE_ROUTE_SCOPE_REF_CHARS,
  LIVE_ROUTE_SCOPE_SET_BODY_KEYS,
  LIVE_ROUTE_SCOPE_SETTING_KEYS,
  LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS,
  LIVE_STEER_BODY_KEYS,
  LIVE_STEER_MAX_ITEMS,
  LIVE_STEP_MAX,
  LIVE_FRAME_KEYS,
  LIVE_PAYLOAD_INVALID,
  LIVE_PRODUCT_API_CONTRACT_VERSION,
  LIVE_SSE_BUFFER_MAX_CHARS,
  LIVE_STREAM_EVENT_LIMIT,
  LIVE_CONTRACT_VERSION,
  LIVE_RESYNC_KEYS,
  LIVE_STREAM_PROTOCOL,
  LIVE_TASK_KEYS,
  LIVE_TASK_LIST_LIMIT,
  LIVE_EVENT_KEYS,
  LIVE_API_BASE_INVALID,
  LIVE_ERROR_RESYNC_REQUIRED,
  LIVE_WRITE_RESPONSE_KEYS,
  LIVE_EMERGENCY_EFFECT_KEYS,
  LIVE_EMERGENCY_HALTED_TASK_KEYS,
  LIVE_EMERGENCY_MAX_SELECTED,
  LIVE_EMERGENCY_RELEASE_BODY_KEYS,
  LIVE_EMERGENCY_REPORT_KEYS,
  LIVE_EMERGENCY_REPORT_LIMIT,
  LIVE_EMERGENCY_REPORT_RESPONSE_KEYS,
  LIVE_EMERGENCY_STOP_KEYS,
  LIVE_EMERGENCY_TOKEN_CHARS,
  LIVE_EMERGENCY_TRIGGER_KEYS,
  LIVE_EMERGENCY_WRITE_RESPONSE_KEYS,
  LIVE_EXTENSIONS_LIMIT,
  LIVE_EXTENSIONS_RESPONSE_KEYS,
  LIVE_EXTENSION_ACTIVATION_STATES,
  LIVE_EXTENSION_CREDENTIAL_LIMIT,
  LIVE_EXTENSION_CREDENTIAL_MAX_CHARS,
  LIVE_EXTENSION_DIGEST_CHARS,
  LIVE_EXTENSION_ID_MAX_CHARS,
  LIVE_EXTENSION_INSTALL_SCOPES,
  LIVE_EXTENSION_INSTALL_STATES,
  LIVE_EXTENSION_KEYS,
  LIVE_EXTENSION_NAME_MAX_CHARS,
  LIVE_EXTENSION_PERMISSION_KEYS,
  LIVE_EXTENSION_PERMISSION_KINDS,
  LIVE_EXTENSION_PERMISSION_LIMIT,
  LIVE_EXTENSION_REVIEW_STATES,
  LIVE_EXTENSION_TARGET_MAX_CHARS,
  LIVE_EXTENSION_TYPES,
  activityItem,
  activateLiveEmergencyStop,
  clearLiveCursor,
  clearLiveRouteScope,
  controlLiveTask,
  createSseDecoder,
  decideLiveApproval,
  enrollLiveDevice,
  fetchLiveEmergencyStopReport,
  fetchLiveTaskList,
  formatLiveTimestamp,
  groupActivity,
  initialLiveStreamState,
  isLiveApprovalDecision,
  isLiveApprovalScopeHash,
  isLiveApprovalToken,
  isLiveControlAction,
  isLiveCursorToken,
  isLiveEmergencySelection,
  isLiveExpectedVersion,
  isLiveGoal,
  isLiveRouteScopeMode,
  isLiveRouteScopePolicy,
  isLiveRouteScopeScope,
  isLiveRouteScopeToken,
  isLiveSteerInvalidatedApprovals,
  isLiveSteerInvalidatedSteps,
  isLiveSteerNote,
  isLiveSteerStep,
  listLiveApprovals,
  listLiveExtensions,
  listLiveRouteScope,
  liveApprovalDecisionErrorLabel,
  liveCursorKey,
  liveDraftKey,
  liveGoalDraftKey,
  liveErrorLabel,
  liveStreamClosed,
  liveStreamConnecting,
  liveStreamFailed,
  liveStreamFrame,
  liveStreamOpen,
  liveStreamResync,
  liveStreamRetryDelayMs,
  mergeLiveRouteScopeSetting,
  mergeLiveTask,
  parseLiveApprovalDecisionResponse,
  parseLiveApprovalList,
  parseLiveApprovalSummary,
  parseLiveEnrollment,
  parseLiveControlResponse,
  parseLiveEmergencyStopReportResponse,
  parseLiveEmergencyStopState,
  parseLiveEmergencyStopWriteResponse,
  parseLiveErrorResponse,
  parseLiveEventFrame,
  parseLiveExtension,
  parseLiveExtensionsList,
  parseLivePinApprovalResponse,
  parseLiveResyncFrame,
  parseLiveRouteScopeClearResponse,
  parseLiveRouteScopeList,
  parseLiveRouteScopeSetResponse,
  parseLiveRouteScopeSetting,
  parseLiveSteerResponse,
  parseLiveSubmitResponse,
  parseLiveTaskDetail,
  parseLiveTaskList,
  parseLiveTaskSummary,
  readLiveCursor,
  readLiveDraft,
  readLiveGoalDraft,
  releaseLiveEmergencyStop,
  requestLivePinApproval,
  runLiveTaskStream,
  setLiveRouteScope,
  steerLiveTask,
  submitLiveTask,
  validateLiveApiBase,
  writeLiveCursor,
  writeLiveDraft,
  writeLiveGoalDraft,
  type LiveDraftStorage,
  type LiveEventFrame,
  type LiveStreamSnapshot,
  type LiveSseFrame,
  fetchLiveToolResult,
  LIVE_TOOL_RESULT_TIMEOUT_MS,
} from '../src/index';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../../..');
const productApiSource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-security/src/product_api.rs'),
  'utf8',
);
const remoteSource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-security/src/remote.rs'),
  'utf8',
);
const policySource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-security/src/policy.rs'),
  'utf8',
);
const manifestSource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-extensions/src/manifest.rs'),
  'utf8',
);
const catalogSource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-extensions/src/catalog.rs'),
  'utf8',
);
const scopeSource = readFileSync(
  path.join(repoRoot, 'crates/impkeeper-extensions/src/scope.rs'),
  'utf8',
);
const goldenPath = path.join(here, 'fixtures/live-api-rust-golden.json');
const golden = JSON.parse(readFileSync(goldenPath, 'utf8')) as {
  project_id: string;
  task_id: string;
  task_list: unknown;
  task_detail: unknown;
  event_stream: { status: number; content_type: string; body: string };
  resync_stream_frame: string;
  errors: Record<string, { status: number; body: unknown }>;
  write: Record<string, { status: number; body: unknown; content_type: string }>;
};

function rustNumberConst(source: string, name: string): string {
  const match = new RegExp(`pub const ${name}: [a-z0-9]+ = ([0-9_]+);`).exec(source);
  if (!match) {
    throw new Error(`missing Rust constant ${name}`);
  }
  return match[1]!.replace(/_/g, '');
}

function rustStringArray(source: string, name: string): string[] {
  const match = new RegExp(`pub const ${name}: \\[&str; \\d+\\]\\s*=\\s*\\[([^\\]]*)\\];`).exec(
    source,
  );
  if (!match) {
    throw new Error(`missing Rust array ${name}`);
  }
  return [...match![1]!.matchAll(/"([a-z_]+)"/g)].map((item) => item[1]!);
}

function rustStringArrayOptionalPub(source: string, name: string): string[] {
  const match = new RegExp(
    `(?:pub )?const ${name}: \\[&str; \\d+\\]\\s*=\\s*\\[([^\\]]*)\\]\\s*;`,
  ).exec(source);
  if (!match) {
    throw new Error(`missing Rust array ${name}`);
  }
  return [...match![1]!.matchAll(/"([a-z_]+)"/g)].map((item) => item[1]!);
}

function rustAsStrLabels(source: string, implName: string): string[] {
  const start = source.indexOf(`impl ${implName} {`);
  if (start < 0) {
    throw new Error(`missing Rust impl ${implName}`);
  }
  const end = source.indexOf('\n}', start);
  const block = source.slice(start, end);
  return [...block.matchAll(/Self::[A-Za-z0-9_]+ => "([a-z_]+)"/g)].map((item) => item[1]!);
}

function bytesOf(text: string): string[] {
  return text.match(/[\s\S]{1,7}/g) ?? [];
}

function fakeStreamResponse(chunks: string[], contentType = 'text/event-stream') {
  let index = 0;
  return {
    ok: true,
    status: 200,
    headers: {
      get: (name: string) => (name.toLowerCase() === 'content-type' ? contentType : null),
    },
    text: async () => '',
    body: {
      getReader() {
        return {
          async read() {
            if (index < chunks.length) {
              const value = new TextEncoder().encode(chunks[index]!);
              index += 1;
              return { done: false, value };
            }
            return { done: true, value: undefined };
          },
        };
      },
    },
  };
}

function fakeJsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body),
  };
}

function decodeAll(text: string): LiveSseFrame[] {
  const decoder = createSseDecoder();
  const frames: LiveSseFrame[] = [];
  for (const chunk of bytesOf(text)) {
    const step = decoder.push(chunk);
    expect(step.ok).toBe(true);
    if (step.ok) {
      frames.push(...step.value);
    }
  }
  const tail = decoder.finish();
  expect(tail.ok).toBe(true);
  if (tail.ok) {
    frames.push(...tail.value);
  }
  return frames;
}

function goldenFrames(): LiveEventFrame[] {
  const frames = decodeAll(golden.event_stream.body).map((frame) => {
    const parsed = parseLiveEventFrame(JSON.parse(frame.data), {
      projectId: golden.project_id,
      taskId: golden.task_id,
    });
    expect(parsed.ok, frame.data).toBe(true);
    if (!parsed.ok) {
      throw new Error(parsed.label);
    }
    return parsed.value;
  });
  return frames;
}

describe('live product API contract binding', () => {
  it('matches the Rust product API constants and key sets', () => {
    expect(rustNumberConst(productApiSource, 'PRODUCT_API_CONTRACT_VERSION')).toBe(
      String(LIVE_PRODUCT_API_CONTRACT_VERSION),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_TASK_LIST_LIMIT')).toBe(
      String(LIVE_TASK_LIST_LIMIT),
    );
    expect(rustStringArray(productApiSource, 'PRODUCT_TASK_KEYS')).toEqual([...LIVE_TASK_KEYS]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EVENT_KEYS')).toEqual([...LIVE_EVENT_KEYS]);
    expect(rustStringArray(productApiSource, 'PRODUCT_FRAME_KEYS')).toEqual([...LIVE_FRAME_KEYS]);
    expect(rustStringArray(productApiSource, 'PRODUCT_WRITE_RESPONSE_KEYS')).toEqual([
      ...LIVE_WRITE_RESPONSE_KEYS,
    ]);
    expect(LIVE_RESYNC_KEYS).toEqual(['contract_version', 'error', 'min_seq']);
    expect(LIVE_ERROR_RESYNC_REQUIRED).toBe('resync_required');
    expect(LIVE_ERROR_ALREADY_EXISTS).toBe('task_already_exists');
    expect(LIVE_ERROR_INVALID_BODY).toBe('invalid_body');
    expect(LIVE_PRODUCT_API_CONTRACT_VERSION).toBe(18);
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_GOAL_CHARS')).toBe(
      String(LIVE_GOAL_MAX_CHARS),
    );
    for (const [name, label] of [
      ['PRODUCT_ERROR_NOT_FOUND', 'not_found'],
      ['PRODUCT_ERROR_INVALID_CURSOR', 'invalid_cursor'],
      ['PRODUCT_ERROR_CURSOR_BINDING_MISMATCH', 'cursor_binding_mismatch'],
      ['PRODUCT_ERROR_RESYNC_REQUIRED', 'resync_required'],
      ['PRODUCT_ERROR_SOURCE_UNAVAILABLE', 'source_unavailable'],
      ['PRODUCT_ERROR_INVALID_QUERY', 'invalid_query'],
      ['PRODUCT_ERROR_INVALID_BODY', 'invalid_body'],
      ['PRODUCT_ERROR_TASK_ALREADY_EXISTS', 'task_already_exists'],
      ['PRODUCT_ERROR_OWNER_REQUIRED', 'owner_required'],
      ['PRODUCT_ERROR_GRANT_REVOKE_FAILED', 'emergency_stop_grant_revoke_failed'],
      ['PRODUCT_ERROR_EMERGENCY_STOP_AUTHORITY', 'emergency_stop_authority'],
    ] as const) {
      const match = new RegExp(`pub const ${name}: &str = "([a-z_]+)";`).exec(productApiSource);
      expect(match?.[1], name).toBe(label);
    }
    expect(remoteSource).toContain(
      'const RESYNC_KEYS: [&str; 3] = ["contract_version", "error", "min_seq"];',
    );
    for (const label of [
      'authentication required',
      'session expired or revoked',
      'project not allowed',
      'route_not_allowed',
      'csrf or origin check failed',
    ]) {
      expect(remoteSource, label).toContain(label);
    }
    for (const label of ['malformed json']) {
      expect(remoteSource, label).toContain(`json!({"error": "${label}"})`);
    }
    expect(LIVE_CONTROL_ACTIONS).toEqual(['pause', 'stop', 'cancel', 'resume']);
    const storageSource = readFileSync(
      path.join(repoRoot, 'crates/impkeeper-storage/src/orchestrator.rs'),
      'utf8',
    );
    const pausable = /fn pausable\(task: &Task\) -> bool \{([\s\S]*?)\n\}/.exec(storageSource)?.[1];
    expect(
      [...(pausable ?? '').matchAll(/TaskStatus::(\w+)/g)]
        .map((match) => match[1]!.replace(/(?<!^)([A-Z])/g, '_$1').toLowerCase())
        .sort(),
    ).toEqual([...LIVE_PAUSABLE_STATUSES].sort());
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_EXPECTED_VERSION')).toBe(
      String(LIVE_EXPECTED_VERSION_MAX),
    );
    expect(LIVE_ERROR_VERSION_CONFLICT).toBe('version_conflict');
    expect(LIVE_ERROR_INVALID_TRANSITION).toBe('invalid_transition');
    expect(LIVE_ERROR_MISSING_CHECKPOINT).toBe('missing_checkpoint');
    expect(LIVE_ERROR_CONTROL_BLOCKED).toBe('control_blocked');
    for (const [name, label] of [
      ['PRODUCT_ERROR_VERSION_CONFLICT', 'version_conflict'],
      ['PRODUCT_ERROR_INVALID_TRANSITION', 'invalid_transition'],
      ['PRODUCT_ERROR_MISSING_CHECKPOINT', 'missing_checkpoint'],
      ['PRODUCT_ERROR_CONTROL_BLOCKED', 'control_blocked'],
    ] as const) {
      const match = new RegExp(`pub const ${name}: &str = "([a-z_]+)";`).exec(productApiSource);
      expect(match?.[1], name).toBe(label);
    }
    for (const action of ['stop', 'cancel', 'resume', 'pause']) {
      expect(productApiSource, action).toContain(`"${action}" => Some(Self::`);
    }
    expect(remoteSource).toContain('segments[6] == "control"');
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_STEER_ITEMS')).toBe(
      String(LIVE_STEER_MAX_ITEMS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_NOTE_CHARS')).toBe(
      String(LIVE_NOTE_MAX_CHARS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_STEP')).toBe(String(LIVE_STEP_MAX));
    expect(LIVE_STEER_BODY_KEYS).toEqual([
      'expected_version',
      'from_step',
      'invalidated_steps',
      'invalidated_approvals',
      'note',
    ]);
    for (const key of LIVE_STEER_BODY_KEYS) {
      expect(remoteSource, key).toContain(key);
    }
    expect(remoteSource).toContain('segments[6] == "steer"');
  });

  it('parses the Rust-generated task list, detail and event stream golden', () => {
    const list = parseLiveTaskList(golden.task_list, golden.project_id);
    expect(list.ok).toBe(true);
    if (list.ok) {
      expect(list.value.tasks.map((task) => task.task_id)).toEqual(['task-alpha', 'task-beta']);
      expect(list.value.tasks[0]!.status).toBe('running');
      expect(list.value.truncated).toBe(false);
    }
    const detail = parseLiveTaskDetail(golden.task_detail, {
      projectId: golden.project_id,
      taskId: golden.task_id,
    });
    expect(detail.ok).toBe(true);
    if (detail.ok) {
      expect(detail.value.version).toBe(2);
      expect(detail.value.step).toBe(1);
      expect(detail.value.attempt).toBe(1);
      expect(detail.value.resume_policy).toBe('auto');
      expect(detail.value.wait_reason).toBeNull();
    }
    const frames = goldenFrames();
    expect(frames.map((frame) => frame.event.seq)).toEqual([1, 2]);
    expect(frames.map((frame) => frame.event.type)).toEqual([
      'task_created',
      'task_status_changed',
    ]);
    expect(frames.every((frame) => frame.contract_version === 18)).toBe(true);
    expect(frames.every((frame) => frame.cursor.startsWith('v1.'))).toBe(true);
    let state = liveStreamOpen(liveStreamConnecting(initialLiveStreamState()));
    for (const frame of frames) {
      const applied = liveStreamFrame(state, frame);
      expect(applied.ok).toBe(true);
      if (applied.ok) {
        state = applied.value;
      }
    }
    expect(state.lastSeq).toBe(2);
    expect(state.cursor).toBe(frames[1]!.cursor);
    expect(state.phase).toBe('live');
    const resyncFrames = decodeAll(golden.resync_stream_frame);
    expect(resyncFrames).toHaveLength(1);
    expect(resyncFrames[0]!.event).toBe('resync');
    const resyncFrame = parseLiveResyncFrame(JSON.parse(resyncFrames[0]!.data));
    expect(resyncFrame).toEqual({
      ok: true,
      value: { contract_version: 18, error: 'resync_required', min_seq: 4 },
    });
    if (resyncFrame.ok) {
      const resynced = liveStreamResync(state, resyncFrame.value.min_seq);
      expect(resynced.phase).toBe('resync');
      expect(resynced.resyncMinSeq).toBe(4);
      expect(resynced.events.map((frame) => frame.event.seq)).toEqual([1, 2]);
    }
    const groups = groupActivity(state.events.map((frame) => frame.event));
    expect(groups).toHaveLength(1);
    expect(groups[0]!.items.map((item) => item.label)).toEqual(['Task created', 'Status changed']);
    expect(activityItem(frames[1]!.event).detail).toBe('Status: Running');
    const canonicalWaiting = activityItem({
      ...frames[1]!.event,
      payload: { from: 'running', to: 'waiting', reason: 'quota' },
    });
    expect(canonicalWaiting.detail).toBe('Status: Waiting for quota');
    const fixtureAlias = activityItem({
      ...frames[1]!.event,
      payload: { status: 'waiting_for_approval', wait_reason: 'approval' },
    });
    expect(fixtureAlias.detail).toBe('Status: Waiting for approval');
  });

  it('maps every Rust-generated error body and fails closed on unknown shapes', () => {
    const unauthorized = parseLiveErrorResponse(
      golden.errors.unauthorized!.status,
      golden.errors.unauthorized!.body,
    );
    expect(unauthorized).toEqual({
      ok: true,
      value: { kind: 'auth', status: 401, error: 'authentication required' },
    });
    const denied = parseLiveErrorResponse(
      golden.errors.project_not_allowed!.status,
      golden.errors.project_not_allowed!.body,
    );
    expect(denied.ok && denied.value.kind).toBe('denied');
    const missing = parseLiveErrorResponse(
      golden.errors.not_found!.status,
      golden.errors.not_found!.body,
    );
    expect(missing.ok && missing.value.kind).toBe('denied');
    const invalidCursor = parseLiveErrorResponse(
      golden.errors.invalid_cursor!.status,
      golden.errors.invalid_cursor!.body,
    );
    expect(invalidCursor.ok && invalidCursor.value.kind).toBe('protocol');
    const mismatch = parseLiveErrorResponse(
      golden.errors.cursor_binding_mismatch!.status,
      golden.errors.cursor_binding_mismatch!.body,
    );
    expect(mismatch.ok && mismatch.value.kind).toBe('protocol');
    const resync = parseLiveErrorResponse(
      golden.errors.resync_required!.status,
      golden.errors.resync_required!.body,
    );
    expect(resync).toEqual({ ok: true, value: { kind: 'resync', status: 409, minSeq: 2 } });
    const unavailable = parseLiveErrorResponse(
      golden.errors.source_unavailable!.status,
      golden.errors.source_unavailable!.body,
    );
    expect(unavailable.ok && unavailable.value.kind).toBe('unavailable');
    expect(liveErrorLabel('authentication required')).toBe('Not signed in');
    expect(liveErrorLabel('owner_required')).toBe('Owner session required');
    expect(liveErrorLabel('csrf or origin check failed')).toBe('Origin or CSRF check failed');
    expect(liveErrorLabel('task_already_exists')).toBe('Task already exists');
    expect(liveErrorLabel('invalid_body')).toBe('Request body rejected');
    expect(liveErrorLabel('malformed json')).toBe('Request body rejected');
    expect(liveErrorLabel('invented')).toBe('Unexpected response');
    expect(parseLiveErrorResponse(403, { error: 'owner_required' })).toEqual({
      ok: true,
      value: { kind: 'denied', status: 403, error: 'owner_required' },
    });
    expect(parseLiveErrorResponse(403, { error: 'csrf or origin check failed' })).toEqual({
      ok: true,
      value: { kind: 'denied', status: 403, error: 'csrf or origin check failed' },
    });

    for (const [status, body] of [
      [500, { error: 'not_found' }],
      [404, { error: 'not_found', extra: true }],
      [403, { message: 'project not allowed' }],
      [409, { error: 'resync_required', min_seq: 0 }],
      [409, { error: 'resync_required', min_seq: 2, extra: 1 }],
      [409, { error: 'resync_required' }],
    ] as const) {
      expect(parseLiveErrorResponse(status, body), JSON.stringify(body)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
  });

  it('parses every Rust-generated write response and fails closed on malformed variants', () => {
    const created = parseLiveSubmitResponse(golden.write.submit_created!.body, 'task-gamma');
    expect(created.ok).toBe(true);
    if (created.ok) {
      expect(created.value.task_id).toBe('task-gamma');
      expect(created.value.status).toBe('queued');
      expect(created.value.step).toBe(0);
      expect(created.value.version).toBe(2);
    }
    for (const [body, expectedId, label] of [
      [golden.write.submit_created!.body, 'task-other', LIVE_PAYLOAD_INVALID],
      [
        { ...(golden.write.submit_created!.body as Record<string, unknown>), extra: true },
        'task-gamma',
        LIVE_PAYLOAD_INVALID,
      ],
      [
        {
          contract_version: 3,
          task: (golden.write.submit_created!.body as { task: unknown }).task,
        },
        'task-gamma',
        LIVE_CONTRACT_VERSION,
      ],
      [
        { contract_version: 18, task: { task_id: 'task-gamma' } },
        'task-gamma',
        LIVE_PAYLOAD_INVALID,
      ],
      [golden.write.submit_created!.body, 'bad id', LIVE_PAYLOAD_INVALID],
      [null, 'task-gamma', LIVE_PAYLOAD_INVALID],
    ] as const) {
      expect(parseLiveSubmitResponse(body, expectedId), JSON.stringify(body)).toEqual({
        ok: false,
        label,
      });
    }

    expect(
      parseLiveErrorResponse(
        golden.write.submit_invalid_body!.status,
        golden.write.submit_invalid_body!.body,
      ),
    ).toEqual({ ok: true, value: { kind: 'protocol', status: 400, error: 'invalid_body' } });
    for (const goldenError of [
      golden.write.submit_missing_goal!,
      golden.write.submit_invalid_goal!,
    ]) {
      expect(parseLiveErrorResponse(goldenError.status, goldenError.body)).toEqual({
        ok: true,
        value: { kind: 'protocol', status: 400, error: 'invalid_body' },
      });
    }
    expect(
      parseLiveErrorResponse(
        golden.write.submit_duplicate!.status,
        golden.write.submit_duplicate!.body,
      ),
    ).toEqual({ ok: true, value: { kind: 'protocol', status: 409, error: 'task_already_exists' } });
    expect(
      parseLiveErrorResponse(
        golden.write.submit_unauthenticated!.status,
        golden.write.submit_unauthenticated!.body,
      ),
    ).toEqual({ ok: true, value: { kind: 'auth', status: 401, error: 'authentication required' } });
    expect(
      parseLiveErrorResponse(
        golden.write.submit_bad_csrf!.status,
        golden.write.submit_bad_csrf!.body,
      ),
    ).toEqual({
      ok: true,
      value: { kind: 'denied', status: 403, error: 'csrf or origin check failed' },
    });
  });

  it('parses every Rust-generated control response and fails closed on malformed variants', () => {
    const stopped = parseLiveControlResponse(golden.write.control_stop!.body, 'task-gamma');
    expect(stopped.ok).toBe(true);
    if (stopped.ok) {
      expect(stopped.value.task_id).toBe('task-gamma');
      expect(stopped.value.status).toBe('stopped');
      expect(stopped.value.version).toBe(3);
      expect(stopped.value.step).toBe(0);
    }
    const resumed = parseLiveControlResponse(golden.write.control_resume!.body, 'task-gamma');
    expect(resumed.ok && resumed.value.status).toBe('queued');
    expect(resumed.ok && resumed.value.version).toBe(4);
    const cancelled = parseLiveControlResponse(golden.write.control_cancel!.body, 'task-gamma');
    expect(cancelled.ok && cancelled.value.status).toBe('cancelled');
    expect(cancelled.ok && cancelled.value.version).toBe(5);

    for (const [body, expectedId, label] of [
      [golden.write.control_stop!.body, 'task-other', LIVE_PAYLOAD_INVALID],
      [
        { ...(golden.write.control_stop!.body as Record<string, unknown>), extra: true },
        'task-gamma',
        LIVE_PAYLOAD_INVALID,
      ],
      [
        {
          contract_version: 10,
          task: (golden.write.control_stop!.body as { task: unknown }).task,
        },
        'task-gamma',
        LIVE_CONTRACT_VERSION,
      ],
      [
        { contract_version: 18, task: { task_id: 'task-gamma' } },
        'task-gamma',
        LIVE_PAYLOAD_INVALID,
      ],
      [golden.write.control_stop!.body, 'bad id', LIVE_PAYLOAD_INVALID],
      [null, 'task-gamma', LIVE_PAYLOAD_INVALID],
    ] as const) {
      expect(parseLiveControlResponse(body, expectedId), JSON.stringify(body)).toEqual({
        ok: false,
        label,
      });
    }

    for (const [key, error] of [
      ['control_version_conflict', 'version_conflict'],
      ['control_invalid_transition', 'invalid_transition'],
      ['control_missing_checkpoint', 'missing_checkpoint'],
      ['control_blocked', 'emergency_stop_active'],
    ] as const) {
      const record = golden.write[key]!;
      expect(record.status, key).toBe(409);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind: 'protocol', status: 409, error },
      });
    }
    expect(
      parseLiveErrorResponse(
        golden.write.control_invalid_body!.status,
        golden.write.control_invalid_body!.body,
      ),
    ).toEqual({ ok: true, value: { kind: 'protocol', status: 400, error: 'invalid_body' } });
    expect(
      parseLiveErrorResponse(
        golden.write.control_not_found!.status,
        golden.write.control_not_found!.body,
      ),
    ).toEqual({ ok: true, value: { kind: 'denied', status: 404, error: 'not_found' } });
    expect(liveErrorLabel('version_conflict')).toBe('Task changed; reload required');
    expect(liveErrorLabel('invalid_transition')).toBe('Task status does not allow this action');
    expect(liveErrorLabel('missing_checkpoint')).toBe('No retained checkpoint for this task');
    expect(liveErrorLabel('control_blocked')).toBe(
      'Refused by a safety guard of this task (for example loop, drift or budget limits)',
    );
    expect(liveErrorLabel('emergency_stop_active')).toBe(
      'Blocked: the emergency stop is active. Release the emergency stop first.',
    );
    expect(liveErrorLabel('emergency_stop_not_released')).toBe(
      'Blocked: the emergency stop halted this task and the release did not include it',
    );
    expect(liveErrorLabel('not_found')).toBe('Not found');
    expect(liveErrorLabel('route_not_allowed')).toBe('Route not allowed');
  });

  it('parses every Rust-generated steering response and fails closed on malformed variants', () => {
    expect(golden.write.steer_success!.status).toBe(200);
    expect(golden.write.steer_success!.content_type).toContain('application/json');
    const steer = parseLiveSteerResponse(golden.write.steer_success!.body, 'task-omega');
    expect(steer.ok).toBe(true);
    if (steer.ok) {
      expect(steer.value.task_id).toBe('task-omega');
      expect(steer.value.status).toBe('queued');
      expect(steer.value.version).toBe(3);
      expect(steer.value.step).toBe(0);
    }
    for (const [body, expectedId, label] of [
      [golden.write.steer_success!.body, 'task-alpha', LIVE_PAYLOAD_INVALID],
      [
        { ...(golden.write.steer_success!.body as Record<string, unknown>), extra: true },
        'task-omega',
        LIVE_PAYLOAD_INVALID,
      ],
      [
        {
          contract_version: 10,
          task: (golden.write.steer_success!.body as { task: unknown }).task,
        },
        'task-omega',
        LIVE_CONTRACT_VERSION,
      ],
      [
        { contract_version: 18, task: { task_id: 'task-omega' } },
        'task-omega',
        LIVE_PAYLOAD_INVALID,
      ],
      [golden.write.steer_success!.body, 'bad id', LIVE_PAYLOAD_INVALID],
      [null, 'task-omega', LIVE_PAYLOAD_INVALID],
    ] as const) {
      expect(parseLiveSteerResponse(body, expectedId), JSON.stringify(body)).toEqual({
        ok: false,
        label,
      });
    }
    for (const key of [
      'steer_version_conflict',
      'steer_invalid_transition',
      'steer_invalid_body',
      'steer_not_found',
    ] as const) {
      const [status, error, kind] = {
        steer_version_conflict: [409, 'version_conflict', 'protocol'],
        steer_invalid_transition: [409, 'invalid_transition', 'protocol'],
        steer_invalid_body: [400, 'invalid_body', 'protocol'],
        steer_not_found: [404, 'not_found', 'denied'],
      }[key] as [number, string, string];
      const record = golden.write[key]!;
      expect(record.status, key).toBe(status);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind, status, error },
      });
    }
    // The invalidation-only steering capture parses as a task summary and
    // carries a versioned task; its malformed-body refusals map to invalid_body.
    expect(golden.write.steer_invalidated!.status).toBe(200);
    const invalidated = parseLiveSteerResponse(golden.write.steer_invalidated!.body, 'task-omega');
    expect(invalidated.ok).toBe(true);
    if (invalidated.ok) {
      expect(invalidated.value.task_id).toBe('task-omega');
      expect(invalidated.value.version).toBe(4);
    }
    for (const key of [
      'steer_empty_invalid_body',
      'steer_step_below_from_invalid_body',
      'steer_duplicate_step_invalid_body',
      'steer_invalid_approval_invalid_body',
      'steer_too_many_invalid_body',
    ] as const) {
      const record = golden.write[key]!;
      expect(record.status, key).toBe(400);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind: 'protocol', status: 400, error: 'invalid_body' },
      });
    }
  });

  it('matches the Rust approval key sets, statuses, decisions and error labels', () => {
    expect(rustStringArray(productApiSource, 'PRODUCT_APPROVAL_KEYS')).toEqual([
      ...LIVE_APPROVAL_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_APPROVAL_LIST_KEYS')).toEqual([
      ...LIVE_APPROVAL_LIST_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_APPROVAL_RESPONSE_KEYS')).toEqual([
      ...LIVE_APPROVAL_RESPONSE_KEYS,
    ]);
    expect(rustNumberConst(productApiSource, 'PRODUCT_APPROVAL_LIST_LIMIT')).toBe(
      String(LIVE_APPROVAL_LIST_LIMIT),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_APPROVAL_HASH_CHARS')).toBe(
      String(LIVE_APPROVAL_HASH_CHARS),
    );
    expect(LIVE_APPROVAL_KEYS).toHaveLength(16);
    expect(LIVE_APPROVAL_LIST_KEYS).toHaveLength(4);
    expect(LIVE_APPROVAL_RESPONSE_KEYS).toHaveLength(2);
    expect(LIVE_APPROVAL_STATUSES).toEqual([
      'pending',
      'approved',
      'denied',
      'invalidated',
      'consumed',
      'expired',
    ]);
    expect(LIVE_APPROVAL_DECISIONS).toEqual(['approve', 'deny']);
    expect(LIVE_APPROVAL_DECISION_BODY_KEYS).toEqual(['decision', 'expected_scope_hash']);
    expect(LIVE_APPROVAL_RISK_LABELS).toEqual([
      'R0_observe',
      'R1_low',
      'R2_modify',
      'R3_sensitive',
      'R4_critical',
    ]);
    for (const risk of LIVE_APPROVAL_RISK_LABELS) {
      expect(policySource, risk).toContain(`"${risk}"`);
    }
    for (const status of LIVE_APPROVAL_STATUSES) {
      expect(productApiSource, status).toContain(`"${status}"`);
    }
    for (const decision of LIVE_APPROVAL_DECISIONS) {
      expect(productApiSource, decision).toContain(`"${decision}" => Some(Self::`);
    }
    expect(LIVE_ERROR_INVALID_QUERY).toBe('invalid_query');
    expect(LIVE_ERROR_SCOPE_MISMATCH).toBe('scope_mismatch');
    expect(LIVE_ERROR_APPROVAL_EXPIRED).toBe('approval_expired');
    for (const [name, label] of [
      ['PRODUCT_ERROR_INVALID_QUERY', 'invalid_query'],
      ['PRODUCT_ERROR_NOT_FOUND', 'not_found'],
      ['PRODUCT_ERROR_SCOPE_MISMATCH', 'scope_mismatch'],
      ['PRODUCT_ERROR_APPROVAL_EXPIRED', 'approval_expired'],
      ['PRODUCT_ERROR_INVALID_TRANSITION', 'invalid_transition'],
      ['PRODUCT_ERROR_INVALID_BODY', 'invalid_body'],
      ['PRODUCT_ERROR_OWNER_REQUIRED', 'owner_required'],
      ['PRODUCT_ERROR_SOURCE_UNAVAILABLE', 'source_unavailable'],
    ] as const) {
      const match = new RegExp(`pub const ${name}: &str = "([a-z_]+)";`).exec(productApiSource);
      expect(match?.[1], name).toBe(label);
    }
    expect(remoteSource).toContain('segments[4] == "approvals"');
    expect(remoteSource).toContain('segments[6] == "decision"');
    expect(remoteSource).toContain('fn valid_product_approval_hash');
    expect(remoteSource).toContain('PRODUCT_ERROR_INVALID_QUERY');
  });

  it('parses every Rust-generated approval response and fails closed on malformed variants', () => {
    expect(golden.write.approvals_list!.status).toBe(200);
    expect(golden.write.approvals_list!.content_type).toContain('application/json');
    const list = parseLiveApprovalList(golden.write.approvals_list!.body, golden.project_id);
    expect(list.ok).toBe(true);
    if (!list.ok) {
      throw new Error(list.label);
    }
    expect(list.value.project_id).toBe(golden.project_id);
    expect(list.value.truncated).toBe(false);
    expect(list.value.approvals.map((approval) => approval.approval_id)).toEqual([
      'approval-000001',
      'approval-000002',
      'approval-000003',
      'approval-000004',
    ]);
    const first = list.value.approvals[0]!;
    expect(first.project_id).toBe(golden.project_id);
    expect(first.task_id).toBe('task-alpha');
    expect(first.tool).toBe('filesystem');
    expect(first.operation).toBe('write_file');
    expect(first.target).toBe('src/report.txt');
    expect(first.parameters).toEqual({ path: 'src/report.txt', mode: 'append' });
    expect(first.credential_scope).toEqual(['workspace-files']);
    expect(first.risk).toBe('R2_modify');
    expect(first.scope_hash).toHaveLength(LIVE_APPROVAL_HASH_CHARS);
    expect(first.scope_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(first.status).toBe('pending');
    expect(first.one_time).toBe(false);
    expect(typeof first.expires_at).toBe('number');
    expect(first.decided_at).toBeNull();
    expect(first.decided_by).toBeNull();
    const deniedRow = list.value.approvals[1]!;
    expect(deniedRow.one_time).toBe(true);
    expect(deniedRow.expires_at).toBeNull();
    expect(deniedRow.credential_scope).toEqual(['provider-key', 'workspace-files']);
    expect(deniedRow.risk).toBe('R3_sensitive');
    expect(list.value.approvals[2]!.parameters).toEqual({ path: 'src/config.js', line: 1 });
    expect(list.value.approvals[3]!.risk).toBe('R0_observe');

    expect(golden.write.approval_decision_approve!.status).toBe(200);
    expect(golden.write.approval_decision_approve!.content_type).toContain('application/json');
    const approveBody = golden.write.approval_decision_approve!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };
    const approved = parseLiveApprovalDecisionResponse(approveBody, {
      projectId: golden.project_id,
      approvalId: 'approval-000001',
    });
    expect(approved.ok).toBe(true);
    if (approved.ok) {
      expect(approved.value.approval_id).toBe('approval-000001');
      expect(approved.value.status).toBe('approved');
      expect(typeof approved.value.decided_at).toBe('number');
      expect(approved.value.decided_by ?? '').toMatch(/^remote:/);
    }
    expect(golden.write.approval_decision_deny!.status).toBe(200);
    const denyBody = golden.write.approval_decision_deny!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };
    const denied = parseLiveApprovalDecisionResponse(denyBody, {
      projectId: golden.project_id,
      approvalId: 'approval-000002',
    });
    expect(denied.ok).toBe(true);
    if (denied.ok) {
      expect(denied.value.status).toBe('denied');
      expect(typeof denied.value.decided_at).toBe('number');
      expect(denied.value.decided_by).toBeNull();
    }
    for (const [body, expected, label] of [
      [
        approveBody,
        { projectId: golden.project_id, approvalId: 'approval-000002' },
        LIVE_PAYLOAD_INVALID,
      ],
      [
        approveBody,
        { projectId: 'project-b', approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [approveBody, { projectId: golden.project_id, approvalId: 'bad id' }, LIVE_PAYLOAD_INVALID],
      [
        { ...approveBody, extra: true },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [
        { contract_version: 10, approval: approveBody.approval },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_CONTRACT_VERSION,
      ],
      [
        {
          contract_version: 18,
          approval: {
            ...approveBody.approval,
            status: 'pending',
            decided_at: null,
            decided_by: null,
          },
        },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [null, { projectId: golden.project_id, approvalId: 'approval-000001' }, LIVE_PAYLOAD_INVALID],
    ] as const) {
      expect(parseLiveApprovalDecisionResponse(body, expected), JSON.stringify(body)).toEqual({
        ok: false,
        label,
      });
    }
    for (const [key, status, error, kind] of [
      ['approvals_list_invalid_query', 400, 'invalid_query', 'protocol'],
      ['approval_decision_scope_mismatch', 409, 'scope_mismatch', 'protocol'],
      ['approval_decision_invalid_transition', 409, 'invalid_transition', 'protocol'],
      ['approval_decision_expired', 409, 'approval_expired', 'protocol'],
      ['approval_decision_not_found', 404, 'not_found', 'denied'],
      ['approval_decision_invalid_body', 400, 'invalid_body', 'protocol'],
    ] as const) {
      const record = golden.write[key]!;
      expect(record.status, key).toBe(status);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind, status, error },
      });
    }
    expect(liveErrorLabel(LIVE_ERROR_INVALID_QUERY)).toBe('Request query rejected');
    expect(liveErrorLabel(LIVE_ERROR_SCOPE_MISMATCH)).toBe(
      'Approval scope changed; reload required',
    );
    expect(liveErrorLabel(LIVE_ERROR_APPROVAL_EXPIRED)).toBe('Approval expired');
    expect(liveErrorLabel('invalid_transition')).toBe('Task status does not allow this action');
    expect(liveApprovalDecisionErrorLabel('invalid_transition')).toBe(
      'Approval is no longer pending',
    );
    expect(liveApprovalDecisionErrorLabel('scope_mismatch')).toBe(
      'Approval scope changed; reload required',
    );
    expect(liveApprovalDecisionErrorLabel('approval_expired')).toBe('Approval expired');
    expect(liveApprovalDecisionErrorLabel('not_found')).toBe('Not found');
    expect(liveApprovalDecisionErrorLabel('owner_required')).toBe('Owner session required');
  });
});

describe('live write client helpers', () => {
  it('submits one task with the exact body, CSRF header and a single request', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(201, golden.write.submit_created!.body);
    }) as unknown as typeof fetch;
    const result = await submitLiveTask({
      apiBase: '/proxy',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      goal: 'inspect the failing report',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.task_id).toBe('task-gamma');
      expect(result.value.status).toBe('queued');
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/proxy/api/v1/projects/${golden.project_id}/tasks`);
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({
      task_id: 'task-gamma',
      goal: 'inspect the failing report',
    });
    // The request producer emits each required JSON key exactly once.
    expect(String(calls[0]!.init.body).match(/"task_id"/g)).toHaveLength(1);
    expect(String(calls[0]!.init.body).match(/"goal"/g)).toHaveLength(1);

    // A refusal performs exactly one request too (no automatic retry).
    let refusedCalls = 0;
    const refused = await submitLiveTask({
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      goal: 'inspect the failing report',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () => {
        refusedCalls += 1;
        return fakeJsonResponse(403, { error: 'owner_required' });
      }) as unknown as typeof fetch,
    });
    expect(refused).toEqual({ ok: false, label: 'owner_required' });
    expect(refusedCalls).toBe(1);

    // Invalid inputs never reach the network.
    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(201, golden.write.submit_created!.body);
    }) as unknown as typeof fetch;
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'bad id',
        goal: 'inspect the failing report',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        goal: 'inspect the failing report',
        csrfToken: '',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    for (const badGoal of [
      '',
      ' ',
      '\u00a0',
      '\u3000',
      'x'.repeat(LIVE_GOAL_MAX_CHARS + 1),
      '😀'.repeat(LIVE_GOAL_MAX_CHARS + 1),
      'line\nbreak',
      'tab\tgoal',
      'carriage\rreturn',
      'del\u007fgoal',
      'c1\u0085goal',
      'line\u2028separator',
      'paragraph\u2029separator',
    ]) {
      expect(
        await submitLiveTask({
          apiBase: '',
          projectId: golden.project_id,
          taskId: 'task-gamma',
          goal: badGoal,
          csrfToken: 'csrf-token-0123456789',
          fetchImpl: noNetwork,
        }),
      ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    }
    expect(invalidCalls).toBe(0);
    expect(isLiveGoal('inspect the failing report')).toBe(true);
    expect(isLiveGoal(' padded goal ')).toBe(true);
    expect(isLiveGoal('x'.repeat(LIVE_GOAL_MAX_CHARS))).toBe(true);
    expect(isLiveGoal('é'.repeat(LIVE_GOAL_MAX_CHARS))).toBe(true);
    expect(isLiveGoal('😀'.repeat(LIVE_GOAL_MAX_CHARS))).toBe(true);
    expect(isLiveGoal('')).toBe(false);
    expect(isLiveGoal(' ')).toBe(false);
    expect(isLiveGoal('\u00a0')).toBe(false);
    expect(isLiveGoal('\u3000')).toBe(false);
    expect(isLiveGoal('\ufeff')).toBe(false);
    expect(isLiveGoal('goal\u200e text')).toBe(true);
    expect(isLiveGoal('x'.repeat(LIVE_GOAL_MAX_CHARS + 1))).toBe(false);
    expect(isLiveGoal('😀'.repeat(LIVE_GOAL_MAX_CHARS + 1))).toBe(false);
    expect(isLiveGoal('line\nbreak')).toBe(false);
    expect(isLiveGoal('tab\tgoal')).toBe(false);
    expect(isLiveGoal('carriage\rreturn')).toBe(false);
    expect(isLiveGoal('del\u007fgoal')).toBe(false);
    expect(isLiveGoal('c1\u0085goal')).toBe(false);
    expect(isLiveGoal('line\u2028separator')).toBe(false);
    expect(isLiveGoal('paragraph\u2029separator')).toBe(false);
    expect(isLiveGoal(null)).toBe(false);
  });

  it('requires the documented success statuses and fails closed on write-route resync bodies', async () => {
    const submitCreated = golden.write.submit_created!.body;
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        goal: 'inspect the failing report',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () => fakeJsonResponse(200, submitCreated)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        goal: 'inspect the failing report',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        goal: 'inspect the failing report',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () =>
          fakeJsonResponse(403, golden.write.submit_bad_csrf!.body)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: 'csrf or origin check failed' });
  });

  it('maps a network failure once and keeps the merged task list sorted and capped', async () => {
    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(
      await submitLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        goal: 'inspect the failing report',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: offline,
      }),
    ).toEqual({ ok: false, label: 'network_error' });
    expect(networkCalls).toBe(1);

    const list = {
      project_id: golden.project_id,
      tasks: [
        {
          task_id: 'task-alpha',
          status: 'running',
          step: 1,
          version: 2,
          attempt: 1,
          wait_reason: null,
          resume_policy: 'auto' as const,
          next_eligible_at: null,
          updated_at: 1767225600,
        },
        {
          task_id: 'task-beta',
          status: 'queued',
          step: 0,
          version: 1,
          attempt: 1,
          wait_reason: null,
          resume_policy: 'auto' as const,
          next_eligible_at: null,
          updated_at: 1767225600,
        },
      ],
      truncated: false,
    };
    const created = {
      task_id: 'task-gamma',
      status: 'queued',
      step: 0,
      version: 1,
      attempt: 1,
      wait_reason: null,
      resume_policy: 'auto' as const,
      next_eligible_at: null,
      updated_at: 1767225600,
    };
    const merged = mergeLiveTask(list, created);
    expect(merged.tasks.map((task) => task.task_id)).toEqual([
      'task-alpha',
      'task-beta',
      'task-gamma',
    ]);
    expect(merged.truncated).toBe(false);
    expect(list.tasks).toHaveLength(2);
    const replaced = mergeLiveTask(list, { ...created, task_id: 'task-beta', version: 2 });
    expect(replaced.tasks.map((task) => task.task_id)).toEqual(['task-alpha', 'task-beta']);
    expect(replaced.tasks[1]!.version).toBe(2);
    const middle = mergeLiveTask(list, { ...created, task_id: 'task-aardvark' });
    expect(middle.tasks.map((task) => task.task_id)).toEqual([
      'task-aardvark',
      'task-alpha',
      'task-beta',
    ]);

    const full = {
      project_id: golden.project_id,
      tasks: Array.from({ length: LIVE_TASK_LIST_LIMIT }, (_, index) => ({
        ...created,
        task_id: `task-${String(index).padStart(3, '0')}`,
      })),
      truncated: false,
    };
    const capped = mergeLiveTask(full, { ...created, task_id: 'task-zzz' });
    expect(capped.tasks).toHaveLength(LIVE_TASK_LIST_LIMIT);
    expect(capped.truncated).toBe(true);
    expect(capped.tasks[0]!.task_id).toBe('task-000');
    expect(capped.tasks[capped.tasks.length - 1]!.task_id).toBe('task-255');
    const alreadyTruncated = mergeLiveTask(
      {
        project_id: golden.project_id,
        tasks: Array.from({ length: LIVE_TASK_LIST_LIMIT }, (_, index) => ({
          ...created,
          task_id: `task-${String(index).padStart(3, '0')}`,
        })),
        truncated: true,
      },
      { ...created, task_id: 'task-aardvark' },
    );
    expect(alreadyTruncated.truncated).toBe(true);
    expect(alreadyTruncated.tasks).toHaveLength(LIVE_TASK_LIST_LIMIT);
  });
});

describe('live task control client helpers', () => {
  it('sends one control action with the exact body, CSRF header and no retry', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.control_stop!.body);
    }) as unknown as typeof fetch;
    const result = await controlLiveTask({
      apiBase: '/proxy',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      action: 'stop',
      expectedVersion: 2,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.task_id).toBe('task-gamma');
      expect(result.value.status).toBe('stopped');
      expect(result.value.version).toBe(3);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(
      `/proxy/api/v1/projects/${golden.project_id}/tasks/task-gamma/control`,
    );
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({
      action: 'stop',
      expected_version: 2,
    });
    // The request body emits each required key exactly once and never carries
    // a pause checkpoint.
    expect(String(calls[0]!.init.body).match(/"action"/g)).toHaveLength(1);
    expect(String(calls[0]!.init.body).match(/"expected_version"/g)).toHaveLength(1);
    expect(String(calls[0]!.init.body)).not.toContain('checkpoint');

    for (const [action, body, expectedStatus, expectedVersion] of [
      ['cancel', golden.write.control_cancel!.body, 'cancelled', 4],
      ['resume', golden.write.control_resume!.body, 'queued', 3],
    ] as const) {
      let actionCalls = 0;
      const one = await controlLiveTask({
        apiBase: '',
        projectId: golden.project_id,
        taskId: 'task-gamma',
        action,
        expectedVersion,
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () => {
          actionCalls += 1;
          return fakeJsonResponse(200, body);
        }) as unknown as typeof fetch,
      });
      expect(one.ok && one.value.status, action).toBe(expectedStatus);
      expect(actionCalls, action).toBe(1);
    }

    // A refusal performs exactly one request too (no automatic retry).
    let refusedCalls = 0;
    const refused = await controlLiveTask({
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      action: 'resume',
      expectedVersion: 3,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () => {
        refusedCalls += 1;
        return fakeJsonResponse(409, golden.write.control_version_conflict!.body);
      }) as unknown as typeof fetch,
    });
    expect(refused).toEqual({ ok: false, label: 'version_conflict' });
    expect(refusedCalls).toBe(1);

    for (const [status, body, label] of [
      [400, golden.write.control_invalid_body!.body, 'invalid_body'],
      [404, golden.write.control_not_found!.body, 'not_found'],
      [409, golden.write.control_invalid_transition!.body, 'invalid_transition'],
      [409, golden.write.control_missing_checkpoint!.body, 'missing_checkpoint'],
      [409, golden.write.control_blocked!.body, 'emergency_stop_active'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await controlLiveTask({
          apiBase: '',
          projectId: golden.project_id,
          taskId: 'task-gamma',
          action: 'stop',
          expectedVersion: 2,
          csrfToken: 'csrf-token-0123456789',
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, body);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(body),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(body)).toBe(1);
    }
  });

  it('validates the action and expected version before any request', async () => {
    expect(isLiveControlAction('pause')).toBe(true);
    expect(isLiveControlAction('stop')).toBe(true);
    expect(isLiveControlAction('cancel')).toBe(true);
    expect(isLiveControlAction('resume')).toBe(true);
    for (const value of ['PAUSE', 'STOP', '', 'restart', null, 1]) {
      expect(isLiveControlAction(value), String(value)).toBe(false);
    }
    expect(isLiveExpectedVersion(1)).toBe(true);
    expect(isLiveExpectedVersion(LIVE_EXPECTED_VERSION_MAX)).toBe(true);
    for (const value of [0, -1, 1.5, LIVE_EXPECTED_VERSION_MAX + 1, Number.NaN, '1', null]) {
      expect(isLiveExpectedVersion(value), String(value)).toBe(false);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.control_stop!.body);
    }) as unknown as typeof fetch;
    const baseInput = {
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      action: 'stop' as const,
      expectedVersion: 2,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: noNetwork,
    };
    for (const patch of [
      { action: 'restart' as unknown as 'stop' },
      { expectedVersion: 0 },
      { expectedVersion: LIVE_EXPECTED_VERSION_MAX + 1 },
      { expectedVersion: 1.5 },
      { csrfToken: '' },
      { taskId: 'bad id' },
      { projectId: 'bad id' },
      { apiBase: 'https://example.test' },
    ]) {
      expect(await controlLiveTask({ ...baseInput, ...patch }), JSON.stringify(patch)).toEqual({
        ok: false,
        label: patch.apiBase ? LIVE_API_BASE_INVALID : LIVE_PAYLOAD_INVALID,
      });
    }
    expect(invalidCalls).toBe(0);
  });

  it('requires status 200, fails closed on malformed bodies and maps network errors once', async () => {
    const input = {
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-gamma',
      action: 'stop' as const,
      expectedVersion: 2,
      csrfToken: 'csrf-token-0123456789',
    };
    expect(
      await controlLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(201, golden.write.control_stop!.body)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await controlLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 10,
            task: (golden.write.control_stop!.body as { task: unknown }).task,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await controlLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 18,
            task: {
              ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
              task_id: 'task-other',
            },
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await controlLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await controlLiveTask({ ...input, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });
});

describe('live steering client helpers', () => {
  it('sends one note-only steering request with the exact body, CSRF header and no retry', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.steer_success!.body);
    }) as unknown as typeof fetch;
    const result = await steerLiveTask({
      apiBase: '/proxy',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 2,
      fromStep: 0,
      note: 'focus on the verified report',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.task_id).toBe('task-omega');
      expect(result.value.status).toBe('queued');
      expect(result.value.version).toBe(3);
      expect(result.value.step).toBe(0);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(
      `/proxy/api/v1/projects/${golden.project_id}/tasks/task-omega/steer`,
    );
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const body = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      expected_version: 2,
      from_step: 0,
      invalidated_steps: [],
      invalidated_approvals: [],
      note: 'focus on the verified report',
    });
    expect(Object.keys(body).sort()).toEqual([...LIVE_STEER_BODY_KEYS].sort());
    for (const key of LIVE_STEER_BODY_KEYS) {
      expect(String(calls[0]!.init.body).match(new RegExp(`"${key}"`, 'g')), key).toHaveLength(1);
    }

    // A refusal performs exactly one request too (no automatic retry).
    let refusedCalls = 0;
    const refused = await steerLiveTask({
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 2,
      fromStep: 0,
      note: 'focus on the verified report',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () => {
        refusedCalls += 1;
        return fakeJsonResponse(409, golden.write.steer_version_conflict!.body);
      }) as unknown as typeof fetch,
    });
    expect(refused).toEqual({ ok: false, label: 'version_conflict' });
    expect(refusedCalls).toBe(1);

    for (const [status, goldenBody, label] of [
      [400, golden.write.steer_invalid_body!.body, 'invalid_body'],
      [404, golden.write.steer_not_found!.body, 'not_found'],
      [409, golden.write.steer_invalid_transition!.body, 'invalid_transition'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await steerLiveTask({
          apiBase: '',
          projectId: golden.project_id,
          taskId: 'task-omega',
          expectedVersion: 2,
          fromStep: 0,
          note: 'focus on the verified report',
          csrfToken: 'csrf-token-0123456789',
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }
  });

  it('validates the note, expected version and from step before any request', async () => {
    expect(isLiveSteerNote('focus')).toBe(true);
    expect(isLiveSteerNote(' ')).toBe(true);
    expect(isLiveSteerNote('x'.repeat(LIVE_NOTE_MAX_CHARS))).toBe(true);
    expect(isLiveSteerNote('😀'.repeat(LIVE_NOTE_MAX_CHARS))).toBe(true);
    for (const value of [
      '',
      'x'.repeat(LIVE_NOTE_MAX_CHARS + 1),
      'line\nbreak',
      'tab\tnote',
      'nul\u0000note',
      'del\u007fnote',
      'c1\u0085note',
      7,
      null,
      undefined,
      'lone\ud800surrogate',
      'lone\udfffsurrogate',
    ]) {
      expect(isLiveSteerNote(value), JSON.stringify(value)).toBe(false);
    }
    expect(isLiveSteerNote('valid \ud83d\ude00 pair')).toBe(true);
    expect(isLiveSteerStep(0)).toBe(true);
    expect(isLiveSteerStep(LIVE_STEP_MAX)).toBe(true);
    for (const value of [-1, 1.5, LIVE_STEP_MAX + 1, Number.NaN, '0', null]) {
      expect(isLiveSteerStep(value), String(value)).toBe(false);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.steer_success!.body);
    }) as unknown as typeof fetch;
    const baseInput = {
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 2,
      fromStep: 0,
      note: 'focus on the verified report',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: noNetwork,
    };
    for (const patch of [
      { note: '' },
      { note: 'lone\ud800surrogate' },
      { note: 'x'.repeat(LIVE_NOTE_MAX_CHARS + 1) },
      { note: 'line\nbreak' },
      { note: 'del\u007fnote' },
      { expectedVersion: 0 },
      { expectedVersion: LIVE_EXPECTED_VERSION_MAX + 1 },
      { expectedVersion: 1.5 },
      { fromStep: -1 },
      { fromStep: LIVE_STEP_MAX + 1 },
      { fromStep: 1.5 },
      { csrfToken: '' },
      { taskId: 'bad id' },
      { projectId: 'bad id' },
      { apiBase: 'https://example.test' },
    ]) {
      expect(await steerLiveTask({ ...baseInput, ...patch }), JSON.stringify(patch)).toEqual({
        ok: false,
        label: patch.apiBase ? LIVE_API_BASE_INVALID : LIVE_PAYLOAD_INVALID,
      });
    }
    expect(invalidCalls).toBe(0);
  });

  it('sends invalidation-only steering without a note key and validates both invalidation arrays', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.steer_invalidated!.body);
    }) as unknown as typeof fetch;
    const result = await steerLiveTask({
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 3,
      fromStep: 0,
      invalidatedSteps: [0, 2],
      invalidatedApprovals: ['approval-1', 'approval:2'],
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.version).toBe(4);
    }
    expect(calls).toHaveLength(1);
    const body = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      expected_version: 3,
      from_step: 0,
      invalidated_steps: [0, 2],
      invalidated_approvals: ['approval-1', 'approval:2'],
    });
    expect('note' in body).toBe(false);

    // Validators mirror the Rust bounds.
    expect(isLiveSteerInvalidatedSteps([])).toBe(true);
    expect(isLiveSteerInvalidatedSteps([0, 1, 2])).toBe(true);
    expect(isLiveSteerInvalidatedApprovals([])).toBe(true);
    expect(isLiveSteerInvalidatedApprovals(['approval-1', 'approval:2', 'a.b_c'])).toBe(true);
    const tooMany = Array.from({ length: LIVE_STEER_MAX_ITEMS + 1 }, (_, index) => index);
    for (const value of [
      null,
      '0',
      [0, 0],
      [-1],
      [LIVE_STEP_MAX + 1],
      [1.5],
      [Number.NaN],
      ['0'],
      tooMany,
    ]) {
      expect(isLiveSteerInvalidatedSteps(value), JSON.stringify(value)).toBe(false);
    }
    for (const value of [
      null,
      'approval-1',
      [''],
      ['bad id'],
      ['approval-1', ''],
      ['x'.repeat(65)],
      [7],
      Array.from({ length: LIVE_STEER_MAX_ITEMS + 1 }, (_, index) => `approval-${index}`),
    ]) {
      expect(isLiveSteerInvalidatedApprovals(value), JSON.stringify(value)).toBe(false);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.steer_invalidated!.body);
    }) as unknown as typeof fetch;
    const baseInput = {
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 3,
      fromStep: 1,
      invalidatedSteps: [1],
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: noNetwork,
    };
    for (const patch of [
      { invalidatedSteps: [0] },
      { invalidatedSteps: [1, 1] },
      { invalidatedSteps: tooMany },
      { invalidatedApprovals: ['bad id'] },
      { invalidatedApprovals: Array.from({ length: 17 }, (_, index) => `approval-${index}`) },
      { invalidatedSteps: [], invalidatedApprovals: [], note: undefined },
      { note: null as unknown as string },
    ]) {
      expect(await steerLiveTask({ ...baseInput, ...patch }), JSON.stringify(patch)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    expect(invalidCalls).toBe(0);
  });

  it('requires status 200, fails closed on malformed bodies and maps network errors once', async () => {
    const input = {
      apiBase: '',
      projectId: golden.project_id,
      taskId: 'task-omega',
      expectedVersion: 2,
      fromStep: 0,
      note: 'focus on the verified report',
      csrfToken: 'csrf-token-0123456789',
    };
    expect(
      await steerLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(201, golden.write.steer_success!.body)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await steerLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 10,
            task: (golden.write.steer_success!.body as { task: unknown }).task,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await steerLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 18,
            task: {
              ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
              task_id: 'task-other',
            },
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await steerLiveTask({
        ...input,
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await steerLiveTask({ ...input, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });

  it('loads pending approvals with one same-origin GET and no request parameters', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.approvals_list!.body);
    }) as unknown as typeof fetch;
    const result = await listLiveApprovals({
      apiBase: '/proxy',
      projectId: golden.project_id,
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.project_id).toBe(golden.project_id);
      expect(result.value.truncated).toBe(false);
      expect(result.value.approvals.map((approval) => approval.approval_id)).toEqual([
        'approval-000001',
        'approval-000002',
        'approval-000003',
        'approval-000004',
      ]);
      expect(result.value.approvals[0]!.status).toBe('pending');
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/proxy/api/v1/projects/${golden.project_id}/approvals`);
    expect(calls[0]!.url).not.toContain('?');
    expect(calls[0]!.init.method).toBe('GET');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(calls[0]!.init.body).toBeUndefined();

    for (const [status, goldenBody, label] of [
      [400, golden.write.approvals_list_invalid_query!.body, 'invalid_query'],
      [403, golden.errors.project_not_allowed!.body, 'project not allowed'],
      [401, golden.errors.unauthorized!.body, 'authentication required'],
      [503, golden.errors.source_unavailable!.body, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await listLiveApprovals({
          apiBase: '',
          projectId: golden.project_id,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }

    expect(
      await listLiveApprovals({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () =>
          fakeJsonResponse(201, golden.write.approvals_list!.body)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveApprovals({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(golden.write.approvals_list!.body as Record<string, unknown>),
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.approvals_list!.body);
    }) as unknown as typeof fetch;
    expect(
      await listLiveApprovals({
        apiBase: '',
        projectId: 'bad id',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveApprovals({
        apiBase: 'https://example.test',
        projectId: golden.project_id,
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(
      await listLiveApprovals({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: offline,
      }),
    ).toEqual({ ok: false, label: 'network_error' });
    expect(networkCalls).toBe(1);
  });

  it('decides one approval with the exact body, CSRF header and no retry', async () => {
    const approvalRows = (
      golden.write.approvals_list!.body as {
        approvals: Array<{ approval_id: string; scope_hash: string }>;
      }
    ).approvals;
    const hashFor = (approvalId: string) =>
      approvalRows.find((approval) => approval.approval_id === approvalId)!.scope_hash;
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.approval_decision_approve!.body);
    }) as unknown as typeof fetch;
    const approveHash = hashFor('approval-000001');
    const result = await decideLiveApproval({
      apiBase: '/proxy',
      projectId: golden.project_id,
      approvalId: 'approval-000001',
      decision: 'approve',
      expectedScopeHash: approveHash,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.approval_id).toBe('approval-000001');
      expect(result.value.status).toBe('approved');
      expect(typeof result.value.decided_at).toBe('number');
      expect(result.value.decided_by ?? '').toMatch(/^remote:/);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(
      `/proxy/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`,
    );
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const body = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({ decision: 'approve', expected_scope_hash: approveHash });
    expect(Object.keys(body).sort()).toEqual([...LIVE_APPROVAL_DECISION_BODY_KEYS].sort());
    for (const key of LIVE_APPROVAL_DECISION_BODY_KEYS) {
      expect(String(calls[0]!.init.body).match(new RegExp(`"${key}"`, 'g')), key).toHaveLength(1);
    }

    const denyHash = hashFor('approval-000002');
    const denyCalls: Array<{ url: string; init: RequestInit }> = [];
    const denied = await decideLiveApproval({
      apiBase: '',
      projectId: golden.project_id,
      approvalId: 'approval-000002',
      decision: 'deny',
      expectedScopeHash: denyHash,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        denyCalls.push({ url, init });
        return fakeJsonResponse(200, golden.write.approval_decision_deny!.body);
      }) as unknown as typeof fetch,
    });
    expect(denied.ok).toBe(true);
    if (denied.ok) {
      expect(denied.value.status).toBe('denied');
      expect(denied.value.decided_by).toBeNull();
      expect(typeof denied.value.decided_at).toBe('number');
    }
    expect(denyCalls).toHaveLength(1);
    expect(JSON.parse(String(denyCalls[0]!.init.body))).toEqual({
      decision: 'deny',
      expected_scope_hash: denyHash,
    });

    for (const [status, goldenBody, label] of [
      [409, golden.write.approval_decision_scope_mismatch!.body, 'scope_mismatch'],
      [409, golden.write.approval_decision_invalid_transition!.body, 'invalid_transition'],
      [409, golden.write.approval_decision_expired!.body, 'approval_expired'],
      [404, golden.write.approval_decision_not_found!.body, 'not_found'],
      [400, golden.write.approval_decision_invalid_body!.body, 'invalid_body'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
      [400, { error: 'invalid_query' }, 'invalid_query'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await decideLiveApproval({
          apiBase: '',
          projectId: golden.project_id,
          approvalId: 'approval-000001',
          decision: 'approve',
          expectedScopeHash: approveHash,
          csrfToken: 'csrf-token-0123456789',
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.approval_decision_approve!.body);
    }) as unknown as typeof fetch;
    const baseInput = {
      apiBase: '',
      projectId: golden.project_id,
      approvalId: 'approval-000001',
      decision: 'approve',
      expectedScopeHash: approveHash,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: noNetwork,
    };
    for (const patch of [
      { decision: 'pause' },
      { decision: 'Approve' },
      { expectedScopeHash: approveHash.toUpperCase() },
      { expectedScopeHash: approveHash.slice(1) },
      { expectedScopeHash: 'g'.repeat(64) },
      { approvalId: '' },
      { approvalId: 'bad id' },
      { approvalId: 'x'.repeat(65) },
      { csrfToken: '' },
      { projectId: 'bad id' },
      { apiBase: 'https://example.test' },
    ]) {
      expect(
        await decideLiveApproval({
          ...baseInput,
          ...patch,
        } as Parameters<typeof decideLiveApproval>[0]),
        JSON.stringify(patch),
      ).toEqual({
        ok: false,
        label: patch.apiBase ? LIVE_API_BASE_INVALID : LIVE_PAYLOAD_INVALID,
      });
    }
    expect(invalidCalls).toBe(0);

    const validInput = {
      apiBase: '',
      projectId: golden.project_id,
      approvalId: 'approval-000001',
      decision: 'approve' as const,
      expectedScopeHash: approveHash,
      csrfToken: 'csrf-token-0123456789',
    };
    const approveBody = golden.write.approval_decision_approve!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };
    expect(
      await decideLiveApproval({
        ...validInput,
        fetchImpl: (async () => fakeJsonResponse(201, approveBody)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await decideLiveApproval({
        ...validInput,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 10,
            approval: approveBody.approval,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await decideLiveApproval({
        ...validInput,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            contract_version: 18,
            approval: { ...approveBody.approval, approval_id: 'approval-000002' },
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await decideLiveApproval({
        ...validInput,
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await decideLiveApproval({ ...validInput, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });
});

describe('live emergency stop contract binding, parsers and helpers', () => {
  it('binds the emergency-stop key sets and bounds and parses every Rust-generated response', () => {
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_STOP_KEYS')).toEqual([
      ...LIVE_EMERGENCY_STOP_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS')).toEqual([
      ...LIVE_EMERGENCY_REPORT_RESPONSE_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_REPORT_KEYS')).toEqual([
      ...LIVE_EMERGENCY_REPORT_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_HALTED_TASK_KEYS')).toEqual([
      ...LIVE_EMERGENCY_HALTED_TASK_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_TRIGGER_KEYS')).toEqual([
      ...LIVE_EMERGENCY_TRIGGER_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_EFFECT_KEYS')).toEqual([
      ...LIVE_EMERGENCY_EFFECT_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EMERGENCY_REPORT_RESPONSE_KEYS')).toEqual([
      'contract_version',
      'emergency_stop',
      'report',
    ]);
    expect([...LIVE_EMERGENCY_WRITE_RESPONSE_KEYS]).toEqual(['contract_version', 'emergency_stop']);
    expect([...LIVE_EMERGENCY_RELEASE_BODY_KEYS]).toEqual(['expected_version', 'selected']);
    expect(rustNumberConst(productApiSource, 'PRODUCT_EMERGENCY_REPORT_LIMIT')).toBe(
      String(LIVE_EMERGENCY_REPORT_LIMIT),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_MAX_EMERGENCY_SELECTION')).toBe(
      String(LIVE_EMERGENCY_MAX_SELECTED),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_SELECTION_TOKEN_MAX_CHARS')).toBe(
      String(LIVE_EMERGENCY_TOKEN_CHARS),
    );

    const activate = parseLiveEmergencyStopWriteResponse(
      golden.write.emergency_stop_activate!.body,
    );
    expect(activate.ok).toBe(true);
    if (activate.ok) {
      expect(activate.value.emergency_stop.active).toBe(true);
      expect(activate.value.emergency_stop.version).toBe(1);
      expect(activate.value.emergency_stop.last_actor).toBe('remote:device-2');
    }
    const release = parseLiveEmergencyStopWriteResponse(golden.write.emergency_stop_release!.body);
    expect(release.ok).toBe(true);
    if (release.ok) {
      expect(release.value.emergency_stop.active).toBe(false);
      expect(release.value.emergency_stop.released_at).not.toBeNull();
    }
    const report = parseLiveEmergencyStopReportResponse(golden.write.emergency_stop_get!.body);
    expect(report.ok).toBe(true);
    if (report.ok) {
      expect(report.value.report.halted_tasks.map((task) => task.task_id)).toEqual([
        'task-alpha',
        'task-omega',
      ]);
      expect(report.value.report.halted_tasks[0]!.status).toBe('stopped');
      expect(report.value.report.halted_triggers).toEqual([]);
      expect(report.value.report.uncertain_effects).toEqual([]);
      expect(report.value.report.truncated).toBe(false);
    }
    const after = parseLiveEmergencyStopReportResponse(
      golden.write.emergency_stop_get_after_release!.body,
    );
    expect(after.ok).toBe(true);
    if (after.ok) {
      expect(after.value.emergency_stop.active).toBe(false);
      expect(after.value.emergency_stop.version).toBe(2);
    }

    const state = (
      golden.write.emergency_stop_activate!.body as {
        emergency_stop: Record<string, unknown>;
      }
    ).emergency_stop;
    for (const variant of [
      { ...state, extra: 1 },
      { ...state, active: 'yes' },
      { ...state, version: -1 },
      { ...state, version: 1.5 },
      { ...state, stop_epoch: -1 },
      { ...state, last_actor: 'bad\nactor' },
      { ...state, last_actor: 7 },
      { ...state, activated_at: -1 },
      { ...state, released_at: 'now' },
      { ...state, updated_at: -1 },
    ]) {
      expect(parseLiveEmergencyStopState(variant), JSON.stringify(variant)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    expect(
      parseLiveEmergencyStopWriteResponse({ contract_version: 10, emergency_stop: state }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    const reportBody = golden.write.emergency_stop_get!.body as {
      contract_version: number;
      emergency_stop: unknown;
      report: {
        halted_tasks: Array<Record<string, unknown>>;
        halted_triggers: unknown[];
        uncertain_effects: unknown[];
        truncated: boolean;
      };
    };
    const invalidReport = { ok: false, label: LIVE_PAYLOAD_INVALID };
    for (const variant of [
      { ...reportBody, extra: true },
      { ...reportBody, contract_version: 10 },
      { ...reportBody, report: { ...reportBody.report, truncated: true } },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [...reportBody.report.halted_tasks].reverse(),
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [{ ...reportBody.report.halted_tasks[0]!, extra: 1 }],
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [{ ...reportBody.report.halted_tasks[0]!, status: 'mystery' }],
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [{ ...reportBody.report.halted_tasks[0]!, project_id: 'bad id' }],
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [{ ...reportBody.report.halted_tasks[0]!, wait_reason: 'mystery' }],
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_triggers: [{ project_id: 'p', trigger_id: 't', extra: 1 }],
        },
      },
      {
        ...reportBody,
        report: {
          ...reportBody.report,
          uncertain_effects: [{ project_id: 'p', task_id: 't', idem_key: '', effect_id: 'e' }],
        },
      },
    ]) {
      expect(
        parseLiveEmergencyStopReportResponse(variant),
        JSON.stringify(variant).slice(0, 120),
      ).toEqual(
        variant.contract_version === 10
          ? { ok: false, label: LIVE_CONTRACT_VERSION }
          : invalidReport,
      );
    }
    const fullReport = {
      ...reportBody,
      report: {
        ...reportBody.report,
        halted_tasks: Array.from({ length: LIVE_EMERGENCY_REPORT_LIMIT }, (_, index) => ({
          ...reportBody.report.halted_tasks[0]!,
          project_id: 'golden-project',
          task_id: `task-${String(index).padStart(3, '0')}`,
        })),
        truncated: true,
      },
    };
    const fullParsed = parseLiveEmergencyStopReportResponse(fullReport);
    expect(fullParsed.ok).toBe(true);
    if (fullParsed.ok) {
      expect(fullParsed.value.report.halted_tasks).toHaveLength(LIVE_EMERGENCY_REPORT_LIMIT);
      expect(fullParsed.value.report.truncated).toBe(true);
    }
    expect(
      parseLiveEmergencyStopReportResponse({
        ...reportBody,
        report: { ...fullReport.report, truncated: false },
      }),
    ).toEqual(invalidReport);
    expect(
      parseLiveEmergencyStopReportResponse({
        ...reportBody,
        report: {
          ...reportBody.report,
          halted_tasks: [
            reportBody.report.halted_tasks[0]!,
            { ...reportBody.report.halted_tasks[0]! },
          ],
          truncated: false,
        },
      }),
    ).toEqual(invalidReport);

    for (const [key, status, error, kind] of [
      ['emergency_stop_activate_conflict', 409, 'control_blocked', 'protocol'],
      ['emergency_stop_get_invalid_query', 400, 'invalid_query', 'protocol'],
      ['emergency_stop_release_invalid_body', 400, 'invalid_body', 'protocol'],
      ['emergency_stop_release_version_conflict', 409, 'version_conflict', 'protocol'],
    ] as const) {
      const record = golden.write[key]!;
      expect(record.status, key).toBe(status);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind, status, error },
      });
    }
  });

  it('reads the report, activates with an empty body and releases with the exact body, once each', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, golden.write.emergency_stop_get!.body);
    }) as unknown as typeof fetch;
    const report = await fetchLiveEmergencyStopReport({ apiBase: '/proxy', fetchImpl });
    expect(report.ok).toBe(true);
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('/proxy/api/v1/emergency-stop');
    expect(calls[0]!.init.method).toBe('GET');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toEqual({ Accept: 'application/json' });

    let activateCalls = 0;
    const activate = await activateLiveEmergencyStop({
      apiBase: '',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        activateCalls += 1;
        calls.push({ url, init });
        return fakeJsonResponse(200, golden.write.emergency_stop_activate!.body);
      }) as unknown as typeof fetch,
    });
    expect(activate.ok).toBe(true);
    expect(activateCalls).toBe(1);
    const activateCall = calls[calls.length - 1]!;
    expect(activateCall.url).toBe('/api/v1/emergency-stop');
    expect(activateCall.init.method).toBe('POST');
    expect(activateCall.init.credentials).toBe('same-origin');
    expect(activateCall.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    expect(String(activateCall.init.body)).toBe('{}');

    let releaseCalls = 0;
    const baseRelease = {
      apiBase: '',
      expectedVersion: 1,
      selected: [{ project_id: 'golden-project', task_id: 'task-alpha' }],
      csrfToken: 'csrf-token-0123456789',
    };
    const release = await releaseLiveEmergencyStop({
      ...baseRelease,
      fetchImpl: (async (url: string, init: RequestInit) => {
        releaseCalls += 1;
        calls.push({ url, init });
        return fakeJsonResponse(200, golden.write.emergency_stop_release!.body);
      }) as unknown as typeof fetch,
    });
    expect(release.ok).toBe(true);
    expect(releaseCalls).toBe(1);
    const releaseCall = calls[calls.length - 1]!;
    expect(releaseCall.url).toBe('/api/v1/emergency-stop/release');
    expect(releaseCall.init.method).toBe('POST');
    expect(releaseCall.init.headers).toMatchObject({
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const body = JSON.parse(String(releaseCall.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      expected_version: 1,
      selected: [{ project_id: 'golden-project', task_id: 'task-alpha' }],
    });
    expect(Object.keys(body).sort()).toEqual([...LIVE_EMERGENCY_RELEASE_BODY_KEYS].sort());

    let refusedCalls = 0;
    expect(
      await activateLiveEmergencyStop({
        apiBase: '',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () => {
          refusedCalls += 1;
          return fakeJsonResponse(409, golden.write.emergency_stop_activate_conflict!.body);
        }) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: 'control_blocked' });
    expect(refusedCalls).toBe(1);
    // A committed stop with a failed grant revocation stays readable.
    const revokeFailed = { error: 'emergency_stop_grant_revoke_failed' };
    // The ADR 0160 approval refusal: fixed label, 409, protocol kind, with the
    // golden fixture carrying the same label as the Rust constant.
    const stopAuthority = { error: 'emergency_stop_authority' };
    expect(parseLiveErrorResponse(409, stopAuthority)).toEqual({
      ok: true,
      value: { kind: 'protocol', status: 409, error: 'emergency_stop_authority' },
    });
    expect(parseLiveErrorResponse(200, stopAuthority).ok).toBe(false);
    expect(liveErrorLabel('emergency_stop_authority')).toBe(
      'Approval predates the latest emergency stop; request a fresh approval',
    );
    for (const key of [
      'route_scope_pin_approval_same_second',
      'approval_decision_emergency_stop',
      'approval_decision_stale_deny',
    ]) {
      expect(golden.write[key], key).toBeDefined();
    }
    const goldenStopAuthority = [
      golden.write.route_scope_pin_approval_same_second!,
      golden.write.approval_decision_emergency_stop!,
    ];
    for (const entry of goldenStopAuthority) {
      expect(entry.status).toBe(409);
      expect(entry.body).toEqual({ error: 'emergency_stop_authority' });
      expect(parseLiveErrorResponse(entry.status, entry.body)).toEqual({
        ok: true,
        value: { kind: 'protocol', status: 409, error: 'emergency_stop_authority' },
      });
      expect(liveErrorLabel((entry.body as { error: string }).error)).toBe(
        'Approval predates the latest emergency stop; request a fresh approval',
      );
    }
    expect(golden.write.approval_decision_stale_deny!.status).toBe(200);
    expect(
      (golden.write.approval_decision_stale_deny!.body as { approval: { status: string } }).approval
        .status,
    ).toBe('denied');
    expect(
      await activateLiveEmergencyStop({
        apiBase: '',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: (async () => fakeJsonResponse(503, revokeFailed)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: 'emergency_stop_grant_revoke_failed' });
    expect(parseLiveErrorResponse(503, revokeFailed)).toEqual({
      ok: true,
      value: {
        kind: 'unavailable',
        status: 503,
        error: 'emergency_stop_grant_revoke_failed',
      },
    });
    expect(parseLiveErrorResponse(409, revokeFailed).ok).toBe(false);
    expect(liveErrorLabel('emergency_stop_grant_revoke_failed')).toBe(
      'Emergency stop is active, but temporary grants were not all revoked; activate it again',
    );
    for (const [status, goldenBody, label] of [
      [400, golden.write.emergency_stop_release_invalid_body!.body, 'invalid_body'],
      [409, golden.write.emergency_stop_release_version_conflict!.body, 'version_conflict'],
      [403, { error: 'owner_required' }, 'owner_required'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [404, { error: 'not_found' }, 'not_found'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await releaseLiveEmergencyStop({
          ...baseRelease,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }

    expect(isLiveEmergencySelection([])).toBe(true);
    expect(
      isLiveEmergencySelection([{ project_id: 'golden-project', task_id: 'task-alpha' }]),
    ).toBe(true);
    const tooMany = Array.from({ length: LIVE_EMERGENCY_MAX_SELECTED + 1 }, (_, index) => ({
      project_id: 'golden-project',
      task_id: `task-${index}`,
    }));
    for (const value of [
      null,
      'task-alpha',
      [{ project_id: 'golden-project', task_id: 'task-alpha', extra: true }],
      [
        { project_id: 'golden-project', task_id: 'task-alpha' },
        { project_id: 'golden-project', task_id: 'task-alpha' },
      ],
      [{ project_id: 'bad id', task_id: 'task-alpha' }],
      [{ project_id: 'golden-project', task_id: 'x'.repeat(129) }],
      tooMany,
    ]) {
      expect(isLiveEmergencySelection(value), JSON.stringify(value).slice(0, 120)).toBe(false);
    }
    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, golden.write.emergency_stop_release!.body);
    }) as unknown as typeof fetch;
    for (const patch of [
      { expectedVersion: 0 },
      { expectedVersion: 1.5 },
      { expectedVersion: 1_000_001 },
      { selected: [{ project_id: 'bad id', task_id: 'task-alpha' }] },
      {
        selected: [
          { project_id: 'golden-project', task_id: 'task-alpha' },
          { project_id: 'golden-project', task_id: 'task-alpha' },
        ],
      },
      { selected: tooMany },
      { csrfToken: '' },
    ]) {
      expect(
        await releaseLiveEmergencyStop({ ...baseRelease, ...patch, fetchImpl: noNetwork }),
        JSON.stringify(patch).slice(0, 120),
      ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    }
    expect(
      await activateLiveEmergencyStop({ apiBase: '', csrfToken: '', fetchImpl: noNetwork }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await fetchLiveEmergencyStopReport({ apiBase: 'https://example.test', fetchImpl: noNetwork }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await fetchLiveEmergencyStopReport({ apiBase: '', fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(
      await activateLiveEmergencyStop({
        apiBase: '',
        csrfToken: 'csrf-token-0123456789',
        fetchImpl: offline,
      }),
    ).toEqual({ ok: false, label: 'network_error' });
    expect(await releaseLiveEmergencyStop({ ...baseRelease, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(3);
  });
});

describe('live payload validation', () => {
  const validTask = {
    task_id: 'task-alpha',
    status: 'running',
    step: 1,
    version: 2,
    attempt: 1,
    wait_reason: null,
    resume_policy: 'auto',
    next_eligible_at: null,
    updated_at: 1767225600,
  };

  it('accepts the exact task summary shape and rejects malformed variants fail-closed', () => {
    expect(parseLiveTaskSummary(validTask).ok).toBe(true);
    expect(
      parseLiveTaskSummary({ ...validTask, wait_reason: 'quota', next_eligible_at: 1767226000 }).ok,
    ).toBe(true);
    const bad: Array<Record<string, unknown>> = [
      { ...validTask, extra: 1 },
      { ...validTask, task_id: 'bad id' },
      { ...validTask, task_id: 'x'.repeat(65) },
      { ...validTask, status: 'invented_status' },
      { ...validTask, step: -1 },
      { ...validTask, step: 1.5 },
      { ...validTask, version: 0 },
      { ...validTask, version: 4_294_967_296 },
      { ...validTask, attempt: -1 },
      { ...validTask, wait_reason: 'invented_reason' },
      { ...validTask, wait_reason: 3 },
      { ...validTask, resume_policy: 'always' },
      { ...validTask, next_eligible_at: 'soon' },
      { ...validTask, updated_at: -1 },
    ];
    for (const value of bad) {
      expect(parseLiveTaskSummary(value), JSON.stringify(value)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    const { updated_at: _omitted, ...missing } = validTask;
    expect(parseLiveTaskSummary(missing)).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
  });

  it('validates list and detail wrappers, contract version, order and truncation', () => {
    const list = {
      contract_version: 18,
      project_id: 'project-a',
      tasks: [validTask, { ...validTask, task_id: 'task-beta' }],
      truncated: false,
    };
    expect(parseLiveTaskList(list, 'project-a').ok).toBe(true);
    expect(parseLiveTaskList({ ...list, contract_version: 3 }, 'project-a')).toEqual({
      ok: false,
      label: LIVE_CONTRACT_VERSION,
    });
    expect(parseLiveTaskList(list, 'project-b')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(
      parseLiveTaskList(
        { ...list, tasks: [{ ...validTask, task_id: 'task-beta' }, validTask] },
        'project-a',
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(parseLiveTaskList({ ...list, tasks: [validTask, validTask] }, 'project-a')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(parseLiveTaskList({ ...list, truncated: true }, 'project-a')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(parseLiveTaskList({ ...list, extra: true }, 'project-a')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    const tasks = Array.from({ length: 256 }, (_, index) => ({
      ...validTask,
      task_id: `task-${String(index).padStart(3, '0')}`,
    }));
    expect(parseLiveTaskList({ ...list, tasks, truncated: true }, 'project-a').ok).toBe(true);
    expect(
      parseLiveTaskList(
        { ...list, tasks: [...tasks, { ...validTask, task_id: 'task-999' }] },
        'project-a',
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    expect(
      parseLiveTaskDetail(
        { contract_version: 18, task: validTask },
        { projectId: 'project-a', taskId: 'task-alpha' },
      ).ok,
    ).toBe(true);
    expect(
      parseLiveTaskDetail(
        { contract_version: 18, task: { ...validTask, task_id: 'task-beta' } },
        { projectId: 'project-a', taskId: 'task-alpha' },
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      parseLiveTaskDetail(
        { contract_version: 18, task: validTask, extra: 1 },
        { projectId: 'project-a', taskId: 'task-alpha' },
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
  });

  it('validates the approval summary, list and decision shapes fail-closed', () => {
    const approvalBodies = golden.write.approvals_list!.body as {
      approvals: Array<Record<string, unknown>>;
    };
    const validApproval = approvalBodies.approvals[0]!;
    const validList = {
      contract_version: 18,
      project_id: golden.project_id,
      approvals: approvalBodies.approvals,
      truncated: false,
    };
    const approveBody = golden.write.approval_decision_approve!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };
    const denyBody = golden.write.approval_decision_deny!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };

    expect(parseLiveApprovalSummary(validApproval).ok).toBe(true);
    expect(parseLiveApprovalSummary({ ...validApproval, task_id: '' }).ok).toBe(true);
    expect(parseLiveApprovalSummary({ ...validApproval, expires_at: null }).ok).toBe(true);
    // The serialized parameters bound is measured in UTF-8 bytes (storage
    // MAX_APPROVAL_PARAMETERS_BYTES = 65_536 bytes): a two-byte character
    // string just under the byte bound parses, one code unit over half the
    // bound (32_769 code units, 65_538 UTF-8 bytes) fails closed.
    expect(
      parseLiveApprovalSummary({ ...validApproval, parameters: { big: 'é'.repeat(32_700) } }).ok,
    ).toBe(true);
    expect(
      parseLiveApprovalSummary({ ...validApproval, parameters: { big: 'é'.repeat(32_769) } }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    // The aggregate credential-scope byte bound (storage
    // MAX_APPROVAL_CREDENTIAL_SCOPE_BYTES = 4_096 bytes) refuses 32 items of
    // 128 ASCII characters even though the item count and per-item token
    // bounds pass; 31 such items stay inside the bound.
    expect(
      parseLiveApprovalSummary({
        ...validApproval,
        credential_scope: Array(31).fill('x'.repeat(128)),
      }).ok,
    ).toBe(true);
    expect(
      parseLiveApprovalSummary({
        ...validApproval,
        credential_scope: Array(32).fill('x'.repeat(128)),
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(parseLiveApprovalSummary(approveBody.approval).ok).toBe(true);
    expect(parseLiveApprovalSummary(denyBody.approval).ok).toBe(true);
    const { decided_by: _omittedDecidedBy, ...missingDecisionBy } = validApproval;
    const badApprovals: unknown[] = [
      { ...validApproval, extra: 1 },
      missingDecisionBy,
      { ...validApproval, approval_id: 'bad id' },
      { ...validApproval, approval_id: 'x'.repeat(65) },
      { ...validApproval, approval_id: 7 },
      { ...validApproval, project_id: 'bad id' },
      { ...validApproval, task_id: 'bad id' },
      { ...validApproval, task_id: 'x'.repeat(129) },
      { ...validApproval, tool: '' },
      { ...validApproval, tool: 'bad tool' },
      { ...validApproval, operation: '' },
      { ...validApproval, operation: 'bad tool' },
      { ...validApproval, target: '' },
      { ...validApproval, target: 'bad target' },
      { ...validApproval, parameters: [] },
      { ...validApproval, parameters: null },
      { ...validApproval, parameters: 'text' },
      { ...validApproval, parameters: { big: 'x'.repeat(65_536) } },
      { ...validApproval, credential_scope: 'workspace-files' },
      { ...validApproval, credential_scope: [1] },
      { ...validApproval, credential_scope: [''] },
      { ...validApproval, credential_scope: ['bad item'] },
      { ...validApproval, credential_scope: Array(33).fill('workspace-files') },
      { ...validApproval, risk: 'R2Modify' },
      { ...validApproval, risk: 'R9_unknown' },
      { ...validApproval, risk: null },
      { ...validApproval, scope_hash: String(validApproval.scope_hash).toUpperCase() },
      { ...validApproval, scope_hash: String(validApproval.scope_hash).slice(1) },
      { ...validApproval, scope_hash: 'g'.repeat(64) },
      { ...validApproval, scope_hash: 1 },
      { ...validApproval, status: 'rejected' },
      { ...validApproval, status: 'Pending' },
      { ...validApproval, created_at: -1 },
      { ...validApproval, created_at: 1.5 },
      { ...validApproval, created_at: '0' },
      { ...validApproval, expires_at: -1 },
      { ...validApproval, expires_at: 'soon' },
      { ...validApproval, one_time: 'false' },
      { ...validApproval, one_time: 1 },
      { ...validApproval, decided_at: 1767225600 },
      { ...validApproval, decided_by: 'remote:device-2' },
      { ...validApproval, status: 'denied', decided_at: 1767225600, decided_by: 'remote:device-2' },
      { ...validApproval, status: 'denied', decided_at: null, decided_by: null },
      { ...validApproval, status: 'approved', decided_at: null, decided_by: 'remote:device-2' },
      { ...validApproval, status: 'approved', decided_at: 1767225600, decided_by: null },
      { ...validApproval, status: 'invalidated', decided_at: 1767225600 },
      null,
    ];
    for (const value of badApprovals) {
      expect(parseLiveApprovalSummary(value), JSON.stringify(value)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }

    expect(parseLiveApprovalList(validList, golden.project_id).ok).toBe(true);
    expect(
      parseLiveApprovalList({ ...validList, contract_version: 10 }, golden.project_id),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(parseLiveApprovalList(validList, 'project-b')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    for (const badList of [
      { ...validList, extra: true },
      { ...validList, truncated: true },
      { ...validList, approvals: [approvalBodies.approvals[1], approvalBodies.approvals[0]] },
      { ...validList, approvals: [approvalBodies.approvals[0], approvalBodies.approvals[0]] },
      {
        ...validList,
        approvals: [{ ...approvalBodies.approvals[0], project_id: 'project-b' }],
      },
      {
        // The inbox route returns pending approvals only; a non-pending
        // summary is refused so no row can offer Approve/Deny on it.
        ...validList,
        approvals: [
          {
            ...approvalBodies.approvals[0],
            status: 'approved',
            decided_at: 1767225600,
            decided_by: 'remote:device-2',
          },
        ],
      },
      { ...validList, approvals: 'none' },
    ]) {
      expect(parseLiveApprovalList(badList, golden.project_id), JSON.stringify(badList)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    const capped = Array.from({ length: 256 }, (_, index) => ({
      ...validApproval,
      approval_id: `approval-${String(index + 1).padStart(6, '0')}`,
    }));
    expect(
      parseLiveApprovalList({ ...validList, approvals: capped, truncated: true }, golden.project_id)
        .ok,
    ).toBe(true);
    expect(
      parseLiveApprovalList(
        {
          ...validList,
          approvals: [...capped, { ...validApproval, approval_id: 'approval-000257' }],
        },
        golden.project_id,
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      parseLiveApprovalList(
        {
          ...validList,
          approvals: [{ ...validApproval, approval_id: 'approval-000000' }],
        },
        golden.project_id,
      ).ok,
    ).toBe(true);
    expect(
      parseLiveApprovalList(
        {
          ...validList,
          approvals: [{ ...validApproval, approval_id: 'approval-000000' }],
          truncated: true,
        },
        golden.project_id,
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    expect(
      parseLiveApprovalDecisionResponse(approveBody, {
        projectId: golden.project_id,
        approvalId: 'approval-000001',
      }).ok,
    ).toBe(true);
    expect(
      parseLiveApprovalDecisionResponse(denyBody, {
        projectId: golden.project_id,
        approvalId: 'approval-000002',
      }).ok,
    ).toBe(true);
    for (const [body, expected, label] of [
      [
        approveBody,
        { projectId: golden.project_id, approvalId: 'approval-000002' },
        LIVE_PAYLOAD_INVALID,
      ],
      [
        approveBody,
        { projectId: 'project-b', approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [approveBody, { projectId: golden.project_id, approvalId: 'bad id' }, LIVE_PAYLOAD_INVALID],
      [
        { ...approveBody, extra: true },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [
        { contract_version: 10, approval: approveBody.approval },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_CONTRACT_VERSION,
      ],
      [
        {
          contract_version: 18,
          approval: {
            ...approveBody.approval,
            status: 'pending',
            decided_at: null,
            decided_by: null,
          },
        },
        { projectId: golden.project_id, approvalId: 'approval-000001' },
        LIVE_PAYLOAD_INVALID,
      ],
      [
        { contract_version: 18, approval: approveBody.approval },
        { projectId: golden.project_id, approvalId: 'bad id' },
        LIVE_PAYLOAD_INVALID,
      ],
      [null, { projectId: golden.project_id, approvalId: 'approval-000001' }, LIVE_PAYLOAD_INVALID],
    ] as const) {
      expect(parseLiveApprovalDecisionResponse(body, expected), JSON.stringify(body)).toEqual({
        ok: false,
        label,
      });
    }

    expect(isLiveApprovalDecision('approve')).toBe(true);
    expect(isLiveApprovalDecision('deny')).toBe(true);
    for (const value of ['Approve', 'pause', '', null, 1]) {
      expect(isLiveApprovalDecision(value), String(value)).toBe(false);
    }
    expect(isLiveApprovalScopeHash('a'.repeat(64))).toBe(true);
    expect(isLiveApprovalScopeHash('0123456789abcdef'.repeat(4))).toBe(true);
    for (const value of [
      'a'.repeat(64).toUpperCase(),
      'a'.repeat(63),
      'a'.repeat(65),
      'g'.repeat(64),
      '',
      7,
      null,
    ]) {
      expect(isLiveApprovalScopeHash(value), String(value)).toBe(false);
    }
    expect(isLiveApprovalToken('approval-000001')).toBe(true);
    expect(isLiveApprovalToken('approval:1.x_y')).toBe(true);
    for (const value of ['', 'bad id', 'x'.repeat(65), 'slash/id', 7, null]) {
      expect(isLiveApprovalToken(value), String(value)).toBe(false);
    }
  });

  it('validates event frames, sequence continuity and resync frames', () => {
    const frames = goldenFrames();
    const frame = frames[0]!;
    const expected = { projectId: golden.project_id, taskId: golden.task_id };
    const json = JSON.parse(JSON.stringify(frame)) as Record<string, unknown>;
    expect(parseLiveEventFrame(json, expected).ok).toBe(true);
    expect(parseLiveEventFrame({ ...json, contract_version: 3 }, expected)).toEqual({
      ok: false,
      label: LIVE_CONTRACT_VERSION,
    });
    for (const bad of [
      { ...json, cursor: 'has space' },
      { ...json, extra: true },
      {
        ...json,
        event: { ...(json.event as Record<string, unknown>), reasoning: 'secret' },
      },
      {
        ...json,
        event: { ...(json.event as Record<string, unknown>), task_id: 'task-beta' },
      },
      {
        ...json,
        event: { ...(json.event as Record<string, unknown>), project_id: 'other' },
      },
      {
        ...json,
        event: { ...(json.event as Record<string, unknown>), schema_version: 2 },
      },
      {
        ...json,
        event: { ...(json.event as Record<string, unknown>), seq: 0 },
      },
    ]) {
      expect(parseLiveEventFrame(bad, expected)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    expect(
      parseLiveEventFrame(
        {
          ...json,
          event: { ...(json.event as Record<string, unknown>), type: 'future_type' },
        },
        expected,
      ),
    ).toEqual({ ok: false, label: 'interface_unknown_event_type' });

    expect(
      parseLiveResyncFrame({ contract_version: 18, error: 'resync_required', min_seq: 5 }),
    ).toEqual({
      ok: true,
      value: { contract_version: 18, error: 'resync_required', min_seq: 5 },
    });
    expect(
      parseLiveResyncFrame({ contract_version: 18, error: 'resync_required', min_seq: 0 }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(parseLiveResyncFrame({ contract_version: 18, error: 'other', min_seq: 5 })).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });

    let state = liveStreamOpen(liveStreamConnecting(initialLiveStreamState()));
    expect(liveStreamFrame(initialLiveStreamState(), frame)).toEqual({
      ok: false,
      label: LIVE_STREAM_PROTOCOL,
    });
    // The stored event sequence is global, so a task stream may start above 1
    // and skip sequences belonging to other tasks; strictly increasing is valid.
    const sparseFirst = liveStreamFrame(state, {
      ...frame,
      event: { ...frame.event, seq: 5 },
    });
    expect(sparseFirst.ok).toBe(true);
    const applied = liveStreamFrame(state, frame);
    expect(applied.ok).toBe(true);
    if (applied.ok) {
      state = applied.value;
    }
    expect(liveStreamFrame(state, frame)).toEqual({ ok: false, label: LIVE_STREAM_PROTOCOL });
    const gap = { ...frame, event: { ...frame.event, seq: 3 } };
    const afterGap = liveStreamFrame(state, gap);
    expect(afterGap.ok).toBe(true);
    const outOfOrder = { ...frame, event: { ...frame.event, seq: 2 } };
    const stateAfterGap = afterGap.ok ? afterGap.value : state;
    expect(liveStreamFrame(stateAfterGap, outOfOrder)).toEqual({
      ok: false,
      label: LIVE_STREAM_PROTOCOL,
    });
    expect(liveStreamFrame(stateAfterGap, frame)).toEqual({
      ok: false,
      label: LIVE_STREAM_PROTOCOL,
    });
    const fullState = {
      ...stateAfterGap,
      lastSeq: 10_000,
      events: Array.from({ length: 10_000 }, () => frame) as LiveEventFrame[],
    };
    expect(
      liveStreamFrame(fullState, { ...frame, event: { ...frame.event, seq: 10_001 } }),
    ).toEqual({ ok: false, label: LIVE_STREAM_EVENT_LIMIT });
    const reconnecting = liveStreamClosed(state);
    expect(reconnecting.phase).toBe('reconnecting');
    expect(reconnecting.attempt).toBe(1);
    const reopened = liveStreamOpen(liveStreamConnecting(reconnecting));
    expect(reopened.attempt).toBe(1);
    const reopenedFrame = liveStreamFrame(reopened, {
      ...frame,
      event: { ...frame.event, seq: 3 },
    });
    expect(reopenedFrame.ok && reopenedFrame.value.attempt).toBe(0);
    expect(liveStreamFrame(reconnecting, { ...frame, event: { ...frame.event, seq: 2 } })).toEqual({
      ok: false,
      label: LIVE_STREAM_PROTOCOL,
    });
    const resync = liveStreamResync(state, 4);
    expect(resync.phase).toBe('resync');
    expect(resync.resyncMinSeq).toBe(4);
    expect(liveStreamFailed(state, 'source_unavailable').failure).toBe('source_unavailable');
    expect(liveStreamRetryDelayMs(1)).toBe(250);
    expect(liveStreamRetryDelayMs(4)).toBe(2000);
    expect(liveStreamRetryDelayMs(0)).toBe(250);
  });
});

describe('SSE decoder', () => {
  it('decodes chunk-split task_event and resync frames and fails closed on protocol drift', () => {
    const frames = decodeAll(golden.event_stream.body);
    expect(frames.map((frame) => frame.event)).toEqual(['task_event', 'task_event']);
    expect(frames[0]!.id).toBe('1');
    expect(JSON.parse(frames[0]!.data).contract_version).toBe(18);

    const resyncFrames = decodeAll(
      'event: resync\ndata: {"contract_version":5,"error":"resync_required","min_seq":3}\n\n',
    );
    expect(resyncFrames).toHaveLength(1);
    expect(resyncFrames[0]!.event).toBe('resync');
    expect(resyncFrames[0]!.id).toBeNull();

    const crlf = decodeAll('id: 1\r\nevent: task_event\r\ndata: {"contract_version":5}\r\n\r\n');
    expect(crlf[0]!.id).toBe('1');

    const decoder = createSseDecoder();
    const partial = decoder.push('id: 1\nevent: task_event\ndata: {"a":1}\n');
    expect(partial).toEqual({ ok: true, value: [] });
    expect(decoder.finish()).toEqual({ ok: false, label: LIVE_STREAM_PROTOCOL });

    const oversized = createSseDecoder();
    expect(oversized.push('x'.repeat(LIVE_SSE_BUFFER_MAX_CHARS + 1))).toEqual({
      ok: false,
      label: LIVE_STREAM_EVENT_LIMIT,
    });

    for (const bad of [
      ': comment\n\n',
      'event: task_event\ndata: {}\n\n',
      'id: 1\ndata: {}\n\n',
      'id: 1\nevent: resync\ndata: {}\n\n',
      'event: resync\ndata: {}\n\n'.replace('resync', 'unknown'),
      'id: 0\nevent: task_event\ndata: {}\n\n',
      'id: 1\nevent: task_event\ndata: {}\ndata: {}\n\n',
      'id: 1\nevent: task_event\ndata: {}\nretry: 5\n\n',
      'id: 1\nevent: task_event\ndata: {}\n\ngarbage',
    ]) {
      const decoder2 = createSseDecoder();
      const result = decoder2.push(bad);
      const tail = result.ok ? decoder2.finish() : result;
      expect(tail.ok, bad).toBe(false);
    }
  });
});

describe('live API base, enrollment, task list and stream transport', () => {
  it('accepts only same-origin bases', () => {
    expect(validateLiveApiBase('')).toEqual({ ok: true, value: '' });
    expect(validateLiveApiBase('/api')).toEqual({ ok: true, value: '/api' });
    expect(validateLiveApiBase('/api/')).toEqual({ ok: true, value: '/api' });
    for (const bad of [
      'http://127.0.0.1:8080',
      '//evil.example',
      '/api?x=1',
      '/api#frag',
      '/api path',
      '/api\\path',
      'api',
      '/api@host',
      '/../api',
      '/api/./v1',
      '/api//v1',
      `/${'a'.repeat(70)}`,
    ]) {
      expect(validateLiveApiBase(bad), bad).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    }
  });

  it('enrolls with the one-time token in the header only and keeps no token in URLs', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, {
        session_id: 'session-2',
        cookie_value: 'tok-2',
        csrf_token: 'csrf-2-abcdef0123456789',
      });
    }) as unknown as typeof fetch;
    const result = await enrollLiveDevice({
      apiBase: '/api',
      enrollmentToken: 'enrollment-token-0123456789',
      deviceName: 'laptop',
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value).toEqual({
        session_id: 'session-2',
        csrf_token: 'csrf-2-abcdef0123456789',
      });
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe('/api/api/v1/auth/enroll');
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    const headers = calls[0]!.init.headers as Record<string, string>;
    expect(headers['X-Enrollment-Token']).toBe('enrollment-token-0123456789');
    expect(headers['X-Device-Name']).toBe('laptop');
    expect(calls[0]!.url).not.toContain('enrollment-token');
    const serialized = JSON.stringify(result);
    expect(serialized).not.toContain('tok-2');
    expect(serialized).not.toContain('cookie_value');
    const controlToken = await enrollLiveDevice({
      apiBase: '',
      enrollmentToken: 'enrollment-token-0123456789\u0007',
      fetchImpl: (async () => {
        throw new Error('must not be called');
      }) as unknown as typeof fetch,
    });
    expect(controlToken).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    expect(parseLiveEnrollment({ session_id: 's', cookie_value: 'c' })).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    const failed = await enrollLiveDevice({
      apiBase: '',
      enrollmentToken: 'enrollment-token-0123456789',
      fetchImpl: (async () =>
        fakeJsonResponse(401, {
          error: 'invalid or already used enrollment token',
        })) as unknown as typeof fetch,
    });
    expect(failed).toEqual({ ok: false, label: 'invalid or already used enrollment token' });
    const network = await enrollLiveDevice({
      apiBase: '',
      enrollmentToken: 'enrollment-token-0123456789',
      fetchImpl: (async () => {
        throw new Error('offline');
      }) as unknown as typeof fetch,
    });
    expect(network).toEqual({ ok: false, label: 'network_error' });
  });

  it('fetches and parses the task list with same-origin credentials', async () => {
    const calls: string[] = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push(url);
      expect(init.credentials).toBe('same-origin');
      return fakeJsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    const result = await fetchLiveTaskList({
      apiBase: '',
      projectId: golden.project_id,
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    expect(calls).toEqual([`/api/v1/projects/${golden.project_id}/tasks`]);
    const denied = await fetchLiveTaskList({
      apiBase: '',
      projectId: golden.project_id,
      fetchImpl: (async () =>
        fakeJsonResponse(403, { error: 'project not allowed' })) as unknown as typeof fetch,
    });
    expect(denied).toEqual({ ok: false, label: 'project not allowed' });
  });

  it('reconnects with the last cursor, replays without duplicates and stops on resync or refusal', async () => {
    const frames = goldenFrames();
    const requestUrls: string[] = [];
    const headersSeen: Array<Record<string, string>> = [];
    // First response delivers frame 1 and closes; the reconnect must carry the
    // frame-1 cursor and deliver frame 2 without duplicating frame 1.
    const frame1Text = golden.event_stream.body.slice(
      0,
      golden.event_stream.body.indexOf('\n\n') + 2,
    );
    const frame2Text = golden.event_stream.body.slice(frame1Text.length);
    let calls = 0;
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls += 1;
      requestUrls.push(url);
      headersSeen.push(init.headers as Record<string, string>);
      if (calls === 1) {
        return fakeStreamResponse([frame1Text]);
      }
      if (calls === 2) {
        return fakeStreamResponse([frame2Text.slice(0, 20), frame2Text.slice(20)]);
      }
      return fakeJsonResponse(409, { error: 'resync_required', min_seq: 5 });
    }) as unknown as typeof fetch;
    const states: LiveStreamSnapshot[] = [];
    const controller = new AbortController();
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl,
      sleepImpl: async () => {},
      signal: controller.signal,
      onState: (state) => {
        states.push(state);
        if (state.phase === 'resync') {
          controller.abort();
        }
      },
    });
    expect(calls).toBe(3);
    expect(requestUrls[0]).toBe(
      `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events`,
    );
    expect(requestUrls[1]).toContain(`?cursor=${encodeURIComponent(frames[0]!.cursor)}`);
    expect(requestUrls[2]).toContain(`?cursor=${encodeURIComponent(frames[1]!.cursor)}`);
    expect(
      headersSeen.every((headers) => headers['X-CSRF-Token'] === 'csrf-token-0123456789'),
    ).toBe(true);
    const last = states[states.length - 1]!;
    expect(last.phase).toBe('resync');
    expect(last.resyncMinSeq).toBe(5);
    expect(last.events.map((frame) => frame.event.seq)).toEqual([1, 2]);
    expect(
      states.some((state) => state.phase === 'reconnecting' && state.cursor === frames[0]!.cursor),
    ).toBe(true);

    // A duplicate sequence fails closed: no skip, no retry.
    let gapCalls = 0;
    const gapFetch = (async () => {
      gapCalls += 1;
      return fakeStreamResponse([
        `id: 1\nevent: task_event\ndata: ${JSON.stringify({
          contract_version: 18,
          cursor: frames[0]!.cursor,
          event: frames[0]!.event,
        })}\n\nid: 1\nevent: task_event\ndata: ${JSON.stringify({
          contract_version: 18,
          cursor: frames[0]!.cursor,
          event: frames[0]!.event,
        })}\n\n`,
      ]);
    }) as unknown as typeof fetch;
    const gapStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: gapFetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => gapStates.push(state),
    });
    expect(gapCalls).toBe(1);
    const gapLast = gapStates[gapStates.length - 1]!;
    expect(gapLast.phase).toBe('failed');
    expect(gapLast.failure).toBe(LIVE_STREAM_PROTOCOL);
    expect(gapLast.events.map((frame) => frame.event.seq)).toEqual([1]);

    // A sparse task stream starting above sequence 1 is accepted.
    const sparseStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () =>
        fakeStreamResponse(
          [
            `id: 7\nevent: task_event\ndata: ${JSON.stringify({
              contract_version: 18,
              cursor: 'v1.sparse-cursor',
              event: { ...frames[0]!.event, seq: 7 },
            })}\n\n`,
          ],
          'text/event-stream',
        )) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => sparseStates.push(state),
    });
    expect(sparseStates.some((state) => state.events[0]?.event.seq === 7)).toBe(true);

    // A non-SSE 200 response fails closed without reading.
    const wrongTypeStates: LiveStreamSnapshot[] = [];
    const wrongTypeFetch = (async () =>
      fakeStreamResponse(
        ['id: 1\nevent: task_event\ndata: {}\n\n'],
        'text/html',
      )) as unknown as typeof fetch;
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: wrongTypeFetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => wrongTypeStates.push(state),
    });
    expect(wrongTypeStates[wrongTypeStates.length - 1]!.failure).toBe(LIVE_STREAM_PROTOCOL);

    // Three consecutive empty streams fail closed instead of reconnecting forever.
    let emptyCalls = 0;
    const emptyStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () => {
        emptyCalls += 1;
        return fakeStreamResponse([]);
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => emptyStates.push(state),
    });
    expect(emptyCalls).toBe(3);
    expect(emptyStates[emptyStates.length - 1]!.phase).toBe('failed');
    expect(emptyStates[emptyStates.length - 1]!.failure).toBe(LIVE_STREAM_PROTOCOL);

    // After a stream that delivered a frame, three consecutive empty streams
    // are still required to fail closed (separate streak, not the reconnect attempt).
    let streakCalls = 0;
    const streakStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () => {
        streakCalls += 1;
        return streakCalls === 1 ? fakeStreamResponse([frame1Text]) : fakeStreamResponse([]);
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => streakStates.push(state),
    });
    expect(streakCalls).toBe(4);
    expect(streakStates[streakStates.length - 1]!.phase).toBe('failed');
    expect(streakStates[streakStates.length - 1]!.failure).toBe(LIVE_STREAM_PROTOCOL);

    // Non-retryable refusal stops immediately with the wire error label.
    const refusedStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async () =>
        fakeJsonResponse(403, { error: 'project not allowed' })) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => refusedStates.push(state),
    });
    const refusedLast = refusedStates[refusedStates.length - 1]!;
    expect(refusedLast.phase).toBe('failed');
    expect(refusedLast.failure).toBe('project not allowed');

    // Decoder-level protocol failure fails closed and stops reading.
    let malformedCalls = 0;
    const malformedFetch = (async () => {
      malformedCalls += 1;
      return fakeStreamResponse([': comment\n\n']);
    }) as unknown as typeof fetch;
    const malformedStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: malformedFetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => malformedStates.push(state),
    });
    expect(malformedCalls).toBe(1);
    const malformedLast = malformedStates[malformedStates.length - 1]!;
    expect(malformedLast.phase).toBe('failed');
    expect(malformedLast.failure).toBe(LIVE_STREAM_PROTOCOL);

    // Aborting a hanging stream ends the loop without a failure state.
    const abortController = new AbortController();
    const abortStates: LiveStreamSnapshot[] = [];
    const hangingFetch = (async (_url: string, init: RequestInit) => ({
      ok: true,
      status: 200,
      headers: {
        get: (name: string) => (name.toLowerCase() === 'content-type' ? 'text/event-stream' : null),
      },
      text: async () => '',
      body: {
        getReader() {
          return {
            read() {
              return new Promise((_, reject) => {
                const signal = init.signal;
                if (signal?.aborted) {
                  reject(new Error('aborted'));
                  return;
                }
                signal?.addEventListener('abort', () => reject(new Error('aborted')), {
                  once: true,
                });
              });
            },
          };
        },
      },
    })) as unknown as typeof fetch;
    const running = runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: hangingFetch,
      sleepImpl: async () => {},
      signal: abortController.signal,
      onState: (state) => abortStates.push(state),
    });
    await Promise.resolve();
    abortController.abort();
    await running;
    expect(abortStates[abortStates.length - 1]!.phase).toBe('live');
    expect(abortStates.every((state) => state.phase !== 'failed')).toBe(true);
  });
});

describe('live draft retention and formatting', () => {
  function memoryStorage(): LiveDraftStorage & { map: Map<string, string> } {
    const map = new Map<string, string>();
    return {
      map,
      getItem: (key) => map.get(key) ?? null,
      setItem: (key, value) => {
        map.set(key, value);
      },
    };
  }

  it('keeps drafts per project and task, fails closed on malformed storage', () => {
    const storage = memoryStorage();
    const key = liveDraftKey('project-a', 'task-1');
    expect(key).toEqual({ ok: true, value: 'impkeeper.live.draft.v1.project-a.task-1' });
    expect(liveDraftKey('bad id', 'task-1')).toEqual({ ok: false, label: LIVE_DRAFT_INVALID });
    expect(readLiveDraft(storage, 'project-a', 'task-1')).toEqual({ ok: true, value: '' });
    expect(writeLiveDraft(storage, 'project-a', 'task-1', 'investigate failing test').ok).toBe(
      true,
    );
    expect(readLiveDraft(storage, 'project-a', 'task-1')).toEqual({
      ok: true,
      value: 'investigate failing test',
    });
    expect(readLiveDraft(storage, 'project-a', 'task-2')).toEqual({ ok: true, value: '' });
    expect(writeLiveDraft(null, 'project-a', 'task-1', 'x')).toEqual({
      ok: false,
      label: LIVE_DRAFT_INVALID,
    });
    expect(writeLiveDraft(storage, 'project-a', 'task-1', 'x'.repeat(4001))).toEqual({
      ok: false,
      label: LIVE_DRAFT_INVALID,
    });
    expect(writeLiveDraft(storage, 'project-a', 'task-1', 'bad\u0007text')).toEqual({
      ok: false,
      label: LIVE_DRAFT_INVALID,
    });
    storage.setItem('impkeeper.live.draft.v1.project-a.task-3', '{not json');
    expect(readLiveDraft(storage, 'project-a', 'task-3')).toEqual({
      ok: false,
      label: LIVE_DRAFT_INVALID,
    });
    storage.setItem('impkeeper.live.draft.v1.project-a.task-4', '{"version":2,"text":"x"}');
    expect(readLiveDraft(storage, 'project-a', 'task-4')).toEqual({
      ok: false,
      label: LIVE_DRAFT_INVALID,
    });
  });

  it('stores the required goal draft per project and fails closed on malformed storage', () => {
    const storage = memoryStorage();
    expect(liveGoalDraftKey('project-a')).toEqual({
      ok: true,
      value: 'impkeeper.live.goal.v1.project-a',
    });
    expect(liveGoalDraftKey('bad id')).toEqual({ ok: false, label: LIVE_GOAL_DRAFT_INVALID });
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({ ok: true, value: '' });
    expect(writeLiveGoalDraft(storage, 'project-a', 'inspect the failing report').ok).toBe(true);
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({
      ok: true,
      value: 'inspect the failing report',
    });
    expect(readLiveGoalDraft(storage, 'project-b')).toEqual({ ok: true, value: '' });
    expect(writeLiveGoalDraft(storage, 'project-a', '')).toEqual({ ok: true, value: '' });
    expect(writeLiveGoalDraft(null, 'project-a', 'x')).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
    expect(writeLiveGoalDraft(storage, 'project-a', 'x'.repeat(LIVE_GOAL_MAX_CHARS + 1))).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
    for (const bad of [
      'line\nbreak',
      'tab\tgoal',
      'bad\u0007text',
      'carriage\rreturn',
      'del\u007fgoal',
      'c1\u0085goal',
      'line\u2028separator',
      'paragraph\u2029separator',
    ]) {
      expect(writeLiveGoalDraft(storage, 'project-a', bad)).toEqual({
        ok: false,
        label: LIVE_GOAL_DRAFT_INVALID,
      });
    }
    const astralMax = '😀'.repeat(LIVE_GOAL_MAX_CHARS);
    expect(writeLiveGoalDraft(storage, 'project-a', astralMax)).toEqual({
      ok: true,
      value: astralMax,
    });
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({ ok: true, value: astralMax });
    expect(writeLiveGoalDraft(storage, 'project-a', '')).toEqual({ ok: true, value: '' });
    storage.setItem('impkeeper.live.goal.v1.project-a', '{not json');
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
    storage.setItem('impkeeper.live.goal.v1.project-a', '{"version":2,"goal":"x"}');
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
    storage.setItem('impkeeper.live.goal.v1.project-a', '{"version":1,"goal":"line\\nbreak"}');
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
    storage.setItem(
      'impkeeper.live.goal.v1.project-a',
      JSON.stringify({ version: 1, goal: 'line\u2028separator' }),
    );
    expect(readLiveGoalDraft(storage, 'project-a')).toEqual({
      ok: false,
      label: LIVE_GOAL_DRAFT_INVALID,
    });
  });

  it('formats recorded unix seconds in UTC and rejects out-of-range values', () => {
    expect(formatLiveTimestamp(1767225600)).toBe('2026-01-01 00:00 UTC');
    expect(formatLiveTimestamp(-1)).toBe('Unknown time');
    expect(formatLiveTimestamp(253402300800)).toBe('Unknown time');
    expect(formatLiveTimestamp(1.5)).toBe('Unknown time');
  });
});

describe('live route-scope contract binding and parsers', () => {
  const setting = () =>
    (golden.write.route_scope_set!.body as { setting: Record<string, unknown> }).setting;
  const pinApprovalBody = () =>
    golden.write.route_scope_pin_approval!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };

  it('matches the Rust route-scope key sets, bounds, value lists and pin labels', () => {
    expect(rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_SETTING_KEYS')).toEqual([
      ...LIVE_ROUTE_SCOPE_SETTING_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_LIST_RESPONSE_KEYS')).toEqual([
      ...LIVE_ROUTE_SCOPE_LIST_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_WRITE_RESPONSE_KEYS')).toEqual([
      ...LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_SET_BODY_KEYS')).toEqual([
      ...LIVE_ROUTE_SCOPE_SET_BODY_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_CLEAR_BODY_KEYS')).toEqual([
      ...LIVE_ROUTE_SCOPE_CLEAR_BODY_KEYS,
    ]);
    expect(
      rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS'),
    ).toEqual([...LIVE_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS]);
    expect(
      rustStringArray(productApiSource, 'PRODUCT_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS'),
    ).toEqual([...LIVE_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS]);
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_LIST_LIMIT')).toBe(
      String(LIVE_ROUTE_SCOPE_LIST_LIMIT),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_PROVIDER_LIMIT')).toBe(
      String(LIVE_ROUTE_SCOPE_PROVIDER_LIMIT),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS')).toBe(
      String(LIVE_ROUTE_SCOPE_PROVIDER_TOKEN_CHARS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_PIN_PROVIDER_CHARS')).toBe(
      String(LIVE_ROUTE_SCOPE_PIN_PROVIDER_CHARS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_PIN_MODEL_CHARS')).toBe(
      String(LIVE_ROUTE_SCOPE_PIN_MODEL_CHARS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_ROUTE_SCOPE_REF_CHARS')).toBe(
      String(LIVE_ROUTE_SCOPE_REF_CHARS),
    );
    expect(rustNumberConst(productApiSource, 'PRODUCT_PIN_APPROVAL_ID_CHARS')).toBe(
      String(LIVE_PIN_APPROVAL_ID_CHARS),
    );
    expect(LIVE_ROUTE_SCOPE_SETTING_KEYS).toHaveLength(10);
    expect(LIVE_ROUTE_SCOPE_LIST_KEYS).toHaveLength(4);
    expect(LIVE_ROUTE_SCOPE_WRITE_RESPONSE_KEYS).toHaveLength(3);
    expect(LIVE_ROUTE_SCOPE_SET_BODY_KEYS).toHaveLength(11);
    expect(LIVE_ROUTE_SCOPE_CLEAR_BODY_KEYS).toHaveLength(4);
    expect(LIVE_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS).toHaveLength(5);
    expect(LIVE_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS).toHaveLength(3);
    expect(rustStringArrayOptionalPub(remoteSource, 'PRODUCT_ROUTE_SCOPES')).toEqual([
      ...LIVE_ROUTE_SCOPES,
    ]);
    expect(rustStringArrayOptionalPub(remoteSource, 'PRODUCT_ROUTE_MODES')).toEqual([
      ...LIVE_ROUTE_MODES,
    ]);
    expect(rustStringArrayOptionalPub(remoteSource, 'PRODUCT_ROUTE_POLICIES')).toEqual([
      ...LIVE_ROUTE_POLICIES,
    ]);
    expect(LIVE_ROUTE_SCOPES).toEqual(['project', 'agent', 'task']);
    expect(LIVE_ROUTE_MODES).toEqual([
      'automatic',
      'quality',
      'balanced',
      'economy',
      'subscription_first',
      'local_first',
      'manual',
      'pinned',
    ]);
    expect(LIVE_ROUTE_POLICIES).toEqual([
      'local_only',
      'approved_providers',
      'standard',
      'restricted',
      'custom',
    ]);
    expect(remoteSource).toContain('fn valid_product_route_scope_token');
    expect(remoteSource).toContain('segments[4] == "route-scope"');
    expect(remoteSource).toContain('segments[5] == "pin-approval"');
    for (const [rustName, liveValue, label, text] of [
      [
        'PRODUCT_ERROR_PIN_APPROVAL_REQUIRED',
        LIVE_ERROR_PIN_APPROVAL_REQUIRED,
        'pin_approval_required',
        'Pin change requires an approval',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_MISSING',
        LIVE_ERROR_PIN_APPROVAL_MISSING,
        'pin_approval_missing',
        'Pin approval not found',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_PENDING',
        LIVE_ERROR_PIN_APPROVAL_PENDING,
        'pin_approval_pending',
        'Pin approval is still pending; decide it in the approval inbox',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_DENIED',
        LIVE_ERROR_PIN_APPROVAL_DENIED,
        'pin_approval_denied',
        'Pin approval was denied',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_EXPIRED',
        LIVE_ERROR_PIN_APPROVAL_EXPIRED,
        'pin_approval_expired',
        'Pin approval expired',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_CONSUMED',
        LIVE_ERROR_PIN_APPROVAL_CONSUMED,
        'pin_approval_consumed',
        'Pin approval was already consumed',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_MISMATCH',
        LIVE_ERROR_PIN_APPROVAL_MISMATCH,
        'pin_approval_mismatch',
        'Pin approval does not match this change',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_NOT_ONE_TIME',
        LIVE_ERROR_PIN_APPROVAL_NOT_ONE_TIME,
        'pin_approval_not_one_time',
        'Pin approval is not one-time',
      ],
      [
        'PRODUCT_ERROR_PIN_APPROVAL_LIMIT',
        LIVE_ERROR_PIN_APPROVAL_LIMIT,
        'pin_approval_limit',
        'Pin approval limit reached',
      ],
    ] as const) {
      expect(liveValue).toBe(label);
      const match = new RegExp(`pub const ${rustName}: &str = "([a-z_]+)";`).exec(productApiSource);
      expect(match?.[1], rustName).toBe(label);
      expect(liveErrorLabel(label)).toBe(text);
      expect(parseLiveErrorResponse(409, { error: label }), label).toEqual({
        ok: true,
        value: { kind: 'protocol', status: 409, error: label },
      });
    }
  });

  it('parses every Rust-generated route-scope and pin-approval response and fails closed on refusals', () => {
    const listRecord = golden.write.route_scope_list!;
    expect(listRecord.status).toBe(200);
    expect(listRecord.content_type).toContain('application/json');
    const list = parseLiveRouteScopeList(listRecord.body, golden.project_id);
    expect(list.ok).toBe(true);
    if (!list.ok) {
      throw new Error(list.label);
    }
    expect(list.value.project_id).toBe(golden.project_id);
    expect(list.value.truncated).toBe(false);
    expect(list.value.settings).toHaveLength(1);
    const listed = list.value.settings[0]!;
    expect(listed.scope).toBe('project');
    expect(listed.scope_ref).toBe(golden.project_id);
    expect(listed.route_mode).toBe('automatic');
    expect(listed.policy).toBe('standard');
    expect(listed.local_only).toBe(false);
    expect(listed.allowed_providers).toEqual(['provider-a', 'provider-b']);
    expect(listed.pinned_provider).toBeNull();
    expect(listed.pinned_model).toBeNull();
    expect(listed.paid_fallback_authorized).toBe(true);
    expect(listed.updated_at).toBe(1767225600);

    const setRecord = golden.write.route_scope_set!;
    expect(setRecord.status).toBe(200);
    expect(setRecord.content_type).toContain('application/json');
    const set = parseLiveRouteScopeSetResponse(setRecord.body, {
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
    });
    expect(set.ok).toBe(true);
    if (set.ok) {
      expect(set.value.scope_ref).toBe(golden.project_id);
      expect(set.value.allowed_providers).toEqual(['provider-a', 'provider-b']);
    }
    const clearRecord = golden.write.route_scope_clear!;
    expect(clearRecord.status).toBe(200);
    const cleared = parseLiveRouteScopeClearResponse(clearRecord.body, {
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
    });
    expect(cleared.ok).toBe(true);
    if (cleared.ok) {
      expect(cleared.value?.scope_ref).toBe(golden.project_id);
    }
    const approvedRecord = golden.write.route_scope_set_approved!;
    expect(approvedRecord.status).toBe(200);
    const approvedSet = parseLiveRouteScopeSetResponse(approvedRecord.body, {
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
    });
    expect(approvedSet.ok).toBe(true);
    if (approvedSet.ok) {
      expect(approvedSet.value.route_mode).toBe('pinned');
      expect(approvedSet.value.pinned_provider).toBe('provider-a');
      expect(approvedSet.value.pinned_model).toBe('model-a');
    }

    const pinRecord = golden.write.route_scope_pin_approval!;
    expect(pinRecord.status).toBe(200);
    expect(pinRecord.content_type).toContain('application/json');
    const pin = parseLivePinApprovalResponse(pinRecord.body, {
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
      pinnedProvider: 'provider-a',
      pinnedModel: 'model-a',
    });
    expect(pin.ok).toBe(true);
    if (!pin.ok) {
      throw new Error(pin.label);
    }
    expect(pin.value.approval_id).toBe('approval-000005');
    expect(pin.value.project_id).toBe(golden.project_id);
    expect(pin.value.task_id).toBe('');
    expect(pin.value.tool).toBe('route_scope');
    expect(pin.value.operation).toBe('pin_change');
    expect(pin.value.target).toBe(`project:${golden.project_id}`);
    expect(pin.value.risk).toBe('R2_modify');
    expect(pin.value.credential_scope).toEqual([]);
    expect(pin.value.status).toBe('pending');
    expect(pin.value.one_time).toBe(true);
    expect(pin.value.expires_at).toBeNull();
    expect(pin.value.decided_at).toBeNull();
    expect(pin.value.decided_by).toBeNull();
    expect(pin.value.parameters).toEqual({
      scope: 'project',
      scope_ref: golden.project_id,
      pinned_provider: 'provider-a',
      pinned_model: 'model-a',
    });
    expect(pin.value.scope_hash).toMatch(/^[0-9a-f]{64}$/);
    const reuseRecord = golden.write.route_scope_pin_approval_reuse!;
    expect(reuseRecord.status).toBe(200);
    const reused = parseLivePinApprovalResponse(reuseRecord.body, {
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
      pinnedProvider: 'provider-a',
      pinnedModel: 'model-a',
    });
    expect(reused.ok).toBe(true);
    if (reused.ok) {
      expect(reused.value.approval_id).toBe(pin.value.approval_id);
    }

    for (const [key, status, error, kind] of [
      ['route_scope_invalid_body', 400, 'invalid_body', 'protocol'],
      ['route_scope_pin_required', 409, 'pin_approval_required', 'protocol'],
      ['route_scope_pin_approval_invalid_body', 400, 'invalid_body', 'protocol'],
      ['route_scope_pin_missing', 409, 'pin_approval_missing', 'protocol'],
      ['route_scope_pin_pending', 409, 'pin_approval_pending', 'protocol'],
      ['route_scope_pin_denied', 409, 'pin_approval_denied', 'protocol'],
      ['route_scope_pin_mismatch', 409, 'pin_approval_mismatch', 'protocol'],
      ['route_scope_pin_consumed', 409, 'pin_approval_consumed', 'protocol'],
    ] as const) {
      const record = golden.write[key]!;
      expect(record.status, key).toBe(status);
      expect(parseLiveErrorResponse(record.status, record.body), key).toEqual({
        ok: true,
        value: { kind, status, error },
      });
    }
  });

  it('validates route-scope tokens, settings, lists and write responses fail-closed', () => {
    expect(isLiveRouteScopeToken('a', 1)).toBe(true);
    expect(isLiveRouteScopeToken('abc_ABC-1.2:3', 128)).toBe(true);
    expect(isLiveRouteScopeToken('x'.repeat(128), 128)).toBe(true);
    for (const value of [
      '',
      'bad token',
      'x'.repeat(129),
      'é',
      'aé',
      'slash/id',
      'a\nb',
      null,
      7,
    ]) {
      expect(isLiveRouteScopeToken(value, 128), String(value)).toBe(false);
    }
    expect(isLiveRouteScopeToken('x'.repeat(64), 64)).toBe(true);
    expect(isLiveRouteScopeToken('x'.repeat(65), 64)).toBe(false);
    for (const scope of LIVE_ROUTE_SCOPES) {
      expect(isLiveRouteScopeScope(scope)).toBe(true);
    }
    for (const value of ['global', 'request', 'Project', '', null]) {
      expect(isLiveRouteScopeScope(value), String(value)).toBe(false);
    }
    for (const mode of LIVE_ROUTE_MODES) {
      expect(isLiveRouteScopeMode(mode)).toBe(true);
    }
    for (const policy of LIVE_ROUTE_POLICIES) {
      expect(isLiveRouteScopePolicy(policy)).toBe(true);
    }
    expect(isLiveRouteScopeMode('turbo')).toBe(false);
    expect(isLiveRouteScopePolicy('open')).toBe(false);

    const validSetting = setting();
    expect(parseLiveRouteScopeSetting(validSetting, golden.project_id).ok).toBe(true);
    expect(
      parseLiveRouteScopeSetting(
        { ...validSetting, scope: 'agent', scope_ref: 'agent-1', allowed_providers: null },
        golden.project_id,
      ).ok,
    ).toBe(true);
    const { updated_at: _omittedUpdatedAt, ...missingUpdated } = validSetting;
    for (const value of [
      { ...validSetting, extra: 1 },
      missingUpdated,
      { ...validSetting, scope: 'global' },
      { ...validSetting, scope: 'Project' },
      { ...validSetting, scope_ref: 'other-project' },
      { ...validSetting, scope_ref: 'bad ref' },
      { ...validSetting, scope_ref: 'é' },
      { ...validSetting, scope_ref: 'a'.repeat(129) },
      { ...validSetting, route_mode: 'turbo' },
      { ...validSetting, policy: 'open' },
      { ...validSetting, local_only: 'false' },
      { ...validSetting, allowed_providers: 'provider-a' },
      { ...validSetting, allowed_providers: [1] },
      { ...validSetting, allowed_providers: ['bad token'] },
      { ...validSetting, allowed_providers: ['provider-a', 'provider-a'] },
      {
        ...validSetting,
        allowed_providers: Array.from({ length: 33 }, (_, index) => `p-${index}`),
      },
      { ...validSetting, pinned_provider: 'a'.repeat(65) },
      { ...validSetting, pinned_provider: 'bad provider' },
      { ...validSetting, pinned_provider: 1 },
      { ...validSetting, pinned_model: 'a'.repeat(129) },
      { ...validSetting, pinned_model: 'bad model' },
      { ...validSetting, paid_fallback_authorized: 'true' },
      { ...validSetting, paid_fallback_authorized: 1 },
      { ...validSetting, updated_at: -1 },
      { ...validSetting, updated_at: 1.5 },
      { ...validSetting, updated_at: '0' },
      null,
    ]) {
      expect(parseLiveRouteScopeSetting(value, golden.project_id), JSON.stringify(value)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    expect(
      parseLiveRouteScopeSetting(
        {
          ...validSetting,
          allowed_providers: Array.from({ length: 32 }, (_, index) => `p-${index}`),
        },
        golden.project_id,
      ).ok,
    ).toBe(true);

    const validList = golden.write.route_scope_list!.body as Record<string, unknown>;
    expect(parseLiveRouteScopeList(validList, golden.project_id).ok).toBe(true);
    expect(
      parseLiveRouteScopeList({ ...validList, contract_version: 10 }, golden.project_id),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(parseLiveRouteScopeList(validList, 'project-b')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    const projectRow = validSetting;
    const agentRow = { ...validSetting, scope: 'agent', scope_ref: 'agent-1' };
    const sortedTwo = [agentRow, projectRow];
    expect(
      parseLiveRouteScopeList({ ...validList, settings: sortedTwo }, golden.project_id).ok,
    ).toBe(true);
    for (const badList of [
      { ...validList, extra: true },
      { ...validList, truncated: true },
      { ...validList, settings: 'none' },
      { ...validList, settings: [projectRow, agentRow] },
      { ...validList, settings: [projectRow, projectRow] },
      { ...validList, settings: [{ ...projectRow, scope_ref: 'other-project' }] },
      {
        ...validList,
        settings: Array.from({ length: 257 }, (_, index) => ({
          ...agentRow,
          scope_ref: `agent-${String(index).padStart(3, '0')}`,
        })),
      },
    ]) {
      expect(parseLiveRouteScopeList(badList, golden.project_id), JSON.stringify(badList)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    const cappedRows = Array.from({ length: 256 }, (_, index) => ({
      ...agentRow,
      scope_ref: `agent-${String(index).padStart(3, '0')}`,
    }));
    expect(
      parseLiveRouteScopeList(
        { ...validList, settings: cappedRows, truncated: true },
        golden.project_id,
      ).ok,
    ).toBe(true);
    expect(
      parseLiveRouteScopeList(
        { ...validList, settings: cappedRows.slice(0, 255), truncated: true },
        golden.project_id,
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    const validSet = golden.write.route_scope_set!.body as Record<string, unknown>;
    expect(
      parseLiveRouteScopeSetResponse(validSet, {
        projectId: golden.project_id,
        scope: 'project',
        scopeRef: golden.project_id,
      }).ok,
    ).toBe(true);
    const setRow = setting();
    for (const [value, expected] of [
      [
        { ...validSet, contract_version: 10 },
        { ok: false, label: LIVE_CONTRACT_VERSION },
      ],
      [
        { ...validSet, extra: true },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validSet, action: 'clear' },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validSet, setting: null },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validSet, setting: { ...setRow, scope: 'agent', scope_ref: 'agent-1' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validSet, setting: { ...setRow, scope_ref: 'other-project', scope: 'project' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
    ] as const) {
      expect(
        parseLiveRouteScopeSetResponse(value, {
          projectId: golden.project_id,
          scope: 'project',
          scopeRef: golden.project_id,
        }),
        JSON.stringify(value),
      ).toEqual(expected);
    }
    expect(
      parseLiveRouteScopeSetResponse(validSet, {
        projectId: golden.project_id,
        scope: 'project',
        scopeRef: 'other-project',
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    const validClear = golden.write.route_scope_clear!.body as Record<string, unknown>;
    const resolvedClear: Record<string, unknown> = {
      contract_version: 18,
      action: 'clear',
      setting: null,
    };
    expect(
      parseLiveRouteScopeClearResponse(resolvedClear, {
        projectId: golden.project_id,
        scope: 'project',
        scopeRef: golden.project_id,
      }),
    ).toEqual({ ok: true, value: null });
    expect(
      parseLiveRouteScopeClearResponse(validClear, {
        projectId: golden.project_id,
        scope: 'project',
        scopeRef: golden.project_id,
      }).ok,
    ).toBe(true);
    for (const [value, expected] of [
      [
        { ...validClear, contract_version: 10 },
        { ok: false, label: LIVE_CONTRACT_VERSION },
      ],
      [
        { ...validClear, extra: true },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validClear, action: 'set' },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validClear, setting: { ...setRow, scope: 'agent', scope_ref: 'agent-1' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validClear, setting: { ...setRow, extra: 1 } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
    ] as const) {
      expect(
        parseLiveRouteScopeClearResponse(value, {
          projectId: golden.project_id,
          scope: 'project',
          scopeRef: golden.project_id,
        }),
        JSON.stringify(value),
      ).toEqual(expected);
    }

    const validPin = pinApprovalBody();
    const pinExpected = {
      projectId: golden.project_id,
      scope: 'project' as const,
      scopeRef: golden.project_id,
      pinnedProvider: 'provider-a',
      pinnedModel: 'model-a',
    };
    expect(parseLivePinApprovalResponse(validPin, pinExpected).ok).toBe(true);
    const approvalRow = validPin.approval;
    for (const [value, expected] of [
      [
        { ...validPin, contract_version: 10 },
        { ok: false, label: LIVE_CONTRACT_VERSION },
      ],
      [
        { ...validPin, extra: true },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: null },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, one_time: false } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, expires_at: 1767225600 } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, tool: 'filesystem' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, operation: 'write_file' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, target: 'task:task-alpha' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, risk: 'R1_low' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, credential_scope: ['workspace-files'] } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        {
          ...validPin,
          approval: {
            ...approvalRow,
            parameters: {
              scope: 'project',
              scope_ref: golden.project_id,
              pinned_provider: 'provider-a',
              pinned_model: 'model-a',
              extra: true,
            },
          },
        },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        {
          ...validPin,
          approval: {
            ...approvalRow,
            parameters: {
              scope: 'project',
              scope_ref: golden.project_id,
              pinned_provider: 'provider-b',
              pinned_model: 'model-a',
            },
          },
        },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
      [
        { ...validPin, approval: { ...approvalRow, project_id: 'project-b' } },
        { ok: false, label: LIVE_PAYLOAD_INVALID },
      ],
    ] as const) {
      expect(parseLivePinApprovalResponse(value, pinExpected), JSON.stringify(value)).toEqual(
        expected,
      );
    }
    expect(
      parseLivePinApprovalResponse(validPin, { ...pinExpected, pinnedModel: 'model-b' }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      parseLivePinApprovalResponse(validPin, { ...pinExpected, scopeRef: 'other-project' }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      parseLivePinApprovalResponse(validPin, { ...pinExpected, projectId: 'project-b' }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
  });
});

describe('live route-scope client helpers', () => {
  const listBody = () => golden.write.route_scope_list!.body;
  const setBody = () => golden.write.route_scope_set!.body;
  const clearBody = () => golden.write.route_scope_clear!.body;
  const pinBody = () => golden.write.route_scope_pin_approval!.body;
  const validSetInput = {
    apiBase: '/proxy',
    projectId: golden.project_id,
    scope: 'project' as const,
    scopeRef: golden.project_id,
    routeMode: 'automatic' as const,
    policy: 'standard' as const,
    localOnly: false,
    allowedProviders: ['provider-a', 'provider-b'],
    pinnedProvider: null,
    pinnedModel: null,
    paidFallbackAuthorized: true,
    approvalId: 'approval-000005',
    csrfToken: 'csrf-token-0123456789',
  };
  const validClearInput = {
    apiBase: '',
    projectId: golden.project_id,
    scope: 'project' as const,
    scopeRef: golden.project_id,
    approvalId: 'approval-000005',
    csrfToken: 'csrf-token-0123456789',
  };
  const validPinSetInput = {
    apiBase: '',
    projectId: golden.project_id,
    action: 'set' as const,
    scope: 'project' as const,
    scopeRef: golden.project_id,
    pinnedProvider: 'provider-a',
    pinnedModel: 'model-a',
    csrfToken: 'csrf-token-0123456789',
  };

  it('lists route scope with one same-origin GET and no parameters', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, listBody());
    }) as unknown as typeof fetch;
    const result = await listLiveRouteScope({
      apiBase: '/proxy',
      projectId: golden.project_id,
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.project_id).toBe(golden.project_id);
      expect(result.value.settings).toHaveLength(1);
      expect(result.value.truncated).toBe(false);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/proxy/api/v1/projects/${golden.project_id}/route-scope`);
    expect(calls[0]!.url).not.toContain('?');
    expect(calls[0]!.init.method).toBe('GET');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(calls[0]!.init.body).toBeUndefined();

    for (const [status, goldenBody, label] of [
      [400, golden.write.route_scope_invalid_body!.body, 'invalid_body'],
      [403, golden.errors.project_not_allowed!.body, 'project not allowed'],
      [401, golden.errors.unauthorized!.body, 'authentication required'],
      [503, golden.errors.source_unavailable!.body, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await listLiveRouteScope({
          apiBase: '',
          projectId: golden.project_id,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel).toBe(1);
    }
    expect(
      await listLiveRouteScope({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () => fakeJsonResponse(201, listBody())) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveRouteScope({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(listBody() as Record<string, unknown>),
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, listBody());
    }) as unknown as typeof fetch;
    expect(
      await listLiveRouteScope({ apiBase: '', projectId: 'bad id', fetchImpl: noNetwork }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveRouteScope({
        apiBase: 'https://example.test',
        projectId: golden.project_id,
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(
      await listLiveRouteScope({ apiBase: '', projectId: golden.project_id, fetchImpl: offline }),
    ).toEqual({ ok: false, label: 'network_error' });
    expect(networkCalls).toBe(1);
  });

  it('sets route scope with exact bodies, optional absence and no retry', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, setBody());
    }) as unknown as typeof fetch;
    const result = await setLiveRouteScope({ ...validSetInput, fetchImpl });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.scope_ref).toBe(golden.project_id);
      expect(result.value.allowed_providers).toEqual(['provider-a', 'provider-b']);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/proxy/api/v1/projects/${golden.project_id}/route-scope`);
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const body = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      action: 'set',
      scope: 'project',
      scope_ref: golden.project_id,
      route_mode: 'automatic',
      policy: 'standard',
      local_only: false,
      allowed_providers: ['provider-a', 'provider-b'],
      pinned_provider: null,
      pinned_model: null,
      paid_fallback_authorized: true,
      approval_id: 'approval-000005',
    });
    expect(Object.keys(body).sort()).toEqual([...LIVE_ROUTE_SCOPE_SET_BODY_KEYS].sort());
    for (const key of LIVE_ROUTE_SCOPE_SET_BODY_KEYS) {
      expect(String(calls[0]!.init.body).match(new RegExp(`"${key}"`, 'g')), key).toHaveLength(1);
    }

    // Only the six required keys are sent when every optional key is omitted
    // and an empty approval id is treated as absent.
    const minimal: Array<{ url: string; init: RequestInit }> = [];
    const minimalResult = await setLiveRouteScope({
      apiBase: '',
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
      routeMode: 'automatic',
      policy: 'standard',
      localOnly: false,
      approvalId: '',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        minimal.push({ url, init });
        return fakeJsonResponse(200, setBody());
      }) as unknown as typeof fetch,
    });
    expect(minimalResult.ok).toBe(true);
    const minimalBody = JSON.parse(String(minimal[0]!.init.body)) as Record<string, unknown>;
    expect(Object.keys(minimalBody).sort()).toEqual(
      ['action', 'local_only', 'policy', 'route_mode', 'scope', 'scope_ref'].sort(),
    );

    // Explicit JSON null is preserved for the four nullable optionals.
    const nulls: Array<{ url: string; init: RequestInit }> = [];
    const nullResult = await setLiveRouteScope({
      apiBase: '',
      projectId: golden.project_id,
      scope: 'agent',
      scopeRef: 'agent-1',
      routeMode: 'pinned',
      policy: 'restricted',
      localOnly: true,
      allowedProviders: null,
      pinnedProvider: null,
      pinnedModel: null,
      paidFallbackAuthorized: null,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        nulls.push({ url, init });
        return fakeJsonResponse(200, {
          ...(setBody() as Record<string, unknown>),
          setting: {
            ...(setBody() as { setting: Record<string, unknown> }).setting,
            scope: 'agent',
            scope_ref: 'agent-1',
            local_only: true,
            allowed_providers: null,
            paid_fallback_authorized: null,
          },
        });
      }) as unknown as typeof fetch,
    });
    expect(nullResult.ok).toBe(true);
    const nullBody = JSON.parse(String(nulls[0]!.init.body)) as Record<string, unknown>;
    expect(nullBody.allowed_providers).toBeNull();
    expect(nullBody.pinned_provider).toBeNull();
    expect(nullBody.pinned_model).toBeNull();
    expect(nullBody.paid_fallback_authorized).toBeNull();
    expect('approval_id' in nullBody).toBe(false);
    expect(Object.keys(nullBody).sort()).toEqual(
      [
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
      ].sort(),
    );

    for (const [status, goldenBody, label] of [
      [409, golden.write.route_scope_pin_required!.body, 'pin_approval_required'],
      [409, golden.write.route_scope_pin_missing!.body, 'pin_approval_missing'],
      [409, golden.write.route_scope_pin_pending!.body, 'pin_approval_pending'],
      [409, golden.write.route_scope_pin_denied!.body, 'pin_approval_denied'],
      [409, golden.write.route_scope_pin_mismatch!.body, 'pin_approval_mismatch'],
      [409, golden.write.route_scope_pin_consumed!.body, 'pin_approval_consumed'],
      [409, { error: 'pin_approval_expired' }, 'pin_approval_expired'],
      [409, { error: 'pin_approval_not_one_time' }, 'pin_approval_not_one_time'],
      [409, { error: 'pin_approval_limit' }, 'pin_approval_limit'],
      [400, golden.write.route_scope_invalid_body!.body, 'invalid_body'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
      [400, { error: 'invalid_query' }, 'invalid_query'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await setLiveRouteScope({
          ...validSetInput,
          apiBase: '',
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, setBody());
    }) as unknown as typeof fetch;
    const validationPatches: Array<Record<string, unknown>> = [
      { scope: 'global' },
      { scope: 'Project' },
      { scopeRef: 'bad ref' },
      { scopeRef: 'é' },
      { scopeRef: 'a'.repeat(129) },
      { scopeRef: 'other-project' },
      { routeMode: 'turbo' },
      { policy: 'open' },
      { localOnly: 'false' },
      { allowedProviders: Array.from({ length: 33 }, (_, index) => `p-${index}`) },
      { allowedProviders: ['provider-a', 'provider-a'] },
      { allowedProviders: ['bad token'] },
      { allowedProviders: 'none' },
      { pinnedProvider: 'a'.repeat(65) },
      { pinnedProvider: 'bad provider' },
      { pinnedModel: 'a'.repeat(129) },
      { pinnedModel: 'bad model' },
      { paidFallbackAuthorized: 'true' },
      { approvalId: 'a'.repeat(65) },
      { approvalId: 'bad id' },
      { approvalId: null },
      { csrfToken: '' },
      { projectId: 'bad id' },
    ];
    for (const patch of validationPatches) {
      expect(
        await setLiveRouteScope({
          ...validSetInput,
          ...patch,
          apiBase: '',
          fetchImpl: noNetwork,
        } as Parameters<typeof setLiveRouteScope>[0]),
        JSON.stringify(patch),
      ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    }
    expect(
      await setLiveRouteScope({
        ...validSetInput,
        apiBase: 'https://example.test',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    expect(
      await setLiveRouteScope({
        ...validSetInput,
        apiBase: '',
        fetchImpl: (async () => fakeJsonResponse(201, setBody())) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await setLiveRouteScope({
        ...validSetInput,
        apiBase: '',
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(setBody() as Record<string, unknown>),
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await setLiveRouteScope({
        ...validSetInput,
        apiBase: '',
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(setBody() as Record<string, unknown>),
            setting: {
              ...(setBody() as { setting: Record<string, unknown> }).setting,
              scope_ref: 'other-project',
            },
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await setLiveRouteScope({
        ...validSetInput,
        apiBase: '',
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await setLiveRouteScope({ ...validSetInput, apiBase: '', fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });

  it('clears route scope with exact bodies, approval presence and no retry', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, clearBody());
    }) as unknown as typeof fetch;
    const result = await clearLiveRouteScope({ ...validClearInput, fetchImpl });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value?.scope_ref).toBe(golden.project_id);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/api/v1/projects/${golden.project_id}/route-scope`);
    expect(calls[0]!.init.method).toBe('POST');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const body = JSON.parse(String(calls[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      action: 'clear',
      scope: 'project',
      scope_ref: golden.project_id,
      approval_id: 'approval-000005',
    });
    expect(Object.keys(body).sort()).toEqual([...LIVE_ROUTE_SCOPE_CLEAR_BODY_KEYS].sort());

    const omitted: Array<{ url: string; init: RequestInit }> = [];
    const omittedResult = await clearLiveRouteScope({
      apiBase: '',
      projectId: golden.project_id,
      scope: 'project',
      scopeRef: golden.project_id,
      approvalId: '',
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        omitted.push({ url, init });
        return fakeJsonResponse(200, {
          contract_version: 18,
          action: 'clear',
          setting: null,
        });
      }) as unknown as typeof fetch,
    });
    expect(omittedResult).toEqual({ ok: true, value: null });
    const omittedBody = JSON.parse(String(omitted[0]!.init.body)) as Record<string, unknown>;
    expect(Object.keys(omittedBody).sort()).toEqual(['action', 'scope', 'scope_ref'].sort());

    for (const [status, goldenBody, label] of [
      [409, golden.write.route_scope_pin_required!.body, 'pin_approval_required'],
      [409, golden.write.route_scope_pin_consumed!.body, 'pin_approval_consumed'],
      [400, golden.write.route_scope_invalid_body!.body, 'invalid_body'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await clearLiveRouteScope({
          ...validClearInput,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel).toBe(1);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, clearBody());
    }) as unknown as typeof fetch;
    for (const patch of [
      { scope: 'global' },
      { scopeRef: 'bad ref' },
      { scopeRef: 'é' },
      { scopeRef: 'other-project' },
      { approvalId: 'a'.repeat(65) },
      { approvalId: 'bad id' },
      { approvalId: null },
      { csrfToken: '' },
      { projectId: 'bad id' },
    ]) {
      expect(
        await clearLiveRouteScope({
          ...validClearInput,
          ...patch,
          fetchImpl: noNetwork,
        } as Parameters<typeof clearLiveRouteScope>[0]),
        JSON.stringify(patch),
      ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    }
    expect(
      await clearLiveRouteScope({
        ...validClearInput,
        apiBase: 'https://example.test',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    expect(
      await clearLiveRouteScope({
        ...validClearInput,
        fetchImpl: (async () => fakeJsonResponse(201, clearBody())) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await clearLiveRouteScope({
        ...validClearInput,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(clearBody() as Record<string, unknown>),
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await clearLiveRouteScope({
        ...validClearInput,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(clearBody() as Record<string, unknown>),
            setting: {
              ...(clearBody() as { setting: Record<string, unknown> }).setting,
              scope_ref: 'other-project',
            },
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await clearLiveRouteScope({ ...validClearInput, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });

  it('requests pin approval with exact set and clear bodies and no retry', async () => {
    const setCalls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      setCalls.push({ url, init });
      return fakeJsonResponse(200, pinBody());
    }) as unknown as typeof fetch;
    const result = await requestLivePinApproval({ ...validPinSetInput, fetchImpl });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.approval_id).toBe('approval-000005');
      expect(result.value.status).toBe('pending');
      expect(result.value.parameters).toEqual({
        scope: 'project',
        scope_ref: golden.project_id,
        pinned_provider: 'provider-a',
        pinned_model: 'model-a',
      });
    }
    expect(setCalls).toHaveLength(1);
    expect(setCalls[0]!.url).toBe(`/api/v1/projects/${golden.project_id}/route-scope/pin-approval`);
    expect(setCalls[0]!.init.method).toBe('POST');
    expect(setCalls[0]!.init.credentials).toBe('same-origin');
    expect(setCalls[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': 'csrf-token-0123456789',
    });
    const setReqBody = JSON.parse(String(setCalls[0]!.init.body)) as Record<string, unknown>;
    expect(setReqBody).toEqual({
      action: 'set',
      scope: 'project',
      scope_ref: golden.project_id,
      pinned_provider: 'provider-a',
      pinned_model: 'model-a',
    });
    expect(Object.keys(setReqBody).sort()).toEqual(
      [...LIVE_ROUTE_SCOPE_PIN_APPROVAL_SET_BODY_KEYS].sort(),
    );

    const nullPins: Array<{ url: string; init: RequestInit }> = [];
    const nullResult = await requestLivePinApproval({
      ...validPinSetInput,
      pinnedProvider: null,
      pinnedModel: null,
      fetchImpl: (async (url: string, init: RequestInit) => {
        nullPins.push({ url, init });
        const body = pinBody() as { contract_version: number; approval: Record<string, unknown> };
        return fakeJsonResponse(200, {
          contract_version: 18,
          approval: {
            ...body.approval,
            parameters: {
              scope: 'project',
              scope_ref: golden.project_id,
              pinned_provider: null,
              pinned_model: null,
            },
          },
        });
      }) as unknown as typeof fetch,
    });
    expect(nullResult.ok).toBe(true);
    const nullBody = JSON.parse(String(nullPins[0]!.init.body)) as Record<string, unknown>;
    expect(nullBody.pinned_provider).toBeNull();
    expect(nullBody.pinned_model).toBeNull();

    const clearCalls: Array<{ url: string; init: RequestInit }> = [];
    const clearResult = await requestLivePinApproval({
      apiBase: '',
      projectId: golden.project_id,
      action: 'clear',
      scope: 'project',
      scopeRef: golden.project_id,
      csrfToken: 'csrf-token-0123456789',
      fetchImpl: (async (url: string, init: RequestInit) => {
        clearCalls.push({ url, init });
        const body = pinBody() as { contract_version: number; approval: Record<string, unknown> };
        return fakeJsonResponse(200, {
          contract_version: 18,
          approval: {
            ...body.approval,
            parameters: {
              scope: 'project',
              scope_ref: golden.project_id,
              pinned_provider: null,
              pinned_model: null,
            },
          },
        });
      }) as unknown as typeof fetch,
    });
    expect(clearResult.ok).toBe(true);
    const clearReqBody = JSON.parse(String(clearCalls[0]!.init.body)) as Record<string, unknown>;
    expect(clearReqBody).toEqual({
      action: 'clear',
      scope: 'project',
      scope_ref: golden.project_id,
    });
    expect(Object.keys(clearReqBody).sort()).toEqual(
      [...LIVE_ROUTE_SCOPE_PIN_APPROVAL_CLEAR_BODY_KEYS].sort(),
    );

    for (const [status, goldenBody, label] of [
      [409, { error: 'pin_approval_limit' }, 'pin_approval_limit'],
      [409, golden.write.route_scope_pin_mismatch!.body, 'pin_approval_mismatch'],
      [400, golden.write.route_scope_pin_approval_invalid_body!.body, 'invalid_body'],
      [503, { error: 'source_unavailable' }, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
      [403, { error: 'owner_required' }, 'owner_required'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await requestLivePinApproval({
          ...validPinSetInput,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel).toBe(1);
    }

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, pinBody());
    }) as unknown as typeof fetch;
    for (const patch of [
      { action: 'pause' },
      { scope: 'global' },
      { scopeRef: 'bad ref' },
      { scopeRef: 'é' },
      { scopeRef: 'other-project' },
      { pinnedProvider: 'bad provider' },
      { pinnedProvider: 'a'.repeat(65) },
      { pinnedModel: 'bad model' },
      { pinnedModel: 'a'.repeat(129) },
      { pinnedProvider: undefined },
      { pinnedModel: undefined },
      { csrfToken: '' },
      { projectId: 'bad id' },
    ]) {
      expect(
        await requestLivePinApproval({
          ...validPinSetInput,
          ...patch,
          fetchImpl: noNetwork,
        } as Parameters<typeof requestLivePinApproval>[0]),
        JSON.stringify(patch),
      ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    }
    expect(
      await requestLivePinApproval({
        ...validPinSetInput,
        apiBase: 'https://example.test',
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    expect(
      await requestLivePinApproval({
        ...validPinSetInput,
        fetchImpl: (async () => fakeJsonResponse(201, pinBody())) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await requestLivePinApproval({
        ...validPinSetInput,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...(pinBody() as Record<string, unknown>),
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });
    expect(
      await requestLivePinApproval({
        ...validPinSetInput,
        pinnedModel: 'model-b',
        fetchImpl: (async () => fakeJsonResponse(200, pinBody())) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await requestLivePinApproval({
        ...validPinSetInput,
        fetchImpl: (async () =>
          fakeJsonResponse(409, {
            error: 'resync_required',
            min_seq: 2,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(await requestLivePinApproval({ ...validPinSetInput, fetchImpl: offline })).toEqual({
      ok: false,
      label: 'network_error',
    });
    expect(networkCalls).toBe(1);
  });

  it('merges route-scope settings in sorted unique order with the 256-entry cap', () => {
    const row = (scope: 'project' | 'agent' | 'task', scopeRef: string) => ({
      ...(golden.write.route_scope_set!.body as { setting: Record<string, unknown> }).setting,
      scope,
      scope_ref: scopeRef,
    });
    const list = {
      project_id: golden.project_id,
      settings: [
        parseLiveRouteScopeSetting(row('project', golden.project_id), golden.project_id),
        parseLiveRouteScopeSetting(row('task', 'task-1'), golden.project_id),
      ],
      truncated: false,
    };
    const settings = list.settings.map((entry) => {
      if (!entry.ok) throw new Error(entry.label);
      return entry.value;
    });
    const agent = parseLiveRouteScopeSetting(row('agent', 'agent-1'), golden.project_id);
    if (!agent.ok) throw new Error(agent.label);
    const merged = mergeLiveRouteScopeSetting(
      { project_id: golden.project_id, settings, truncated: false },
      agent.value,
    );
    expect(merged.settings.map((entry) => `${entry.scope}:${entry.scope_ref}`)).toEqual([
      'agent:agent-1',
      `project:${golden.project_id}`,
      'task:task-1',
    ]);
    const replaced = mergeLiveRouteScopeSetting(merged, {
      ...agent.value,
      route_mode: 'pinned',
      pinned_provider: 'provider-a',
    });
    expect(replaced.settings).toHaveLength(3);
    expect(replaced.settings[0]!.route_mode).toBe('pinned');
    const full = Array.from({ length: LIVE_ROUTE_SCOPE_LIST_LIMIT }, (_, index) => ({
      ...settings[0]!,
      scope: 'task' as const,
      scope_ref: `task-${String(index).padStart(3, '0')}`,
    }));
    const capped = mergeLiveRouteScopeSetting(
      { project_id: golden.project_id, settings: full, truncated: false },
      { ...settings[0]!, scope: 'task', scope_ref: 'task-999' },
    );
    expect(capped.settings).toHaveLength(LIVE_ROUTE_SCOPE_LIST_LIMIT);
    expect(capped.truncated).toBe(true);
    expect(capped.settings.at(-1)!.scope_ref).toBe('task-255');
  });
});

describe('live cursor retention store', () => {
  function cursorStorage(): LiveDraftStorage & { map: Map<string, string>; removed: string[] } {
    const map = new Map<string, string>();
    const removed: string[] = [];
    return {
      map,
      removed,
      getItem: (key) => map.get(key) ?? null,
      setItem: (key, value) => {
        map.set(key, value);
      },
      removeItem: (key) => {
        map.delete(key);
        removed.push(key);
      },
    };
  }

  it('derives one bounded key per project and task and refuses unsafe scopes', () => {
    expect(LIVE_CURSOR_KEY_PREFIX).toBe('impkeeper.live.cursor.v1');
    expect(LIVE_CURSOR_STORE_KEYS).toEqual(['version', 'cursor']);
    expect(LIVE_CURSOR_STORE_INVALID).toBe('interface_live_cursor');
    expect(liveCursorKey('project-a', 'task-1')).toEqual({
      ok: true,
      value: 'impkeeper.live.cursor.v1.project-a.task-1',
    });
    const unsafe: Array<[string, string]> = [
      ['project/../other', 'task-1'],
      ['project-a', 'task 1'],
      ['', 'task-1'],
      ['project-a', ''],
      ['project-a', 'a.b'],
      ['project-a', 'a/b'],
      ['project a', 'task-1'],
      ['project-a', 'x'.repeat(65)],
      ['project-a', '.hidden'],
      ['project-a', 'task\n1'],
      ['project\\a', 'task-1'],
    ];
    for (const [project, task] of unsafe) {
      expect(liveCursorKey(project, task)).toEqual({
        ok: false,
        label: LIVE_CURSOR_STORE_INVALID,
      });
    }
  });

  it('stores the exact two-key record per project and task and clears only that entry', () => {
    const storage = cursorStorage();
    expect(readLiveCursor(storage, 'project-a', 'task-1')).toEqual({ ok: true, value: null });
    expect(readLiveCursor(storage, 'project-a', 'task-2')).toEqual({ ok: true, value: null });
    expect(writeLiveCursor(storage, 'project-a', 'task-1', 'v1.cursor-token_1.x')).toEqual({
      ok: true,
      value: 'v1.cursor-token_1.x',
    });
    const raw = storage.map.get('impkeeper.live.cursor.v1.project-a.task-1')!;
    expect(raw).toBe(JSON.stringify({ version: 1, cursor: 'v1.cursor-token_1.x' }));
    expect(Object.keys(JSON.parse(raw) as Record<string, unknown>).sort()).toEqual([
      'cursor',
      'version',
    ]);
    expect(readLiveCursor(storage, 'project-a', 'task-1')).toEqual({
      ok: true,
      value: 'v1.cursor-token_1.x',
    });
    expect(readLiveCursor(storage, 'project-a', 'task-2')).toEqual({ ok: true, value: null });
    expect(readLiveCursor(storage, 'project-b', 'task-1')).toEqual({ ok: true, value: null });
    expect(writeLiveCursor(storage, 'project-a', 'task-2', 'v1.other-task')).toEqual({
      ok: true,
      value: 'v1.other-task',
    });
    expect(clearLiveCursor(storage, 'project-a', 'task-1')).toEqual({ ok: true, value: true });
    expect(storage.removed).toEqual(['impkeeper.live.cursor.v1.project-a.task-1']);
    expect(readLiveCursor(storage, 'project-a', 'task-1')).toEqual({ ok: true, value: null });
    expect(readLiveCursor(storage, 'project-a', 'task-2')).toEqual({
      ok: true,
      value: 'v1.other-task',
    });
    // Clearing an absent entry succeeds without touching another task.
    expect(clearLiveCursor(storage, 'project-c', 'task-9')).toEqual({ ok: true, value: true });
    expect(storage.map.size).toBe(1);
  });

  it('refuses an invalid cursor, scope, null storage or removing-free storage without writing', () => {
    const storage = cursorStorage();
    const invalid: unknown[] = [
      '',
      'has space',
      'v1.bad/slash',
      'v1.caf\u00e9',
      'v1.line\nbreak',
      `v1.${'a'.repeat(510)}`,
      7,
      null,
      undefined,
    ];
    for (const cursor of invalid) {
      expect(writeLiveCursor(storage, 'project-a', 'task-1', cursor as string)).toEqual({
        ok: false,
        label: LIVE_CURSOR_STORE_INVALID,
      });
    }
    expect(storage.map.size).toBe(0);
    expect(isLiveCursorToken('v1.Abc-123_x.y')).toBe(true);
    expect(isLiveCursorToken('x'.repeat(512))).toBe(true);
    expect(isLiveCursorToken('x'.repeat(513))).toBe(false);
    expect(isLiveCursorToken('v1.two words')).toBe(false);
    expect(writeLiveCursor(null, 'project-a', 'task-1', 'v1.cursor')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(readLiveCursor(null, 'project-a', 'task-1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(clearLiveCursor(null, 'project-a', 'task-1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(writeLiveCursor(storage, 'project/a', 'task-1', 'v1.cursor')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(readLiveCursor(storage, 'project-a', 'task/1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(clearLiveCursor(storage, 'project-a', 'task/1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    const withoutRemove: LiveDraftStorage = { getItem: () => null, setItem: () => {} };
    expect(clearLiveCursor(withoutRemove, 'project-a', 'task-1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
  });

  it('fails closed on every malformed stored variant and storage exception', () => {
    const malformed = [
      '{not json',
      '',
      'null',
      '[]',
      'true',
      '"v1.cursor"',
      '{"cursor":"v1.cursor"}',
      '{"version":1}',
      '{"version":2,"cursor":"v1.cursor"}',
      '{"version":"1","cursor":"v1.cursor"}',
      '{"version":1,"cursor":"v1.cursor","extra":true}',
      '{"version":1,"cursor":""}',
      '{"version":1,"cursor":"has space"}',
      '{"version":1,"cursor":7}',
      '{"version":1,"cursor":null}',
      `{"version":1,"cursor":"v1.${'a'.repeat(510)}"}`,
    ];
    for (const raw of malformed) {
      const storage = cursorStorage();
      storage.map.set('impkeeper.live.cursor.v1.project-a.task-1', raw);
      expect(readLiveCursor(storage, 'project-a', 'task-1')).toEqual({
        ok: false,
        label: LIVE_CURSOR_STORE_INVALID,
      });
    }
    const throwing: LiveDraftStorage = {
      getItem: () => {
        throw new Error('denied');
      },
      setItem: () => {
        throw new Error('denied');
      },
      removeItem: () => {
        throw new Error('denied');
      },
    };
    expect(readLiveCursor(throwing, 'project-a', 'task-1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(writeLiveCursor(throwing, 'project-a', 'task-1', 'v1.cursor')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
    expect(clearLiveCursor(throwing, 'project-a', 'task-1')).toEqual({
      ok: false,
      label: LIVE_CURSOR_STORE_INVALID,
    });
  });

  it('starts the task stream from a persisted cursor and refuses an invalid start cursor', async () => {
    const frames = goldenFrames();
    const urls: string[] = [];
    const states: LiveStreamSnapshot[] = [];
    let calls = 0;
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      cursor: 'v1.persisted-cursor.token-1',
      fetchImpl: (async (url: string) => {
        calls += 1;
        urls.push(url);
        if (calls === 1) {
          return fakeStreamResponse([
            `id: 3\nevent: task_event\ndata: ${JSON.stringify({
              contract_version: 18,
              cursor: 'v1.resumed-cursor-3',
              event: { ...frames[1]!.event, seq: 3, state_version: 3 },
            })}\n\n`,
          ]);
        }
        return fakeJsonResponse(409, { error: 'resync_required', min_seq: 1 });
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => states.push(state),
    });
    expect(urls[0]).toBe(
      `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events?cursor=${encodeURIComponent('v1.persisted-cursor.token-1')}`,
    );
    expect(states[0]!.cursor).toBe('v1.persisted-cursor.token-1');
    expect(urls[1]).toContain(`?cursor=${encodeURIComponent('v1.resumed-cursor-3')}`);
    const last = states[states.length - 1]!;
    expect(last.phase).toBe('resync');
    expect(last.events.map((frame) => frame.event.seq)).toEqual([3]);

    let invalidCalls = 0;
    const invalidStates: LiveStreamSnapshot[] = [];
    await runLiveTaskStream({
      apiBase: '',
      projectId: golden.project_id,
      taskId: golden.task_id,
      csrfToken: 'csrf-token-0123456789',
      cursor: 'bad cursor',
      fetchImpl: (async () => {
        invalidCalls += 1;
        return fakeJsonResponse(500, {});
      }) as unknown as typeof fetch,
      sleepImpl: async () => {},
      signal: new AbortController().signal,
      onState: (state) => invalidStates.push(state),
    });
    expect(invalidCalls).toBe(0);
    const invalidLast = invalidStates[invalidStates.length - 1]!;
    expect(invalidLast.phase).toBe('failed');
    expect(invalidLast.failure).toBe(LIVE_PAYLOAD_INVALID);
  });
});

describe('live extensions read-only client', () => {
  const goldenList = golden.write.extensions_list!.body as {
    contract_version: number;
    project_id: string;
    extensions: Array<Record<string, unknown>>;
    truncated: boolean;
  };
  const singleRow = () =>
    JSON.parse(JSON.stringify(goldenList.extensions[0])) as Record<string, unknown>;

  it('binds the extension key sets, bounds and value lists to the Rust sources', () => {
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSIONS_RESPONSE_KEYS')).toEqual([
      ...LIVE_EXTENSIONS_RESPONSE_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_KEYS')).toEqual([
      ...LIVE_EXTENSION_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_PERMISSION_KEYS')).toEqual([
      ...LIVE_EXTENSION_PERMISSION_KEYS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_TYPES')).toEqual([
      ...LIVE_EXTENSION_TYPES,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_PERMISSION_KINDS')).toEqual([
      ...LIVE_EXTENSION_PERMISSION_KINDS,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_INSTALL_SCOPES')).toEqual([
      ...LIVE_EXTENSION_INSTALL_SCOPES,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_INSTALL_STATES')).toEqual([
      ...LIVE_EXTENSION_INSTALL_STATES,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_REVIEW_STATES')).toEqual([
      ...LIVE_EXTENSION_REVIEW_STATES,
    ]);
    expect(rustStringArray(productApiSource, 'PRODUCT_EXTENSION_ACTIVATION_STATES')).toEqual([
      ...LIVE_EXTENSION_ACTIVATION_STATES,
    ]);
    for (const [name, value] of [
      ['PRODUCT_EXTENSIONS_LIMIT', LIVE_EXTENSIONS_LIMIT],
      ['PRODUCT_EXTENSION_ID_MAX_CHARS', LIVE_EXTENSION_ID_MAX_CHARS],
      ['PRODUCT_EXTENSION_NAME_MAX_CHARS', LIVE_EXTENSION_NAME_MAX_CHARS],
      ['PRODUCT_EXTENSION_PERMISSION_LIMIT', LIVE_EXTENSION_PERMISSION_LIMIT],
      ['PRODUCT_EXTENSION_TARGET_MAX_CHARS', LIVE_EXTENSION_TARGET_MAX_CHARS],
      ['PRODUCT_EXTENSION_CREDENTIAL_LIMIT', LIVE_EXTENSION_CREDENTIAL_LIMIT],
      ['PRODUCT_EXTENSION_CREDENTIAL_MAX_CHARS', LIVE_EXTENSION_CREDENTIAL_MAX_CHARS],
      ['PRODUCT_EXTENSION_DIGEST_CHARS', LIVE_EXTENSION_DIGEST_CHARS],
    ] as const) {
      expect(rustNumberConst(productApiSource, name), name).toBe(String(value));
    }
    // The value lists are identical to the accepted WP09 crate vocabularies.
    expect(rustAsStrLabels(manifestSource, 'ExtensionType')).toEqual([...LIVE_EXTENSION_TYPES]);
    expect(rustAsStrLabels(manifestSource, 'PermissionKind')).toEqual([
      ...LIVE_EXTENSION_PERMISSION_KINDS,
    ]);
    expect(rustAsStrLabels(catalogSource, 'InstallScope')).toEqual([
      ...LIVE_EXTENSION_INSTALL_SCOPES,
    ]);
    expect(rustAsStrLabels(catalogSource, 'InstallState')).toEqual([
      ...LIVE_EXTENSION_INSTALL_STATES,
    ]);
    expect(rustAsStrLabels(scopeSource, 'Availability')).toEqual([
      ...LIVE_EXTENSION_ACTIVATION_STATES,
    ]);
    expect(LIVE_EXTENSIONS_LIMIT).toBe(256);
    expect(LIVE_EXTENSIONS_RESPONSE_KEYS).toHaveLength(4);
    expect(LIVE_EXTENSION_KEYS).toHaveLength(11);
    expect(LIVE_EXTENSION_PERMISSION_KEYS).toHaveLength(2);
    expect(LIVE_EXTENSION_TYPES).toHaveLength(15);
    expect(LIVE_EXTENSION_PERMISSION_KINDS).toHaveLength(9);
    expect(LIVE_EXTENSION_REVIEW_STATES).toEqual(['unreviewed', 'reviewed']);
    expect(remoteSource).toContain('segments[4] == "extensions"');
    expect(remoteSource).toContain('fn handle_product_extensions');
    expect(remoteSource).toContain('fn product_extension_shape_ok');
    expect(remoteSource).toContain('["api", "v1", "projects", _, "extensions"]');
  });

  it('parses the Rust golden extensions listing and refuses malformed variants', () => {
    expect(golden.write.extensions_list!.status).toBe(200);
    expect(goldenList.contract_version).toBe(18);
    const list = parseLiveExtensionsList(goldenList, golden.project_id);
    expect(list.ok).toBe(true);
    if (!list.ok) {
      throw new Error(list.label);
    }
    expect(list.value.project_id).toBe(golden.project_id);
    expect(list.value.truncated).toBe(false);
    expect(list.value.extensions).toHaveLength(2);
    const first = list.value.extensions[0]!;
    expect(first.extension_id).toBe('release-notes');
    expect(first.version).toBe('1.0.0');
    expect(first.extension_type).toBe('skill');
    expect(first.name).toBe('Release notes');
    expect(first.install_scope).toBe('project');
    expect(first.install_state).toBe('installed_disabled');
    expect(first.requested_permissions).toEqual([
      { kind: 'file_read', target: 'reports/test-report.json' },
    ]);
    expect(first.credential_names).toEqual(['docs-token']);
    expect(first.permission_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(first.review_state).toBe('reviewed');
    expect(first.project_activation_state).toBe('active');
    expect(list.value.extensions[1]!.install_scope).toBe('global');
    expect(list.value.extensions[1]!.project_activation_state).toBe('inactive');

    const badRows: Array<Record<string, unknown>> = [
      { ...singleRow(), extra: 1 },
      { ...singleRow(), install_state: 'enabled' },
      { ...singleRow(), extension_type: 'binary' },
      { ...singleRow(), install_scope: 'user' },
      { ...singleRow(), version: '1.0' },
      { ...singleRow(), version: '01.0.0' },
      { ...singleRow(), extension_id: 'Release-notes' },
      { ...singleRow(), name: ' Release notes' },
      { ...singleRow(), name: 'Release\u0007notes' },
      { ...singleRow(), name: 'x'.repeat(LIVE_EXTENSION_NAME_MAX_CHARS + 1) },
      { ...singleRow(), permission_digest: 'A'.repeat(64) },
      { ...singleRow(), permission_digest: 'a'.repeat(63) },
      { ...singleRow(), review_state: 'approved' },
      { ...singleRow(), project_activation_state: 'enabled' },
      { ...singleRow(), requested_permissions: 'file_read' },
      { ...singleRow(), credential_names: 'docs-token' },
      {
        ...singleRow(),
        requested_permissions: [
          { kind: 'network', target: 'api.example.test' },
          { kind: 'file_read', target: 'reports/test-report.json' },
        ],
      },
      {
        ...singleRow(),
        requested_permissions: [
          { kind: 'file_read', target: 'reports/test-report.json' },
          { kind: 'file_read', target: 'reports/test-report.json' },
        ],
      },
      {
        ...singleRow(),
        requested_permissions: [{ kind: 'file_read', target: 'bad target' }],
      },
      {
        ...singleRow(),
        requested_permissions: [{ kind: 'file_read', target: 'x', extra: 1 }],
      },
      { ...singleRow(), credential_names: ['docs-token', 'alpha-token'] },
      { ...singleRow(), credential_names: ['docs-token', 'docs-token'] },
      { ...singleRow(), credential_names: ['bad credential'] },
      {
        ...singleRow(),
        requested_permissions: Array.from(
          { length: LIVE_EXTENSION_PERMISSION_LIMIT + 1 },
          (_, i) => ({
            kind: 'file_read',
            target: `reports/file-${i}.json`,
          }),
        ),
      },
      {
        ...singleRow(),
        credential_names: Array.from(
          { length: LIVE_EXTENSION_CREDENTIAL_LIMIT + 1 },
          (_, i) => `token-${i}`,
        ),
      },
    ];
    for (const row of badRows) {
      expect(parseLiveExtension(row), JSON.stringify(row).slice(0, 120)).toEqual({
        ok: false,
        label: LIVE_PAYLOAD_INVALID,
      });
    }
    const sortedRow = {
      ...singleRow(),
      requested_permissions: [
        { kind: 'file_read', target: 'reports/test-report.json' },
        { kind: 'network', target: 'api.example.test' },
      ],
      credential_names: ['alpha-token', 'docs-token'],
    };
    expect(parseLiveExtension(sortedRow).ok).toBe(true);

    expect(
      parseLiveExtensionsList({ ...goldenList, contract_version: 10 }, golden.project_id),
    ).toEqual({
      ok: false,
      label: LIVE_CONTRACT_VERSION,
    });
    expect(parseLiveExtensionsList(goldenList, 'project-other')).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(parseLiveExtensionsList({ ...goldenList, extra: 1 }, golden.project_id)).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(parseLiveExtensionsList({ ...goldenList, truncated: true }, golden.project_id)).toEqual({
      ok: false,
      label: LIVE_PAYLOAD_INVALID,
    });
    expect(
      parseLiveExtensionsList(
        { ...goldenList, extensions: [goldenList.extensions[0], goldenList.extensions[0]] },
        golden.project_id,
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      parseLiveExtensionsList(
        {
          ...goldenList,
          extensions: Array.from({ length: LIVE_EXTENSIONS_LIMIT + 1 }, () => singleRow()),
          truncated: true,
        },
        golden.project_id,
      ),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    // A 256-row listing is accepted, with truncated true only at the cap.
    const capped = Array.from({ length: LIVE_EXTENSIONS_LIMIT }, (_, index) => ({
      ...singleRow(),
      extension_id: `ext-${index}`,
      version: '1.0.0',
    }));
    expect(
      parseLiveExtensionsList(
        { ...goldenList, extensions: capped, truncated: true },
        golden.project_id,
      ).ok,
    ).toBe(true);
    expect(
      parseLiveExtensionsList(
        { ...goldenList, extensions: capped, truncated: false },
        golden.project_id,
      ).ok,
    ).toBe(true);
  });

  it('reads extensions with one same-origin GET and no request parameters', async () => {
    const calls: Array<{ url: string; init: RequestInit }> = [];
    const fetchImpl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return fakeJsonResponse(200, goldenList);
    }) as unknown as typeof fetch;
    const result = await listLiveExtensions({
      apiBase: '/proxy',
      projectId: golden.project_id,
      fetchImpl,
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value.project_id).toBe(golden.project_id);
      expect(result.value.extensions).toHaveLength(2);
      expect(result.value.truncated).toBe(false);
    }
    expect(calls).toHaveLength(1);
    expect(calls[0]!.url).toBe(`/proxy/api/v1/projects/${golden.project_id}/extensions`);
    expect(calls[0]!.url).not.toContain('?');
    expect(calls[0]!.init.method).toBe('GET');
    expect(calls[0]!.init.credentials).toBe('same-origin');
    expect(calls[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(calls[0]!.init.body).toBeUndefined();

    for (const [status, goldenBody, label] of [
      [400, { error: 'invalid_query' }, 'invalid_query'],
      [403, golden.errors.project_not_allowed!.body, 'project not allowed'],
      [401, golden.errors.unauthorized!.body, 'authentication required'],
      [503, golden.errors.source_unavailable!.body, 'source_unavailable'],
      [403, { error: 'route_not_allowed' }, 'route_not_allowed'],
    ] as const) {
      let callsForLabel = 0;
      expect(
        await listLiveExtensions({
          apiBase: '',
          projectId: golden.project_id,
          fetchImpl: (async () => {
            callsForLabel += 1;
            return fakeJsonResponse(status, goldenBody);
          }) as unknown as typeof fetch,
        }),
        JSON.stringify(goldenBody),
      ).toEqual({ ok: false, label });
      expect(callsForLabel, JSON.stringify(goldenBody)).toBe(1);
    }

    expect(
      await listLiveExtensions({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () => fakeJsonResponse(201, goldenList)) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveExtensions({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: (async () =>
          fakeJsonResponse(200, {
            ...goldenList,
            contract_version: 10,
          })) as unknown as typeof fetch,
      }),
    ).toEqual({ ok: false, label: LIVE_CONTRACT_VERSION });

    let invalidCalls = 0;
    const noNetwork = (async () => {
      invalidCalls += 1;
      return fakeJsonResponse(200, goldenList);
    }) as unknown as typeof fetch;
    expect(
      await listLiveExtensions({ apiBase: '', projectId: 'bad id', fetchImpl: noNetwork }),
    ).toEqual({ ok: false, label: LIVE_PAYLOAD_INVALID });
    expect(
      await listLiveExtensions({
        apiBase: 'https://example.test',
        projectId: golden.project_id,
        fetchImpl: noNetwork,
      }),
    ).toEqual({ ok: false, label: LIVE_API_BASE_INVALID });
    expect(invalidCalls).toBe(0);

    let networkCalls = 0;
    const offline = (async () => {
      networkCalls += 1;
      throw new Error('offline');
    }) as unknown as typeof fetch;
    expect(
      await listLiveExtensions({
        apiBase: '',
        projectId: golden.project_id,
        fetchImpl: offline,
      }),
    ).toEqual({ ok: false, label: 'network_error' });
    expect(networkCalls).toBe(1);
  });
});

describe('live tool result load', () => {
  it('aborts a request without an answer and reports it as a network error', async () => {
    vi.useFakeTimers();
    try {
      const hung = ((_url: string, init: RequestInit) =>
        new Promise((_resolve, reject) => {
          init.signal!.addEventListener('abort', () => reject(new Error('aborted')));
        })) as unknown as typeof fetch;
      let result: unknown;
      void fetchLiveToolResult({
        apiBase: '',
        projectId: golden.project_id,
        taskId: golden.task_id,
        seq: 1,
        fetchImpl: hung,
      }).then((value) => {
        result = value;
      });
      await vi.advanceTimersByTimeAsync(LIVE_TOOL_RESULT_TIMEOUT_MS - 1);
      expect(result).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(result).toEqual({ ok: false, label: 'network_error' });
    } finally {
      vi.useRealTimers();
    }
  });
});
