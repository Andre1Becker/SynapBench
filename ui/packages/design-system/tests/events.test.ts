import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  API_SCHEMA_VERSION,
  CURSOR_MALFORMED,
  CURSOR_UNSUPPORTED_VERSION,
  CURSOR_VERSION,
  EVENT_ENVELOPE_INVALID,
  EVENT_SCHEMA_UNSUPPORTED,
  EVENT_SCHEMA_VERSION,
  EVENT_TYPES,
  EVENT_TYPE_UNKNOWN,
  TASK_STATUSES,
  UI_CONTRACT_VERSION,
  WAIT_REASONS,
  groupActivity,
  groupAnnouncement,
  parseCursorShape,
  parseEventEnvelope,
  taskStatusPresentation,
  waitReasonLabel,
  type EventEnvelope,
  type EventType,
} from '../src/index';

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, '../../../..');
const coreLib = readFileSync(path.join(repoRoot, 'crates/impkeeper-core/src/lib.rs'), 'utf8');
const coreEvent = readFileSync(path.join(repoRoot, 'crates/impkeeper-core/src/event.rs'), 'utf8');
const coreTask = readFileSync(path.join(repoRoot, 'crates/impkeeper-core/src/task.rs'), 'utf8');

function rustConst(source: string, name: string): string {
  const match = new RegExp(`pub const ${name}: [a-z0-9]+ = (\\d+);`).exec(source);
  if (!match) {
    throw new Error(`missing Rust constant ${name}`);
  }
  return match[1]!;
}

function matchArms(source: string, marker: string): string[] {
  const start = source.indexOf(marker);
  if (start === -1) {
    throw new Error(`missing Rust block ${marker}`);
  }
  const end = source.indexOf('impl fmt::Display', start);
  const section = source.slice(start, end === -1 ? undefined : end);
  return [...section.matchAll(/Self::\w+ => "([a-z_]+)"/g)].map((match) => match[1]!);
}

describe('WP01 contract binding', () => {
  it('matches Rust schema and version constants', () => {
    expect(rustConst(coreLib, 'EVENT_SCHEMA_VERSION')).toBe(String(EVENT_SCHEMA_VERSION));
    expect(rustConst(coreLib, 'API_SCHEMA_VERSION')).toBe(String(API_SCHEMA_VERSION));
    expect(rustConst(coreLib, 'CURSOR_VERSION')).toBe(String(CURSOR_VERSION));
    expect(UI_CONTRACT_VERSION).toBe(46);
  });

  it('matches Rust EventType, TaskStatus and WaitReason lists exactly', () => {
    const eventArms = matchArms(coreEvent, 'impl EventType');
    expect([...EVENT_TYPES]).toEqual(eventArms);
    expect(eventArms.length).toBe(24);
    const statusArms = matchArms(coreTask, 'impl TaskStatus');
    expect([...TASK_STATUSES]).toEqual(statusArms);
    expect(statusArms.length).toBe(16);
    const waitArms = matchArms(coreTask, 'impl WaitReason');
    expect([...WAIT_REASONS]).toEqual(waitArms);
    expect(waitArms.length).toBe(7);
  });

  it('validates event envelopes and fails closed with fixed labels', () => {
    const valid = {
      seq: 1,
      project_id: 'project-a',
      task_id: 'task-1',
      type: 'task_status_changed',
      payload: { status: 'running' },
      state_version: 2,
      created_at: 1768000000,
      schema_version: 1,
      additive_field: 'allowed-within-major-version',
    };
    const parsed = parseEventEnvelope(valid);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.value.type).toBe('task_status_changed');
      expect(parsed.value.seq).toBe(1);
    }
    expect(parseEventEnvelope({ ...valid, seq: -1 })).toEqual({
      ok: false,
      label: EVENT_ENVELOPE_INVALID,
    });
    expect(parseEventEnvelope({ ...valid, payload: [] })).toEqual({
      ok: false,
      label: EVENT_ENVELOPE_INVALID,
    });
    expect(parseEventEnvelope({ ...valid, project_id: '' })).toEqual({
      ok: false,
      label: EVENT_ENVELOPE_INVALID,
    });
    expect(parseEventEnvelope({ ...valid, schema_version: 2 })).toEqual({
      ok: false,
      label: EVENT_SCHEMA_UNSUPPORTED,
    });
    expect(parseEventEnvelope({ ...valid, type: 'future_event' })).toEqual({
      ok: false,
      label: EVENT_TYPE_UNKNOWN,
    });
    expect(parseEventEnvelope('not-an-object')).toEqual({
      ok: false,
      label: EVENT_ENVELOPE_INVALID,
    });
  });

  it('validates cursor string shape and rejects unsupported versions', () => {
    const shape = parseCursorShape('v1.7b2276223a317d.00ff');
    expect(shape.ok).toBe(true);
    if (shape.ok) {
      expect(shape.value.version).toBe(1);
      expect(shape.value.payloadHex).toBe('7b2276223a317d');
      expect(shape.value.signatureHex).toBe('00ff');
    }
    expect(parseCursorShape('v2.00.00')).toEqual({
      ok: false,
      label: CURSOR_UNSUPPORTED_VERSION,
    });
    for (const bad of [
      'not-a-cursor',
      'v1.0.00',
      'v1.zz.00',
      'v1.00.0g',
      'v1.00.00.00',
      '1.00.00',
    ]) {
      expect(parseCursorShape(bad), bad).toEqual({ ok: false, label: CURSOR_MALFORMED });
    }
  });

  it('presents known statuses with icon and text and unknown values explicitly', () => {
    for (const status of TASK_STATUSES) {
      const presentation = taskStatusPresentation(status);
      expect(presentation.unknown).toBe(false);
      expect(presentation.icon.startsWith('ph-')).toBe(true);
      expect(presentation.label.length).toBeGreaterThan(0);
      expect(presentation.tone).not.toBe('');
    }
    const unknown = taskStatusPresentation('invented_status');
    expect(unknown.unknown).toBe(true);
    expect(unknown.label).toBe('Unknown status');
    expect(unknown.status).toBeNull();
    expect(waitReasonLabel('approval')).toBe('Approval');
    expect(waitReasonLabel('invented_reason')).toBeNull();
  });
});

function makeEvent(
  seq: number,
  taskId: string,
  type: EventType,
  payload: Record<string, unknown> = {},
): EventEnvelope {
  return {
    seq,
    project_id: 'project-a',
    task_id: taskId,
    type,
    payload,
    state_version: seq,
    created_at: 1768000000 + seq,
    schema_version: EVENT_SCHEMA_VERSION,
  };
}

describe('grouped activity', () => {
  it('groups events per task in deterministic sequence order', () => {
    const events = [
      makeEvent(4, 'task-b', 'task_status_changed', { status: 'completed' }),
      makeEvent(1, 'task-a', 'task_created'),
      makeEvent(3, 'task-a', 'task_status_changed', { status: 'running' }),
      makeEvent(2, 'task-b', 'task_created'),
    ];
    const groups = groupActivity(events);
    expect(groups.map((group) => group.taskId)).toEqual(['task-a', 'task-b']);
    expect(groups[0]!.items.map((item) => item.seq)).toEqual([1, 3]);
    expect(groups[1]!.items.map((item) => item.seq)).toEqual([2, 4]);
    expect(groupActivity([...events].reverse())).toEqual(groups);
  });

  it('renders only whitelisted fields and never hidden reasoning payload text', () => {
    const secret = 'hidden-reasoning-marker-must-not-render';
    const events = [
      makeEvent(1, 'task-a', 'task_status_changed', {
        status: 'running',
        reasoning: secret,
        reasoning_content: secret,
        hidden_reasoning: secret,
        content: secret,
        summary: `${secret} free text`,
      }),
      makeEvent(2, 'task-a', 'checkpoint_saved', { reasoning: secret, content: secret }),
    ];
    const groups = groupActivity(events);
    const serialized = JSON.stringify(groups);
    expect(serialized).not.toContain(secret);
    expect(groups[0]!.items[0]!.detail).toBe('Status: Running');
    expect(groups[0]!.items[1]!.detail).toBeNull();
    const announcement = groupAnnouncement(groups);
    expect(announcement).toBe(
      'Activity updated: 2 recorded events in 1 tasks. Latest: Checkpoint saved.',
    );
    expect(groupAnnouncement([])).toBe('No recorded activity.');
  });

  it('shows unknown status and wait reason explicitly and never invents values', () => {
    const events = [
      makeEvent(1, 'task-a', 'task_status_changed', {
        status: 'future_status',
        wait_reason: 'future_reason',
      }),
      makeEvent(2, 'task-a', 'task_status_changed', { status: 'waiting', wait_reason: 'approval' }),
      makeEvent(3, 'task-a', 'task_status_changed', { status: 'waiting' }),
      makeEvent(4, 'task-a', 'task_status_changed', {
        status: 'waiting',
        wait_reason: 'future_reason',
      }),
    ];
    const items = groupActivity(events)[0]!.items;
    expect(items[0]!.detail).toBe('Status: Unknown status');
    expect(items[1]!.detail).toBe('Status: Waiting for approval');
    expect(items[2]!.detail).toBe('Status: Waiting for unknown reason');
    expect(items[3]!.detail).toBe('Status: Waiting for unknown reason');
  });

  it('announces the event with the greatest sequence across interleaved tasks', () => {
    const groups = groupActivity([
      makeEvent(1, 'task-a', 'task_created'),
      makeEvent(2, 'task-b', 'task_created'),
      makeEvent(3, 'task-a', 'checkpoint_saved'),
      makeEvent(4, 'task-b', 'effect_confirmed'),
    ]);
    expect(groupAnnouncement(groups)).toBe(
      'Activity updated: 4 recorded events in 2 tasks. Latest: Effect confirmed.',
    );
  });
});
