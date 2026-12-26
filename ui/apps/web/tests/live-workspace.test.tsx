import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import {
  defaultLayoutState,
  LAYOUT_STORAGE_KEY,
  LiveWorkspace,
  PANEL_BOUNDS,
  parseLayoutState,
  serializeLayoutState,
} from '@impkeeper/design-system';

const here = path.dirname(fileURLToPath(import.meta.url));
const golden = JSON.parse(
  readFileSync(
    path.resolve(here, '../../../packages/design-system/tests/fixtures/live-api-rust-golden.json'),
    'utf8',
  ),
) as {
  project_id: string;
  task_id: string;
  task_list: unknown;
  event_stream: { body: string };
  write: Record<string, { status: number; body: unknown }>;
};

const ENROLL_TOKEN = 'enrollment-token-0123456789';
const CSRF = 'csrf-2-abcdef0123456789';
const HIDDEN = 'hidden-reasoning-marker-must-not-render';

afterEach(() => {
  cleanup();
  localStorage.clear();
});

type Call = { url: string; init: RequestInit };

function jsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body),
  };
}

function streamResponse(chunks: string[], hang = false) {
  let index = 0;
  return {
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
            if (index < chunks.length) {
              const value = new TextEncoder().encode(chunks[index]!);
              index += 1;
              return Promise.resolve({ done: false, value });
            }
            if (hang) {
              return new Promise(() => {});
            }
            return Promise.resolve({ done: true, value: undefined });
          },
        };
      },
    },
  };
}

function withHiddenPayload(block: string): string {
  return block
    .split('\n')
    .map((line) => {
      if (!line.startsWith('data: ')) {
        return line;
      }
      const parsed = JSON.parse(line.slice('data: '.length)) as {
        event: { payload: Record<string, unknown> };
      };
      parsed.event.payload.reasoning = HIDDEN;
      parsed.event.payload.hidden_reasoning = HIDDEN;
      parsed.event.payload.content = HIDDEN;
      parsed.event.payload.summary = `${HIDDEN} free text`;
      return `data: ${JSON.stringify(parsed)}`;
    })
    .join('\n');
}

function goldenFrameBlocks(): { first: string; second: string; third: string } {
  const body = golden.event_stream.body;
  const split = body.indexOf('\n\n') + 2;
  const first = body.slice(0, split);
  const second = body.slice(split);
  const payload = JSON.parse(
    second
      .split('\n')
      .find((line) => line.startsWith('data: '))!
      .slice('data: '.length),
  ) as { contract_version: number; cursor: string; event: Record<string, unknown> };
  const thirdEvent = { ...payload.event, seq: 3, state_version: 3 };
  const third = `id: 3\nevent: task_event\ndata: ${JSON.stringify({
    contract_version: 18,
    cursor: 'v1.synthetic-cursor-frame-3',
    event: thirdEvent,
  })}\n\n`;
  return { first, second, third };
}

async function settle(rounds = 30): Promise<void> {
  for (let index = 0; index < rounds; index += 1) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

function connectForm(project = golden.project_id) {
  fireEvent.change(screen.getByTestId('live-project-input'), { target: { value: project } });
  fireEvent.change(screen.getByTestId('live-token-input'), { target: { value: ENROLL_TOKEN } });
  fireEvent.change(screen.getByTestId('live-device-input'), { target: { value: 'laptop' } });
  fireEvent.click(screen.getByTestId('live-connect'));
}

function memoryStorage() {
  const map = new Map<string, string>();
  return {
    map,
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => {
      map.set(key, value);
    },
    removeItem: (key: string) => {
      map.delete(key);
    },
  };
}

function apiHarness(
  streamFactory: (call: Call, streamCalls: number) => unknown,
  resultFactory?: (seq: number) => unknown,
) {
  const calls: Call[] = [];
  let streamCalls = 0;
  const fetchImpl = (async (url: string, init: RequestInit = {}) => {
    const call = { url, init };
    calls.push(call);
    if (url.endsWith('/api/v1/auth/enroll')) {
      return jsonResponse(200, {
        session_id: 'session-2',
        cookie_value: 'tok-2',
        csrf_token: CSRF,
      });
    }
    if (url.includes('/events')) {
      streamCalls += 1;
      return streamFactory(call, streamCalls);
    }
    const tasks = url.match(/\/projects\/([^/]+)\/tasks$/);
    if (tasks) {
      return jsonResponse(200, {
        ...(golden.task_list as Record<string, unknown>),
        project_id: tasks[1]!,
      });
    }
    const result = url.match(/\/results\/(\d+)$/);
    if (result && resultFactory) {
      return resultFactory(Number(result[1]));
    }
    return jsonResponse(404, { error: 'not_found' });
  }) as unknown as typeof fetch;
  return { calls, fetchImpl };
}

describe('live product API workspace', () => {
  it('places connection and tasks left, stream and submission centre, inspector right', async () => {
    const { fetchImpl } = apiHarness(() => streamResponse([], true));
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const pane = (name: string) =>
      screen.getByRole(name === 'Inspector' ? 'complementary' : 'group', { name });
    const inPane = (name: string, region: string) =>
      pane(name).contains(screen.getByRole('region', { name: region }));
    for (const region of ['Connection', 'Live task list']) {
      expect(inPane('Connection and tasks', region)).toBe(true);
    }
    for (const region of ['Live task stream', 'Owner task submission']) {
      expect(inPane('Task workspace', region)).toBe(true);
    }
    for (const region of [
      'Task controls',
      'Steering',
      'Approval inbox',
      'Route scope',
      'Extensions',
      'Emergency stop',
    ]) {
      expect(inPane('Inspector', region)).toBe(true);
    }
  });

  it('marks the emergency-stop indicator unconfirmed after a failed write until the next read', async () => {
    let loadStatus = 200;
    let activate = () => jsonResponse(503, { error: 'source_unavailable' });
    const base = apiHarness(() => streamResponse([], true));
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/emergency-stop/release')) {
        throw new TypeError('network lost');
      }
      if (url.endsWith('/api/v1/emergency-stop')) {
        if (init.method === 'POST') {
          return activate();
        }
        return loadStatus === 200
          ? jsonResponse(200, golden.write.emergency_stop_get!.body)
          : jsonResponse(loadStatus, { error: 'source_unavailable' });
      }
      return base.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const indicator = () => screen.getByTestId('live-goto-emergency').textContent;
    const click = async (testId: string) => {
      fireEvent.click(screen.getByTestId(testId));
      await settle();
    };
    expect(indicator()).toBe('Emergency stop: not loaded');
    await click('live-emergency-load');
    expect(indicator()).toBe('Emergency stop: active (last read)');

    await click('live-emergency-review-release');
    await click('live-emergency-release-confirm');
    expect(indicator()).toBe('Emergency stop: unconfirmed');
    // Display only: the section and its controls still follow the last read.
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');
    expect(
      (screen.getByTestId('live-emergency-review-release') as HTMLButtonElement).disabled,
    ).toBe(false);

    loadStatus = 503;
    await click('live-emergency-load');
    expect(indicator()).toBe('Emergency stop: unconfirmed');
    loadStatus = 200;
    await click('live-emergency-load');
    expect(indicator()).toBe('Emergency stop: active (last read)');

    await click('live-emergency-activate');
    await click('live-emergency-activate-confirm');
    expect(indicator()).toBe('Emergency stop: unconfirmed');
    activate = () => jsonResponse(200, golden.write.emergency_stop_activate!.body);
    await click('live-emergency-activate');
    await click('live-emergency-activate-confirm');
    expect(indicator()).toBe('Emergency stop: active (last read)');
  });

  it('announces an inspector outcome that arrives while the inspector is collapsed', async () => {
    let resolveLoad: (value: unknown) => void = () => {};
    const base = apiHarness(() => streamResponse([], true));
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/emergency-stop')) {
        return new Promise((resolve) => {
          resolveLoad = resolve;
        });
      }
      return base.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const announcer = screen.getByTestId('live-inspector-announcer');
    expect(announcer.getAttribute('role')).toBe('status');
    expect(announcer.closest('[hidden]')).toBeNull();
    const toggle = screen.getByRole('button', { name: 'Toggle inspector panel' });

    fireEvent.click(screen.getByTestId('live-emergency-load'));
    fireEvent.click(toggle);
    expect(announcer.textContent).toBe('');
    await act(async () => {
      resolveLoad(jsonResponse(503, { error: 'source_unavailable' }));
    });
    await settle();
    expect(announcer.textContent).toBe(screen.getByTestId('live-emergency-error').textContent);
    expect(announcer.textContent).not.toBe('');

    // Reopening hands the message back to the pane; collapsing does not repeat it.
    fireEvent.click(toggle);
    expect(announcer.textContent).toBe('');
    fireEvent.click(toggle);
    expect(announcer.textContent).toBe('');
  });

  it('connects with the one-time token in a header only and labels the live source', async () => {
    const storage = memoryStorage();
    const { calls, fetchImpl } = apiHarness(() => streamResponse([], true));
    const { container } = render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.getByTestId('live-tag').textContent).toContain('Live product API');
    expect(container.textContent).not.toContain('Local simulation');
    expect(calls.filter((call) => !call.url.endsWith('/auth/session'))).toHaveLength(0);

    connectForm();
    await settle();
    const enroll = calls.find((call) => call.url.endsWith('/api/v1/auth/enroll'))!;
    expect(enroll.init.method).toBe('POST');
    expect(enroll.init.credentials).toBe('same-origin');
    expect((enroll.init.headers as Record<string, string>)['X-Enrollment-Token']).toBe(
      ENROLL_TOKEN,
    );
    expect(enroll.url).not.toContain(ENROLL_TOKEN);
    expect(calls.some((call) => call.url === `/api/v1/projects/${golden.project_id}/tasks`)).toBe(
      true,
    );
    expect(JSON.stringify(storage.map)).not.toContain(ENROLL_TOKEN);
    expect(JSON.stringify(storage.map)).not.toContain(CSRF);
    expect(container.textContent).not.toContain(ENROLL_TOKEN);
    expect(container.textContent).not.toContain(CSRF);
    const streamCall = calls.find((call) => call.url.includes('/events'))!;
    expect(streamCall.url).toBe(
      `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events`,
    );
    expect(streamCall.init.credentials).toBe('same-origin');
    expect((streamCall.init.headers as Record<string, string>)['X-CSRF-Token']).toBe(CSRF);
  });

  it('renders the task list and streams ordered events without payload free text', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    const { calls, fetchImpl } = apiHarness(() =>
      streamResponse([withHiddenPayload(blocks.first), withHiddenPayload(blocks.second)], true),
    );
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-task-list').textContent).toContain('task-alpha');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Running');
    expect(screen.getByTestId('live-task-task-beta').textContent).toContain('Queued');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Step 1');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Auto resume');
    expect(screen.getByTestId('live-stream-phase').getAttribute('data-phase')).toBe('live');
    expect(screen.getByTestId('live-event-1').textContent).toContain('Task created');
    expect(screen.getByTestId('live-event-2').textContent).toContain('Status: Running');
    expect(screen.getByTestId('live-stream-count').textContent).toContain('2 recorded events');
    expect(screen.getByTestId('live-draft-note').textContent).toContain('never sent');
    expect(document.body.textContent).not.toContain(HIDDEN);
    expect(document.body.innerHTML).not.toContain(HIDDEN);
    const authorityButtons = screen
      .getAllByRole('button')
      .filter((button) =>
        /^(approve|deny|pause|stop|cancel|steer|resume)/i.test(button.textContent ?? ''),
      );
    // The only authority-shaped controls are the fixed live task controls
    // for the selected task; no approve, deny, pause or invalidated-step
    // selection control exists (steering is behind review and confirmation).
    expect(
      authorityButtons.map((button) => [button.getAttribute('data-testid'), button.textContent]),
    ).toEqual([
      ['live-control-pause', 'Pause task'],
      ['live-control-stop', 'Stop task'],
      ['live-control-cancel', 'Cancel task'],
      ['live-control-resume', 'Resume task'],
    ]);
    for (const call of calls) {
      const pathname = call.url.split('?')[0]!;
      expect(
        pathname === '/api/v1/auth/session' ||
          pathname === '/api/v1/auth/enroll' ||
          pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
          pathname === `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events`,
        call.url,
      ).toBe(true);
    }
    expect(calls.some((call) => call.url.endsWith('/api/v1/auth/enroll'))).toBe(true);
  });

  it('reconnects with the last cursor and replays without duplicates', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    const { calls, fetchImpl } = apiHarness((_call, streamCalls) => {
      if (streamCalls === 1) {
        return streamResponse([blocks.first]);
      }
      return streamResponse([blocks.second, blocks.third], true);
    });
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle(60);
    const streamCalls = calls.filter((call) => call.url.includes('/events'));
    expect(streamCalls.length).toBeGreaterThanOrEqual(2);
    expect(streamCalls[0]!.url).not.toContain('cursor=');
    expect(streamCalls[1]!.url).toContain('cursor=');
    expect(screen.getByTestId('live-event-1').textContent).toContain('Task created');
    expect(screen.getByTestId('live-event-2').textContent).toContain('Status: Running');
    expect(screen.getByTestId('live-event-3')).toBeTruthy();
    expect(screen.getAllByTestId(/^live-event-\d+$/)).toHaveLength(3);
  });

  it('shows an explicit resync state and never skips events', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    const { fetchImpl } = apiHarness((_call, streamCalls) => {
      if (streamCalls === 1) {
        return streamResponse([blocks.first]);
      }
      return jsonResponse(409, { error: 'resync_required', min_seq: 5 });
    });
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle(60);
    expect(screen.getByTestId('live-resync').textContent).toContain('sequence 5');
    expect(screen.getByTestId('live-stream-phase').getAttribute('data-phase')).toBe('resync');
    expect(screen.getAllByTestId(/^live-event-\d+$/)).toHaveLength(1);
  });

  it('keeps composer drafts per task across remounts and reports malformed storage', async () => {
    const storage = memoryStorage();
    const { fetchImpl } = apiHarness(() => streamResponse([], true));
    const first = render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const textarea = screen.getByTestId('live-draft') as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: 'draft: investigate failing test' } });
    expect(storage.map.get('impkeeper.live.draft.v1.golden-project.task-alpha')).toBe(
      JSON.stringify({ version: 1, text: 'draft: investigate failing test' }),
    );
    first.unmount();
    cleanup();

    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect((screen.getByTestId('live-draft') as HTMLTextAreaElement).value).toBe(
      'draft: investigate failing test',
    );
    cleanup();

    const malformed = memoryStorage();
    malformed.setItem('impkeeper.live.draft.v1.golden-project.task-alpha', '{broken');
    render(
      <LiveWorkspace
        storage={malformed}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-draft-error').textContent).toContain('interface_live_draft');
    expect((screen.getByTestId('live-draft') as HTMLTextAreaElement).value).toBe('');
  });

  it('keeps the goal draft per project across remounts and reports malformed goal storage', async () => {
    const storage = memoryStorage();
    const { fetchImpl } = apiHarness(() => streamResponse([], true));
    const first = render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const goalInput = screen.getByTestId('live-goal-input') as HTMLInputElement;
    fireEvent.change(goalInput, { target: { value: 'inspect the failing report' } });
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'inspect the failing report' }),
    );
    first.unmount();
    cleanup();

    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle(60);
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe(
      'inspect the failing report',
    );
    cleanup();

    const malformed = memoryStorage();
    malformed.setItem('impkeeper.live.goal.v1.golden-project', '{broken');
    render(
      <LiveWorkspace
        storage={malformed}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-goal-draft-error').textContent).toContain(
      'interface_live_goal_draft',
    );
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe('');
  });

  it('reports enrollment and task-list refusals and resets on disconnect', async () => {
    const storage = memoryStorage();
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(401, { error: 'invalid or already used enrollment token' });
      }
      return jsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace storage={storage} fetchImpl={fetchImpl} initialProject={golden.project_id} />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-error').textContent).toContain(
      'Enrollment token not accepted (wrong or already used)',
    );
    expect(screen.queryByTestId('live-task-list')).toBeNull();

    cleanup();

    const denied = (async (url: string) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      return jsonResponse(403, { error: 'project not allowed' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace storage={storage} fetchImpl={denied} initialProject={golden.project_id} />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-error').textContent).toContain('Project not allowed');
    expect(screen.queryByTestId('live-task-list')).toBeNull();
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'inspect the failing report' }),
    );
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.getByTestId('live-connect-form')).toBeTruthy();
    expect((screen.queryByTestId('live-goal-input') as HTMLInputElement | null) ?? null).toBeNull();
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: '' }),
    );
  });

  it('refuses a cross-origin API base without making requests', () => {
    const fetchImpl = (async () => {
      throw new Error('must not be called');
    }) as unknown as typeof fetch;
    render(<LiveWorkspace apiBase="https://evil.example" fetchImpl={fetchImpl} />);
    expect(screen.getByTestId('live-error').textContent).toContain('interface_live_api_base');
  });

  it('submits a task only after review and confirmation without any password', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    const submitResponses = [jsonResponse(201, golden.write.submit_created!.body)];
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        if (init.method === 'POST') {
          return submitResponses.shift()!;
        }
        return jsonResponse(200, golden.task_list);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const postsBefore = calls.filter((call) => call.init.method === 'POST').length;
    expect(postsBefore).toBe(1);

    expect(document.querySelector('input[type="password"]')).toBeNull();

    // Review opens the confirmation; nothing is submitted until confirmed.
    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-gamma' },
    });
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.getByTestId('live-submit-confirm-panel').textContent).toContain('task-gamma');
    expect(screen.getByTestId('live-submit-confirm-panel').textContent).toContain(
      golden.project_id,
    );
    expect(screen.getByTestId('live-submit-confirm-panel').textContent).toContain(
      'inspect the failing report',
    );
    expect(calls.filter((call) => call.init.method === 'POST')).toHaveLength(1);
    fireEvent.click(screen.getByTestId('live-submit-close'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(calls.filter((call) => call.init.method === 'POST')).toHaveLength(1);

    // Invalid task id is refused client-side without a request.
    fireEvent.change(screen.getByTestId('live-task-id-input'), { target: { value: 'bad id' } });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-write-error').textContent).toContain('Enter a task id');
    expect(calls.filter((call) => call.init.method === 'POST')).toHaveLength(1);

    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-gamma' },
    });
    // Empty, over-long and control-character goals are refused client-side
    // without a request.
    fireEvent.change(screen.getByTestId('live-goal-input'), { target: { value: '' } });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-write-error').textContent).toContain('Enter a goal');
    fireEvent.change(screen.getByTestId('live-goal-input'), { target: { value: '   ' } });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-write-error').textContent).toContain('Enter a goal');
    fireEvent.change(screen.getByTestId('live-goal-input'), { target: { value: '\u00a0' } });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-write-error').textContent).toContain('Enter a goal');
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'x'.repeat(513) },
    });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-write-error').textContent).toContain(
      'Goal must be 1-512 characters',
    );
    for (const controlGoal of [
      'tab\tgoal',
      'del\u007fgoal',
      'c1\u0085goal',
      'line\u2028separator',
      'paragraph\u2029separator',
    ]) {
      fireEvent.change(screen.getByTestId('live-goal-input'), {
        target: { value: controlGoal },
      });
      fireEvent.click(screen.getByTestId('live-submit-review'));
      expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
      expect(screen.getByTestId('live-write-error').textContent).toContain(
        'Goal must not contain control characters',
      );
    }
    expect(calls.filter((call) => call.init.method === 'POST')).toHaveLength(1);
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'inspect the failing report' }),
    );
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle();
    const submitCalls = calls.filter(
      (call) =>
        call.url.endsWith(`/projects/${golden.project_id}/tasks`) && call.init.method === 'POST',
    );
    expect(submitCalls).toHaveLength(1);
    expect(submitCalls[0]!.init.credentials).toBe('same-origin');
    expect((submitCalls[0]!.init.headers as Record<string, string>)['X-CSRF-Token']).toBe(CSRF);
    expect(JSON.parse(String(submitCalls[0]!.init.body))).toEqual({
      task_id: 'task-gamma',
      goal: 'inspect the failing report',
    });
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-task-task-gamma').textContent).toContain('Queued');
    expect(screen.getByTestId('live-task-task-gamma').getAttribute('aria-pressed')).toBe('true');
    expect((screen.getByTestId('live-task-id-input') as HTMLInputElement).value).toBe('');
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe('');
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: '' }),
    );
    expect(screen.getByTestId('live-write-status').textContent).toContain(
      'Task task-gamma submitted (queued).',
    );
    expect(
      screen.getAllByTestId(/^live-task-task-/).map((node) => node.getAttribute('data-testid')),
    ).toEqual(['live-task-task-alpha', 'live-task-task-beta', 'live-task-task-gamma']);

    // Disconnect clears the fresh reauthentication state.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
  });

  it('surfaces failed goal draft clearing on confirm and disconnect', async () => {
    const base = memoryStorage();
    const storage = {
      map: base.map,
      getItem: base.getItem,
      setItem: (key: string, value: string) => {
        if (
          key === 'impkeeper.live.goal.v1.golden-project' &&
          value === JSON.stringify({ version: 1, goal: '' })
        ) {
          throw new Error('quota exceeded');
        }
        base.setItem(key, value);
      },
    };
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        if (init.method === 'POST') {
          return jsonResponse(201, golden.write.submit_created!.body);
        }
        return jsonResponse(200, golden.task_list);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    await settle();
    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-gamma' },
    });
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'inspect the failing report' }),
    );
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle();
    expect(screen.getByTestId('live-goal-draft-error').textContent).toContain(
      'interface_live_goal_draft',
    );
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe('');
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'inspect the failing report' }),
    );

    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'second goal' },
    });
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.getByTestId('live-connect-form')).toBeTruthy();
    expect(screen.getByTestId('live-error').textContent).toContain('interface_live_goal_draft');
    expect(storage.map.get('impkeeper.live.goal.v1.golden-project')).toBe(
      JSON.stringify({ version: 1, goal: 'second goal' }),
    );
  });

  it('keeps refusals visible without losing input, never retries', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let submitResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(409, { error: 'emergency_stop_active' });
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        if (init.method === 'POST') {
          return submitResponse();
        }
        return jsonResponse(200, golden.task_list);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    await settle();

    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-gamma' },
    });
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle(60);
    expect(screen.getByTestId('live-write-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect((screen.getByTestId('live-task-id-input') as HTMLInputElement).value).toBe('task-gamma');
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe(
      'inspect the failing report',
    );
    expect(screen.queryByTestId('live-submit-confirm-panel')).toBeNull();
    expect(
      calls.filter(
        (call) =>
          call.url.endsWith(`/projects/${golden.project_id}/tasks`) && call.init.method === 'POST',
      ),
    ).toHaveLength(1);
    expect(screen.queryByTestId('live-task-task-gamma')).toBeNull();

    // Duplicate task id keeps the refusal label and the existing list.
    await settle();
    submitResponse = () => jsonResponse(409, golden.write.submit_duplicate!.body);
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle(60);
    expect(screen.getByTestId('live-write-error').textContent).toContain('Task already exists');
    expect(screen.queryByTestId('live-task-task-gamma')).toBeNull();
    expect(
      screen.getAllByTestId(/^live-task-task-/).map((node) => node.getAttribute('data-testid')),
    ).toEqual(['live-task-task-alpha', 'live-task-task-beta']);
    expect(
      calls.filter(
        (call) =>
          call.url.endsWith(`/projects/${golden.project_id}/tasks`) && call.init.method === 'POST',
      ),
    ).toHaveLength(2);

    // Invalid body keeps the fixed request-body label.
    submitResponse = () => jsonResponse(400, golden.write.submit_invalid_body!.body);
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle(60);
    expect(screen.getByTestId('live-write-error').textContent).toContain('Request body rejected');
    expect(
      calls.filter(
        (call) =>
          call.url.endsWith(`/projects/${golden.project_id}/tasks`) && call.init.method === 'POST',
      ),
    ).toHaveLength(3);
  });

  it('keeps the 256-entry list window authoritative for a submitted task beyond the cap', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    const task = (taskId: string) => ({
      task_id: taskId,
      status: 'queued',
      step: 0,
      version: 1,
      attempt: 1,
      wait_reason: null,
      resume_policy: 'auto',
      next_eligible_at: null,
      updated_at: 1767225600,
    });
    const fullList = {
      contract_version: 18,
      project_id: golden.project_id,
      truncated: false,
      tasks: Array.from({ length: 256 }, (_, index) =>
        task(`task-${String(index).padStart(3, '0')}`),
      ),
    };
    const created = { contract_version: 18, task: task('task-zzz') };
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        if (init.method === 'POST') {
          return jsonResponse(201, created);
        }
        return jsonResponse(200, fullList);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    await settle();
    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-zzz' },
    });
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle();
    expect(screen.queryByTestId('live-task-task-zzz')).toBeNull();
    expect(screen.getAllByTestId(/^live-task-task-/)).toHaveLength(256);
    expect(screen.getByTestId('live-task-task-000').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('live-write-status').textContent).toContain(
      'beyond the 256-entry list window',
    );
    expect(screen.getByTestId('live-task-list-truncated').textContent).toContain('capped at 256');
    expect(calls.some((call) => call.url.includes('/tasks/task-zzz/events'))).toBe(false);
  });

  it('ignores stale write responses after disconnect and reconnect', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let enrollCount = 0;
    let holdSubmit = false;
    let submitPending: ((response: unknown) => void) | null = null;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        if (init.method === 'POST') {
          if (holdSubmit) {
            return await new Promise<unknown>((resolve) => {
              submitPending = resolve;
            });
          }
          return jsonResponse(201, golden.write.submit_created!.body);
        }
        return jsonResponse(200, golden.task_list);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();

    // A stale submission from the previous connection neither replaces the
    // new list nor selects a task in it.
    await settle();
    fireEvent.change(screen.getByTestId('live-task-id-input'), {
      target: { value: 'task-gamma' },
    });
    fireEvent.change(screen.getByTestId('live-goal-input'), {
      target: { value: 'inspect the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-submit-review'));
    holdSubmit = true;
    fireEvent.click(screen.getByTestId('live-submit-confirm'));
    await settle();
    fireEvent.click(screen.getByTestId('live-disconnect'));
    holdSubmit = false;
    connectForm();
    await settle();
    submitPending!(jsonResponse(201, golden.write.submit_created!.body));
    await settle();
    expect(screen.queryByTestId('live-task-task-gamma')).toBeNull();
    expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed')).toBe('true');
    expect(screen.queryByTestId('live-write-status')).toBeNull();
    expect(calls.some((call) => call.url.includes('/tasks/task-gamma/events'))).toBe(false);
  });

  it('pauses at the last saved checkpoint after confirmation and only offers pause when allowed', async () => {
    const bodies: unknown[] = [];
    let taskList = golden.task_list as { tasks: Array<Record<string, unknown>> };
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, { session_id: 's', cookie_value: 'c', csrf_token: CSRF });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, taskList);
      }
      if (url.endsWith('/tasks/task-alpha/control')) {
        bodies.push(JSON.parse(String(init.body)));
        const paused = golden.write.control_pause!.body as { task: Record<string, unknown> };
        return jsonResponse(200, {
          ...paused,
          task: { ...paused.task, task_id: 'task-alpha' },
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));
    fireEvent.click(screen.getByTestId('live-control-pause'));
    const text = screen.getByTestId('live-control-confirm-text').textContent;
    expect(text).toContain('keeps its last saved checkpoint');
    expect(text).toContain('later unsaved work is not captured');
    expect(text).toContain('in flight is cancelled');
    expect(text).toContain('repeated after resume, at extra cost');
    expect(document.activeElement).toBe(screen.getByTestId('live-control-confirm'));
    expect(bodies).toEqual([]);
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle(60);
    expect(bodies).toEqual([{ action: 'pause', expected_version: 2 }]);
    expect(screen.getByTestId('live-control-status').textContent).toBe(
      'Task task-alpha pause accepted (paused, version 3).',
    );
    expect(screen.queryByTestId('live-control-pause')).toBeNull();
    expect(document.activeElement?.textContent).toBe('Task controls');

    for (const status of ['draft', 'paused', 'stopped', 'blocked', 'completed', 'failed']) {
      taskList = {
        ...taskList,
        tasks: taskList.tasks.map((task) => ({ ...task, status })),
      };
      fireEvent.click(screen.getByTestId('live-reload-tasks'));
      await settle();
      expect(screen.queryByTestId('live-control-pause'), status).toBeNull();
      expect(screen.getByTestId('live-control-resume'), status).toBeTruthy();
    }
  });

  it('controls the selected task only after confirmation with the expected version', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let controlCalls = 0;
    let controlResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      });
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/control$/.test(url)) {
        controlCalls += 1;
        return controlResponse();
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.queryByTestId('live-task-controls')).toBeNull();
    connectForm();
    await settle();

    const controls = screen.getByRole('region', { name: 'Task controls' });
    expect(controls).toBeTruthy();
    expect(screen.getByTestId('live-control-stop').textContent).toBe('Stop task');
    expect(screen.getByTestId('live-control-cancel').textContent).toBe('Cancel task');
    expect(screen.getByTestId('live-control-resume').textContent).toBe('Resume task');
    expect(screen.getByTestId('live-control-pause').textContent).toBe('Pause task');
    // No control request on connect, selection or task-list reload.
    expect(controlCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    fireEvent.click(screen.getByTestId('live-reload-tasks'));
    await settle();
    expect(controlCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));

    // The confirmation gate names project, task id, action and version and
    // sends nothing until it is confirmed.
    fireEvent.click(screen.getByTestId('live-control-stop'));
    const confirmText = screen.getByTestId('live-control-confirm-text').textContent ?? '';
    expect(confirmText).toContain('Stop');
    expect(confirmText).toContain('task-alpha');
    expect(confirmText).toContain(golden.project_id);
    expect(confirmText).toContain('expected version 2');
    expect(screen.getByTestId('live-control-confirm').textContent).toBe('Confirm stop task');
    expect(controlCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-control-close'));
    expect(screen.queryByTestId('live-control-confirm-panel')).toBeNull();
    expect(controlCalls).toBe(0);

    // While the gate is open the action buttons stay enabled so another
    // action replaces the pending one, focus sits on the confirm button and
    // changing the selected task closes the gate without sending anything.
    fireEvent.click(screen.getByTestId('live-control-stop'));
    expect(document.activeElement).toBe(screen.getByTestId('live-control-confirm'));
    expect((screen.getByTestId('live-control-stop') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByTestId('live-control-resume'));
    expect(screen.getByTestId('live-control-confirm-text').textContent).toContain('Resume');
    expect(screen.getByTestId('live-control-confirm').textContent).toBe('Confirm resume task');
    expect(document.activeElement).toBe(screen.getByTestId('live-control-confirm'));
    expect(controlCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    expect(screen.queryByTestId('live-control-confirm-panel')).toBeNull();
    expect(controlCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));
    await settle();
    expect(controlCalls).toBe(0);

    fireEvent.click(screen.getByTestId('live-control-stop'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle(60);
    expect(controlCalls).toBe(1);
    const controlUrl = `/api/v1/projects/${golden.project_id}/tasks/task-alpha/control`;
    const first = calls.filter((call) => call.url.endsWith(controlUrl));
    expect(first).toHaveLength(1);
    expect(first[0]!.init.method).toBe('POST');
    expect(first[0]!.init.credentials).toBe('same-origin');
    expect(first[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': CSRF,
    });
    expect(JSON.parse(String(first[0]!.init.body))).toEqual({
      action: 'stop',
      expected_version: 2,
    });
    expect(String(first[0]!.init.body)).not.toContain('checkpoint');
    expect(screen.queryByTestId('live-control-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-control-status').textContent).toBe(
      'Task task-alpha stop accepted (stopped, version 3).',
    );
    const stoppedRow = screen.getByTestId('live-task-task-alpha');
    expect(stoppedRow.textContent).toContain('Stopped');
    expect(stoppedRow.textContent).toContain('Version 3');
    expect(stoppedRow.getAttribute('aria-pressed')).toBe('true');
    expect(stoppedRow.getAttribute('aria-current')).toBe('true');

    // The next gate takes the updated version from the merged summary.
    controlResponse = () =>
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.control_resume!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      });
    fireEvent.click(screen.getByTestId('live-control-resume'));
    expect(screen.getByTestId('live-control-confirm-text').textContent).toContain(
      'expected version 3',
    );
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle(60);
    expect(controlCalls).toBe(2);
    expect(
      JSON.parse(String(calls.filter((call) => call.url.endsWith(controlUrl))[1]!.init.body)),
    ).toEqual({
      action: 'resume',
      expected_version: 3,
    });
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Queued');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 4');
    expect(screen.getByTestId('live-control-status').textContent).toBe(
      'Task task-alpha resume accepted (queued, version 4).',
    );

    // Establish fresh reauthentication, then refuse with version_conflict:
    // selection, list and fresh state are kept.
    await settle();
    controlResponse = () => jsonResponse(409, golden.write.control_version_conflict!.body);
    fireEvent.click(screen.getByTestId('live-control-cancel'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle(60);
    expect(controlCalls).toBe(3);
    expect(screen.getByTestId('live-control-error').textContent).toContain(
      'Task changed; reload required',
    );
    expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 4');
    expect(
      screen.getAllByTestId(/^live-task-task-/).map((node) => node.getAttribute('data-testid')),
    ).toEqual(['live-task-task-alpha', 'live-task-task-beta']);

    // An active emergency stop is named as the cause.
    controlResponse = () => jsonResponse(409, { error: 'emergency_stop_active' });
    fireEvent.click(screen.getByTestId('live-control-cancel'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle(60);
    expect(controlCalls).toBe(4);
    expect(screen.getByTestId('live-control-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed')).toBe('true');

    for (const [key, label, expectedCalls] of [
      ['control_invalid_transition', 'Task status does not allow this action', 5],
      ['control_missing_checkpoint', 'No retained checkpoint for this task', 6],
      ['control_blocked', 'the emergency stop is active', 7],
      ['control_not_found', 'Not found', 8],
      ['control_invalid_body', 'Request body rejected', 9],
    ] as const) {
      const record = golden.write[key]!;
      controlResponse = () => jsonResponse(record.status, record.body);
      fireEvent.click(screen.getByTestId('live-control-stop'));
      fireEvent.click(screen.getByTestId('live-control-confirm'));
      await settle(60);
      expect(controlCalls, key).toBe(expectedCalls);
      expect(screen.getByTestId('live-control-error').textContent, key).toContain(label);
      expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed'), key).toBe(
        'true',
      );
    }
    expect(
      screen.getAllByTestId(/^live-task-task-/).map((node) => node.getAttribute('data-testid')),
    ).toEqual(['live-task-task-alpha', 'live-task-task-beta']);
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 4');

    // Disconnect hides the controls again.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.queryByTestId('live-task-controls')).toBeNull();
  });

  it('ignores stale control responses and refuses double activation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let enrollCount = 0;
    let holdControl = false;
    let controlPending: ((response: unknown) => void) | null = null;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/control$/.test(url)) {
        if (holdControl) {
          return await new Promise<unknown>((resolve) => {
            controlPending = resolve;
          });
        }
        return jsonResponse(200, {
          contract_version: 18,
          task: {
            ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
            task_id: 'task-alpha',
          },
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const controlUrl = `/api/v1/projects/${golden.project_id}/tasks/task-alpha/control`;

    // A stale control response from the previous connection is ignored.
    holdControl = true;
    fireEvent.click(screen.getByTestId('live-control-stop'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle();
    expect(calls.filter((call) => call.url.endsWith(controlUrl))).toHaveLength(1);
    fireEvent.click(screen.getByTestId('live-disconnect'));
    holdControl = false;
    connectForm();
    await settle();
    controlPending!(
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      }),
    );
    await settle();
    expect(screen.queryByTestId('live-control-status')).toBeNull();
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Running');
    expect(screen.getByTestId('live-task-task-beta').textContent).toContain('Queued');

    // Double activation of the confirm control sends one request.
    cleanup();
    let pendingCount = 0;
    let resolveDouble: ((response: unknown) => void) | null = null;
    const holdingFetch = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (/\/tasks\/[^/]+\/control$/.test(url)) {
        pendingCount += 1;
        return await new Promise<unknown>((resolve) => {
          resolveDouble = resolve;
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      return jsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={holdingFetch}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-control-stop'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle();
    expect(pendingCount).toBe(1);
    resolveDouble!(
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      }),
    );
    await settle();
    expect(pendingCount).toBe(1);
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Stopped');
  });

  it('keeps the control confirmation focusable while busy and resets busy on disconnect', async () => {
    const storage = memoryStorage();
    const pendingControls: Array<(response: unknown) => void> = [];
    let controlCalls = 0;
    let enrollCount = 0;
    const stopBody = {
      contract_version: 18,
      task: {
        ...(golden.write.control_stop!.body as { task: Record<string, unknown> }).task,
        task_id: 'task-alpha',
      },
    };
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/control$/.test(url)) {
        controlCalls += 1;
        return await new Promise<unknown>((resolve) => {
          pendingControls.push(resolve);
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();

    // While the control request is in flight the confirm and close buttons
    // stay focusable (aria-disabled with the guarded handlers) so focus never
    // drops to the body and double activation is refused by the guard.
    fireEvent.click(screen.getByTestId('live-control-stop'));
    const confirm = screen.getByTestId('live-control-confirm') as HTMLButtonElement;
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(confirm);
    await settle();
    expect(controlCalls).toBe(1);
    expect(confirm.disabled).toBe(false);
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(confirm);
    const close = screen.getByTestId('live-control-close') as HTMLButtonElement;
    expect(close.disabled).toBe(false);
    expect(close.getAttribute('aria-disabled')).toBe('true');
    fireEvent.click(confirm);
    fireEvent.click(close);
    await settle();
    expect(controlCalls).toBe(1);
    expect(screen.getByTestId('live-control-confirm-panel')).toBeTruthy();

    // Disconnect resets the in-flight busy state so the next connection's
    // controls are usable before the stale promise settles.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    expect((screen.getByTestId('live-control-stop') as HTMLButtonElement).disabled).toBe(false);

    // A newer request is in flight; the stale completion from the previous
    // connection is ignored and never clears the newer busy state.
    fireEvent.click(screen.getByTestId('live-control-stop'));
    fireEvent.click(screen.getByTestId('live-control-confirm'));
    await settle();
    expect(controlCalls).toBe(2);
    expect(screen.getByTestId('live-control-confirm').getAttribute('aria-disabled')).toBe('true');
    pendingControls[0]!(jsonResponse(200, stopBody));
    await settle();
    expect(screen.queryByTestId('live-control-status')).toBeNull();
    expect(screen.getByTestId('live-control-confirm-panel')).toBeTruthy();
    expect(screen.getByTestId('live-control-confirm').getAttribute('aria-disabled')).toBe('true');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Running');
    pendingControls[1]!(jsonResponse(200, stopBody));
    await settle();
    expect(screen.queryByTestId('live-control-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-control-status').textContent).toBe(
      'Task task-alpha stop accepted (stopped, version 3).',
    );
  });

  it('sends note-only steering only after confirmation with expected version and from step', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let steerCalls = 0;
    let steerResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      });
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/steer$/.test(url)) {
        steerCalls += 1;
        return steerResponse();
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.queryByTestId('live-steering')).toBeNull();
    connectForm();
    await settle();

    const steering = screen.getByRole('region', { name: 'Steering' });
    expect(steering).toBeTruthy();
    const noteInput = screen.getByTestId('live-steer-note-input') as HTMLInputElement;
    expect(noteInput.getAttribute('aria-describedby')).toBe('live-steer-note-hint');
    expect(screen.getByTestId('live-steer-note-hint').textContent).toContain('1-256');
    expect(screen.getByTestId('live-steer-review').textContent).toBe('Review steering');
    // No steering request on connect, selection or task-list reload.
    expect(steerCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    fireEvent.click(screen.getByTestId('live-reload-tasks'));
    await settle();
    expect(steerCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));

    // Empty, over-long and control-character notes and malformed invalidation
    // fields are refused client-side with fixed messages and no request.
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Enter a steering note, an invalidated step or an invalidated approval.',
    );
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'x'.repeat(257) },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Steering note must be 1-256 characters.',
    );
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    const invalidNoteInput = screen.getByTestId('live-steer-note-input');
    expect(invalidNoteInput.getAttribute('aria-invalid')).toBe('true');
    expect(invalidNoteInput.getAttribute('aria-describedby')).toBe(
      'live-steer-note-hint live-steer-note-error',
    );
    expect(screen.getByTestId('live-steer-error').id).toBe('live-steer-note-error');
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'bad\u007fnote' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Steering note must not contain control characters or unpaired surrogates.',
    );
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    expect(steerCalls).toBe(0);

    // The confirmation gate names project, task id, expected version, from
    // step and note and sends nothing until confirmed.
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'focus on the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    const validNoteInput = screen.getByTestId('live-steer-note-input');
    expect(validNoteInput.getAttribute('aria-invalid')).toBeNull();
    expect(validNoteInput.getAttribute('aria-describedby')).toBe('live-steer-note-hint');
    const confirmText = screen.getByTestId('live-steer-confirm-text').textContent ?? '';
    expect(confirmText).toContain('task-alpha');
    expect(confirmText).toContain(golden.project_id);
    expect(confirmText).toContain('expected version 2');
    expect(confirmText).toContain('from step 1');
    expect(confirmText).toContain('focus on the failing report');
    expect(screen.getByTestId('live-steer-confirm').textContent).toBe('Confirm steering');
    expect(screen.getByTestId('live-steer-close').textContent).toBe('Close confirmation');
    expect(document.activeElement).toBe(screen.getByTestId('live-steer-confirm'));
    expect(steerCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-steer-close'));
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    expect(steerCalls).toBe(0);
    expect(document.activeElement).toBe(screen.getByTestId('live-steer-review'));

    // Changing the selected task clears the open gate and the note without
    // sending anything.
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-confirm-panel')).toBeTruthy();
    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    expect(steerCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));
    await settle();
    expect((screen.getByTestId('live-steer-note-input') as HTMLInputElement).value).toBe('');
    expect(steerCalls).toBe(0);

    // Confirming sends one exact same-origin request, merges the returned
    // nine-key summary, keeps the task selected and clears the note.
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'focus on the failing report' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle(60);
    expect(steerCalls).toBe(1);
    const steerUrl = `/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`;
    const first = calls.filter((call) => call.url.endsWith(steerUrl));
    expect(first).toHaveLength(1);
    expect(first[0]!.init.method).toBe('POST');
    expect(first[0]!.init.credentials).toBe('same-origin');
    expect(first[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': CSRF,
    });
    expect(JSON.parse(String(first[0]!.init.body))).toEqual({
      expected_version: 2,
      from_step: 1,
      invalidated_steps: [],
      invalidated_approvals: [],
      note: 'focus on the failing report',
    });
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-steer-status').textContent).toBe(
      'Task task-alpha steered (queued, version 3).',
    );
    expect((screen.getByTestId('live-steer-note-input') as HTMLInputElement).value).toBe('');
    const steeredRow = screen.getByTestId('live-task-task-alpha');
    expect(steeredRow.textContent).toContain('Queued');
    expect(steeredRow.textContent).toContain('Version 3');
    expect(steeredRow.textContent).toContain('Step 0');
    expect(steeredRow.getAttribute('aria-pressed')).toBe('true');
    expect(steeredRow.getAttribute('aria-current')).toBe('true');

    // The next gate takes the updated version and step from the merged
    // summary; a version_conflict keeps selection, list and fresh state.
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'second steering note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-confirm-text').textContent).toContain(
      'expected version 3',
    );
    expect(screen.getByTestId('live-steer-confirm-text').textContent).toContain('from step 0');
    await settle();
    steerResponse = () => jsonResponse(409, golden.write.steer_version_conflict!.body);
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle(60);
    expect(steerCalls).toBe(2);
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Task changed; reload required',
    );
    expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 3');
    expect(
      screen.getAllByTestId(/^live-task-task-/).map((node) => node.getAttribute('data-testid')),
    ).toEqual(['live-task-task-alpha', 'live-task-task-beta']);

    // An active emergency stop is named as the cause.
    steerResponse = () => jsonResponse(409, { error: 'emergency_stop_active' });
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'third steering note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle(60);
    expect(steerCalls).toBe(3);
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed')).toBe('true');

    for (const [key, label, expectedCalls] of [
      ['steer_invalid_transition', 'Task status does not allow this action', 4],
      ['steer_not_found', 'Not found', 5],
      ['steer_invalid_body', 'Request body rejected', 6],
    ] as const) {
      const record = golden.write[key]!;
      steerResponse = () => jsonResponse(record.status, record.body);
      fireEvent.change(screen.getByTestId('live-steer-note-input'), {
        target: { value: 'refused steering note' },
      });
      fireEvent.click(screen.getByTestId('live-steer-review'));
      fireEvent.click(screen.getByTestId('live-steer-confirm'));
      await settle(60);
      expect(steerCalls, key).toBe(expectedCalls);
      expect(screen.getByTestId('live-steer-error').textContent, key).toContain(label);
      expect(screen.getByTestId('live-task-task-alpha').getAttribute('aria-pressed'), key).toBe(
        'true',
      );
    }
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 3');

    // Disconnect hides the steering section again.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.queryByTestId('live-steering')).toBeNull();
  });

  it('sends invalidation-only steering without a note key and validates invalidation fields', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let steerCalls = 0;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-steer-inv',
          cookie_value: 'tok-inv',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/steer$/.test(url)) {
        steerCalls += 1;
        return jsonResponse(200, {
          contract_version: 18,
          task: {
            ...(golden.write.steer_invalidated!.body as { task: Record<string, unknown> }).task,
            task_id: 'task-alpha',
          },
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));

    // Malformed invalidation fields are refused client-side without a request.
    fireEvent.change(screen.getByTestId('live-steer-steps-input'), { target: { value: '0' } });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Invalidated steps must be at least from step 1.',
    );
    const invalidSteps = screen.getByTestId('live-steer-steps-input');
    expect(invalidSteps.getAttribute('aria-invalid')).toBe('true');
    expect(invalidSteps.getAttribute('aria-describedby')).toBe(
      'live-steer-steps-hint live-steer-steps-error',
    );
    expect(screen.getByTestId('live-steer-error').id).toBe('live-steer-steps-error');
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    fireEvent.change(screen.getByTestId('live-steer-steps-input'), { target: { value: '1, 1' } });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Invalidated steps must not repeat a step.',
    );
    fireEvent.change(screen.getByTestId('live-steer-steps-input'), { target: { value: 'x' } });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Invalidated steps must be comma-separated whole step numbers between 1 and 1000000.',
    );
    fireEvent.change(screen.getByTestId('live-steer-steps-input'), { target: { value: '' } });
    fireEvent.change(screen.getByTestId('live-steer-approvals-input'), {
      target: { value: 'bad id' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-error').textContent).toContain(
      'Invalidated approvals must be comma-separated approval ids of 1-64 characters (letters, digits, _, -, ., :).',
    );
    const invalidApprovals = screen.getByTestId('live-steer-approvals-input');
    expect(invalidApprovals.getAttribute('aria-invalid')).toBe('true');
    expect(invalidApprovals.getAttribute('aria-describedby')).toBe(
      'live-steer-approvals-hint live-steer-approvals-error',
    );
    expect(screen.getByTestId('live-steer-error').id).toBe('live-steer-approvals-error');
    expect(steerCalls).toBe(0);

    // A 200-scalar-value astral note (400 UTF-16 units) is accepted; the bound
    // counts Unicode code points like the server and isLiveSteerNote.
    fireEvent.change(screen.getByTestId('live-steer-approvals-input'), { target: { value: '' } });
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: '😀'.repeat(200) },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    expect(screen.getByTestId('live-steer-confirm-panel')).toBeTruthy();
    expect(screen.queryByTestId('live-steer-error')).toBeNull();
    fireEvent.click(screen.getByTestId('live-steer-close'));
    fireEvent.change(screen.getByTestId('live-steer-note-input'), { target: { value: '' } });

    // The gate names the invalidation values and sends the exact body without a note key.
    fireEvent.change(screen.getByTestId('live-steer-approvals-input'), {
      target: { value: 'approval-1, approval:2' },
    });
    fireEvent.change(screen.getByTestId('live-steer-steps-input'), { target: { value: '1, 2' } });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    const gate = screen.getByTestId('live-steer-confirm-text').textContent ?? '';
    expect(gate).toContain('task-alpha');
    expect(gate).toContain(golden.project_id);
    expect(gate).toContain('invalidated steps 1, 2');
    expect(gate).toContain('invalidated approvals approval-1, approval:2');
    expect(gate).toContain('with the note none');
    expect(steerCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle(60);
    expect(steerCalls).toBe(1);
    const steer = calls.filter((call) =>
      call.url.endsWith(`/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`),
    );
    expect(steer).toHaveLength(1);
    const body = JSON.parse(String(steer[0]!.init.body)) as Record<string, unknown>;
    expect(body).toEqual({
      expected_version: 2,
      from_step: 1,
      invalidated_steps: [1, 2],
      invalidated_approvals: ['approval-1', 'approval:2'],
    });
    expect('note' in body).toBe(false);
    expect(steer[0]!.init.headers).toMatchObject({ 'X-CSRF-Token': CSRF });
    expect((screen.getByTestId('live-steer-steps-input') as HTMLInputElement).value).toBe('');
    expect((screen.getByTestId('live-steer-approvals-input') as HTMLInputElement).value).toBe('');
    expect((screen.getByTestId('live-steer-note-input') as HTMLInputElement).value).toBe('');
    expect(screen.getByTestId('live-steer-status').textContent).toContain(
      'Task task-alpha steered',
    );
  });

  it('ignores stale steering responses and refuses double activation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let enrollCount = 0;
    let holdSteer = false;
    let steerPending: ((response: unknown) => void) | null = null;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/steer$/.test(url)) {
        if (holdSteer) {
          return await new Promise<unknown>((resolve) => {
            steerPending = resolve;
          });
        }
        return jsonResponse(200, {
          contract_version: 18,
          task: {
            ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
            task_id: 'task-alpha',
          },
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const steerUrl = `/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`;

    // A stale steering response from the previous connection is ignored.
    holdSteer = true;
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'stale steering note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle();
    expect(calls.filter((call) => call.url.endsWith(steerUrl))).toHaveLength(1);
    fireEvent.click(screen.getByTestId('live-disconnect'));
    holdSteer = false;
    connectForm();
    await settle();
    steerPending!(
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      }),
    );
    await settle();
    expect(screen.queryByTestId('live-steer-status')).toBeNull();
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Running');
    expect(screen.getByTestId('live-task-task-beta').textContent).toContain('Queued');

    // Double activation of the confirm control sends one request.
    cleanup();
    let pendingCount = 0;
    let resolveDouble: ((response: unknown) => void) | null = null;
    const holdingFetch = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (/\/tasks\/[^/]+\/steer$/.test(url)) {
        pendingCount += 1;
        return await new Promise<unknown>((resolve) => {
          resolveDouble = resolve;
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      return jsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={holdingFetch}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'double activation note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle();
    expect(pendingCount).toBe(1);
    resolveDouble!(
      jsonResponse(200, {
        contract_version: 18,
        task: {
          ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
          task_id: 'task-alpha',
        },
      }),
    );
    await settle();
    expect(pendingCount).toBe(1);
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Queued');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Version 3');
  });

  it('keeps the steering confirmation focusable while busy and resets busy on disconnect', async () => {
    const storage = memoryStorage();
    const pendingSteers: Array<(response: unknown) => void> = [];
    let steerCalls = 0;
    let enrollCount = 0;
    const steeredBody = {
      contract_version: 18,
      task: {
        ...(golden.write.steer_success!.body as { task: Record<string, unknown> }).task,
        task_id: 'task-alpha',
      },
    };
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (/\/tasks\/[^/]+\/steer$/.test(url)) {
        steerCalls += 1;
        return await new Promise<unknown>((resolve) => {
          pendingSteers.push(resolve);
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();

    // While the steering request is in flight the confirm and close buttons
    // stay focusable (aria-disabled with the guarded handlers) so focus never
    // drops to the body and double activation is refused by the guard.
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'busy steering note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    const confirm = screen.getByTestId('live-steer-confirm') as HTMLButtonElement;
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(confirm);
    await settle();
    expect(steerCalls).toBe(1);
    expect(confirm.disabled).toBe(false);
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(confirm);
    const close = screen.getByTestId('live-steer-close') as HTMLButtonElement;
    expect(close.disabled).toBe(false);
    expect(close.getAttribute('aria-disabled')).toBe('true');
    fireEvent.click(confirm);
    fireEvent.click(close);
    await settle();
    expect(steerCalls).toBe(1);
    expect(screen.getByTestId('live-steer-confirm-panel')).toBeTruthy();

    // Disconnect resets the in-flight busy state so the next connection's
    // steering controls are usable before the stale promise settles.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    expect((screen.getByTestId('live-steer-review') as HTMLButtonElement).disabled).toBe(false);

    // A newer request is in flight; the stale completion from the previous
    // connection is ignored and never clears the newer busy state.
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'newer steering note' },
    });
    fireEvent.click(screen.getByTestId('live-steer-review'));
    fireEvent.click(screen.getByTestId('live-steer-confirm'));
    await settle();
    expect(steerCalls).toBe(2);
    expect(screen.getByTestId('live-steer-confirm').getAttribute('aria-disabled')).toBe('true');
    pendingSteers[0]!(jsonResponse(200, steeredBody));
    await settle();
    expect(screen.queryByTestId('live-steer-status')).toBeNull();
    expect(screen.getByTestId('live-steer-confirm-panel')).toBeTruthy();
    expect(screen.getByTestId('live-steer-confirm').getAttribute('aria-disabled')).toBe('true');
    expect(screen.getByTestId('live-task-task-alpha').textContent).toContain('Running');
    pendingSteers[1]!(jsonResponse(200, steeredBody));
    await settle();
    expect(screen.queryByTestId('live-steer-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-steer-status').textContent).toBe(
      'Task task-alpha steered (queued, version 3).',
    );
  });

  it('loads the approval inbox only on demand and decides only after confirmation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let approvalListCalls = 0;
    let decisionCalls = 0;
    const approvalBody = golden.write.approvals_list!.body as {
      contract_version: number;
      project_id: string;
      approvals: Array<Record<string, unknown>>;
      truncated: boolean;
    };
    const approvalRows = approvalBody.approvals as Array<{
      approval_id: string;
      scope_hash: string;
    }>;
    const hashOf = (approvalId: string) =>
      approvalRows.find((row) => row.approval_id === approvalId)!.scope_hash;
    let approvalListResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, approvalBody);
    let decisionResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, golden.write.approval_decision_approve!.body);
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
        approvalListCalls += 1;
        return approvalListResponse();
      }
      if (/\/approvals\/[^/]+\/decision$/.test(url)) {
        decisionCalls += 1;
        return decisionResponse();
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.queryByTestId('live-approval-inbox')).toBeNull();
    connectForm();
    await settle();

    expect(screen.getByRole('region', { name: 'Approval inbox' })).toBeTruthy();
    expect(screen.getByTestId('live-approval-load').textContent).toBe('Load pending approvals');
    expect(screen.getByTestId('live-approval-empty').textContent).toBe(
      'No pending approvals loaded.',
    );
    // No approval request on connect, mount, task-list reload or draft edit.
    expect(approvalListCalls).toBe(0);
    expect(decisionCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-reload-tasks'));
    fireEvent.change(screen.getByTestId('live-draft'), { target: { value: 'draft text' } });
    await settle();
    expect(approvalListCalls).toBe(0);
    expect(decisionCalls).toBe(0);

    // The explicit load action sends one same-origin GET with no parameters
    // and renders the pending summaries with escaped bounded parameters.
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(approvalListCalls).toBe(1);
    const listUrl = `/api/v1/projects/${golden.project_id}/approvals`;
    const listCalls = calls.filter((call) => call.url.endsWith(listUrl));
    expect(listCalls).toHaveLength(1);
    expect(listCalls[0]!.url).not.toContain('?');
    expect(listCalls[0]!.init.method).toBe('GET');
    expect(listCalls[0]!.init.credentials).toBe('same-origin');
    expect(listCalls[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(listCalls[0]!.init.body).toBeUndefined();
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(4);
    const firstRow = screen.getByTestId('live-approval-approval-000001');
    expect(firstRow.textContent).toContain('approval-000001');
    expect(firstRow.textContent).toContain(golden.project_id);
    expect(firstRow.textContent).toContain('task-alpha');
    expect(firstRow.textContent).toContain('filesystem');
    expect(firstRow.textContent).toContain('write_file');
    expect(firstRow.textContent).toContain('src/report.txt');
    expect(firstRow.textContent).toContain('workspace-files');
    expect(firstRow.textContent).toContain('R2_modify');
    expect(firstRow.textContent).toContain(hashOf('approval-000001'));
    expect(firstRow.textContent).toContain('pending');
    expect(firstRow.textContent).toContain('Decided None');
    expect(firstRow.textContent).toContain('Decided by None');
    expect(firstRow.textContent).toContain('One-time: no');
    expect(firstRow.textContent).toContain('Expires ');
    expect(screen.getByTestId('live-approval-parameters-approval-000001').textContent).toContain(
      '"path": "src/report.txt"',
    );
    const secondRow = screen.getByTestId('live-approval-approval-000002');
    expect(secondRow.textContent).toContain('One-time: yes');
    expect(secondRow.textContent).toContain('No expiry');
    expect(screen.getAllByRole('button', { name: 'Approve approval' })).toHaveLength(4);
    expect(screen.getAllByRole('button', { name: 'Deny approval' })).toHaveLength(4);

    // Each row action opens the confirmation gate naming the connected project,
    // approval id, decision and expected scope hash; nothing is sent before
    // confirmation and focus moves to the confirm button and back to the trigger.
    const approveButton = screen.getByTestId(
      'live-approval-approve-approval-000001',
    ) as HTMLButtonElement;
    fireEvent.click(approveButton);
    const gateText = screen.getByTestId('live-approval-confirm-text').textContent ?? '';
    expect(gateText).toContain('Approve');
    expect(gateText).toContain('approval-000001');
    expect(gateText).toContain(golden.project_id);
    expect(gateText).toContain(hashOf('approval-000001'));
    expect(screen.getByTestId('live-approval-confirm').textContent).toBe(
      'Confirm approval decision',
    );
    expect(screen.getByTestId('live-approval-close').textContent).toBe('Close confirmation');
    expect(document.activeElement).toBe(screen.getByTestId('live-approval-confirm'));
    expect(decisionCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-approval-close'));
    expect(screen.queryByTestId('live-approval-confirm-panel')).toBeNull();
    expect(document.activeElement).toBe(approveButton);
    expect(decisionCalls).toBe(0);

    // Reloading the list clears an open gate without sending anything.
    fireEvent.click(approveButton);
    expect(screen.getByTestId('live-approval-confirm-panel')).toBeTruthy();
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(approvalListCalls).toBe(2);
    expect(screen.queryByTestId('live-approval-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-approval-list')).toBeTruthy();
    expect(decisionCalls).toBe(0);

    // An approval that disappears on reload also clears the open gate.
    approvalListResponse = () =>
      jsonResponse(200, {
        ...approvalBody,
        approvals: approvalBody.approvals.filter(
          (approval) => approval.approval_id !== 'approval-000003',
        ),
      });
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000003'));
    expect(screen.getByTestId('live-approval-confirm-panel')).toBeTruthy();
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(approvalListCalls).toBe(3);
    expect(screen.queryByTestId('live-approval-confirm-panel')).toBeNull();
    expect(screen.queryByTestId('live-approval-approval-000003')).toBeNull();
    // The reload removed the row whose trigger held focus, so focus falls back
    // to the stable `Load pending approvals` control instead of the body.
    expect(document.activeElement).toBe(screen.getByTestId('live-approval-load'));
    approvalListResponse = () => jsonResponse(200, approvalBody);
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(approvalListCalls).toBe(4);
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(4);

    // Confirming approve sends one exact same-origin request with the in-memory
    // CSRF header, removes the decided approval and reports it in a status line.
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000001'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(decisionCalls).toBe(1);
    const approveUrl = `/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`;
    const approveCall = calls.filter((call) => call.url.endsWith(approveUrl));
    expect(approveCall).toHaveLength(1);
    expect(approveCall[0]!.init.method).toBe('POST');
    expect(approveCall[0]!.init.credentials).toBe('same-origin');
    expect(approveCall[0]!.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': CSRF,
    });
    expect(JSON.parse(String(approveCall[0]!.init.body))).toEqual({
      decision: 'approve',
      expected_scope_hash: hashOf('approval-000001'),
    });
    expect(screen.queryByTestId('live-approval-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-approval-status').textContent).toBe(
      'Approval approval-000001 approved.',
    );
    expect(screen.queryByTestId('live-approval-approval-000001')).toBeNull();
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(3);
    // The decided row (and its focused trigger) is detached on 200, so focus
    // falls back to the stable `Load pending approvals` control.
    expect(document.activeElement).toBe(screen.getByTestId('live-approval-load'));

    // Deny names the decision and sends the deny body; the response removes the
    // row and reports the denied status.
    decisionResponse = () => jsonResponse(200, golden.write.approval_decision_deny!.body);
    fireEvent.click(screen.getByTestId('live-approval-deny-approval-000002'));
    const denyGateText = screen.getByTestId('live-approval-confirm-text').textContent ?? '';
    expect(denyGateText).toContain('Deny');
    expect(denyGateText).toContain('approval-000002');
    expect(denyGateText).toContain(hashOf('approval-000002'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(decisionCalls).toBe(2);
    const denyUrl = `/api/v1/projects/${golden.project_id}/approvals/approval-000002/decision`;
    const denyCall = calls.filter((call) => call.url.endsWith(denyUrl));
    expect(denyCall).toHaveLength(1);
    expect(JSON.parse(String(denyCall[0]!.init.body))).toEqual({
      decision: 'deny',
      expected_scope_hash: hashOf('approval-000002'),
    });
    expect(screen.getByTestId('live-approval-status').textContent).toBe(
      'Approval approval-000002 denied.',
    );
    expect(screen.queryByTestId('live-approval-approval-000002')).toBeNull();
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(2);

    // Fresh owner reauthentication precedes the remaining decision refusals.
    await settle();

    // scope_mismatch, approval_expired and a decision invalid_transition keep
    // the list, the reauthentication state and the approval-specific text.
    for (const [key, expectedText] of [
      ['approval_decision_scope_mismatch', 'Approval scope changed; reload required'],
      ['approval_decision_expired', 'Approval expired'],
      ['approval_decision_invalid_transition', 'Approval is no longer pending'],
    ] as const) {
      const record = golden.write[key]!;
      decisionResponse = () => jsonResponse(record.status, record.body);
      const before = decisionCalls;
      fireEvent.click(screen.getByTestId('live-approval-approve-approval-000003'));
      expect(screen.getByTestId('live-approval-confirm-text').textContent).toContain(
        hashOf('approval-000003'),
      );
      fireEvent.click(screen.getByTestId('live-approval-confirm'));
      await settle();
      expect(decisionCalls, key).toBe(before + 1);
      const errorText = screen.getByTestId('live-approval-error').textContent ?? '';
      expect(errorText, key).toContain(expectedText);
      if (key === 'approval_decision_invalid_transition') {
        expect(errorText).not.toContain('Task status does not allow this action');
      }
      expect(screen.queryByTestId('live-approval-status')).toBeNull();
      expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(2);
    }

    // An active emergency stop is named as the cause.
    decisionResponse = () => jsonResponse(409, { error: 'emergency_stop_active' });
    fireEvent.click(screen.getByTestId('live-approval-deny-approval-000003'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(decisionCalls).toBe(6);
    expect(screen.getByTestId('live-approval-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(2);

    // Every decision refusal stays one request per explicit action (no retry).
    for (const [key, expectedText] of [
      ['approval_decision_not_found', 'Not found'],
      ['approval_decision_invalid_body', 'Request body rejected'],
    ] as const) {
      const record = golden.write[key]!;
      decisionResponse = () => jsonResponse(record.status, record.body);
      const before = decisionCalls;
      fireEvent.click(screen.getByTestId('live-approval-approve-approval-000003'));
      fireEvent.click(screen.getByTestId('live-approval-confirm'));
      await settle();
      expect(decisionCalls, key).toBe(before + 1);
      expect(screen.getByTestId('live-approval-error').textContent, key).toContain(expectedText);
      expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(2);
    }

    // A load refusal shows the fixed label with the list unchanged.
    approvalListResponse = () =>
      jsonResponse(
        golden.write.approvals_list_invalid_query!.status,
        golden.write.approvals_list_invalid_query!.body,
      );
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(screen.getByTestId('live-approval-error').textContent).toContain(
      'Request query rejected',
    );
    expect(screen.getAllByTestId(/^live-approval-approval-\d+$/)).toHaveLength(2);

    // A truncated 256-entry list shows the truncated note; an empty list shows
    // the explicit empty state.
    const cappedRows = Array.from({ length: 256 }, (_, index) => ({
      ...approvalRows[0]!,
      approval_id: `approval-${String(index + 1).padStart(6, '0')}`,
    }));
    approvalListResponse = () =>
      jsonResponse(200, { ...approvalBody, approvals: cappedRows, truncated: true });
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(screen.getByTestId('live-approval-list-truncated').textContent).toContain('256');
    expect(document.querySelectorAll('[data-testid^="live-approval-approval-"]')).toHaveLength(256);
    approvalListResponse = () => jsonResponse(200, { ...approvalBody, approvals: [] });
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(screen.getByTestId('live-approval-empty').textContent).toBe(
      'No pending approvals in this project.',
    );

    // Disconnect hides the approval inbox again.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.queryByTestId('live-approval-inbox')).toBeNull();
  });

  it('ignores stale approval responses and refuses double activation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let enrollCount = 0;
    let holdDecision = false;
    let decisionPending: ((response: unknown) => void) | null = null;
    const approvalBody = golden.write.approvals_list!.body;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
        return jsonResponse(200, approvalBody);
      }
      if (/\/approvals\/[^/]+\/decision$/.test(url)) {
        if (holdDecision) {
          return await new Promise<unknown>((resolve) => {
            decisionPending = resolve;
          });
        }
        return jsonResponse(200, golden.write.approval_decision_approve!.body);
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const decideUrl = `/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`;

    // A stale decision response from the previous connection is ignored.
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    holdDecision = true;
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000001'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(calls.filter((call) => call.url.endsWith(decideUrl))).toHaveLength(1);
    fireEvent.click(screen.getByTestId('live-disconnect'));
    holdDecision = false;
    connectForm();
    await settle();
    decisionPending!(jsonResponse(200, golden.write.approval_decision_approve!.body));
    await settle();
    expect(screen.queryByTestId('live-approval-status')).toBeNull();
    expect(screen.queryByTestId('live-approval-list')).toBeNull();
    expect(screen.getByTestId('live-approval-empty').textContent).toBe(
      'No pending approvals loaded.',
    );

    // Double activation of the confirm control sends one request.
    cleanup();
    let pendingCount = 0;
    let resolveDouble: ((response: unknown) => void) | null = null;
    const holdingFetch = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (/\/approvals\/[^/]+\/decision$/.test(url)) {
        pendingCount += 1;
        return await new Promise<unknown>((resolve) => {
          resolveDouble = resolve;
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
        return jsonResponse(200, approvalBody);
      }
      return jsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={holdingFetch}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000001'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(pendingCount).toBe(1);
    resolveDouble!(jsonResponse(200, golden.write.approval_decision_approve!.body));
    await settle();
    expect(pendingCount).toBe(1);
    expect(screen.queryByTestId('live-approval-approval-000001')).toBeNull();
    expect(screen.getByTestId('live-approval-status').textContent).toBe(
      'Approval approval-000001 approved.',
    );
  });

  it('keeps the approval confirmation focusable while busy and resets busy on disconnect', async () => {
    const storage = memoryStorage();
    const pendingDecisions: Array<(response: unknown) => void> = [];
    let decisionCalls = 0;
    let enrollCount = 0;
    const approvalBody = golden.write.approvals_list!.body;
    const fetchImpl = (async (url: string) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
        return jsonResponse(200, approvalBody);
      }
      if (/\/approvals\/[^/]+\/decision$/.test(url)) {
        decisionCalls += 1;
        return await new Promise<unknown>((resolve) => {
          pendingDecisions.push(resolve);
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();

    // While a decision request is in flight the confirm and close buttons stay
    // focusable (aria-disabled with the guarded handlers) so focus never drops
    // to the body and double activation is refused by the guard.
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000001'));
    const confirm = screen.getByTestId('live-approval-confirm') as HTMLButtonElement;
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(confirm);
    await settle();
    expect(decisionCalls).toBe(1);
    expect(confirm.disabled).toBe(false);
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(confirm);
    const close = screen.getByTestId('live-approval-close') as HTMLButtonElement;
    expect(close.disabled).toBe(false);
    expect(close.getAttribute('aria-disabled')).toBe('true');
    fireEvent.click(confirm);
    fireEvent.click(close);
    await settle();
    expect(decisionCalls).toBe(1);
    expect(screen.getByTestId('live-approval-confirm-panel')).toBeTruthy();

    // Disconnect resets the in-flight busy state so the next connection's
    // approval controls are usable before the stale promise settles.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    expect((screen.getByTestId('live-approval-load') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000001'));
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(decisionCalls).toBe(2);
    expect(screen.getByTestId('live-approval-confirm').getAttribute('aria-disabled')).toBe('true');

    // A newer request is in flight; the stale completion from the previous
    // connection is ignored and never clears the newer busy state.
    pendingDecisions[0]!(jsonResponse(200, golden.write.approval_decision_approve!.body));
    await settle();
    expect(screen.queryByTestId('live-approval-status')).toBeNull();
    expect(screen.getByTestId('live-approval-confirm-panel')).toBeTruthy();
    expect(screen.getByTestId('live-approval-confirm').getAttribute('aria-disabled')).toBe('true');
    expect(screen.getByTestId('live-approval-approval-000001')).toBeTruthy();
    pendingDecisions[1]!(jsonResponse(200, golden.write.approval_decision_approve!.body));
    await settle();
    expect(screen.queryByTestId('live-approval-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-approval-status').textContent).toBe(
      'Approval approval-000001 approved.',
    );
  });

  it('loads route scope on demand and sets, clears and requests pin approval only after confirmation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let routeScopeListCalls = 0;
    let routeScopeSetCalls = 0;
    let routeScopeClearCalls = 0;
    let pinApprovalCalls = 0;
    const listBody = golden.write.route_scope_list!.body as {
      contract_version: number;
      project_id: string;
      settings: Array<Record<string, unknown>>;
      truncated: boolean;
    };
    const setBody = golden.write.route_scope_set!.body as {
      contract_version: number;
      action: string;
      setting: Record<string, unknown>;
    };
    const clearBody = golden.write.route_scope_clear!.body as {
      contract_version: number;
      action: string;
      setting: Record<string, unknown> | null;
    };
    const pinBody = golden.write.route_scope_pin_approval!.body as {
      contract_version: number;
      approval: Record<string, unknown>;
    };
    let listResponse: () => ReturnType<typeof jsonResponse> = () => jsonResponse(200, listBody);
    let setResponse: () => ReturnType<typeof jsonResponse> = () => jsonResponse(200, setBody);
    let clearResponse: () => ReturnType<typeof jsonResponse> = () => jsonResponse(200, clearBody);
    let pinResponse: () => ReturnType<typeof jsonResponse> = () => jsonResponse(200, pinBody);
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/route-scope/pin-approval`)) {
        pinApprovalCalls += 1;
        return pinResponse();
      }
      if (url.endsWith(`/projects/${golden.project_id}/route-scope`)) {
        if ((init.method ?? 'GET') === 'GET') {
          routeScopeListCalls += 1;
          return listResponse();
        }
        const body = JSON.parse(String(init.body)) as { action: string };
        if (body.action === 'set') {
          routeScopeSetCalls += 1;
          return setResponse();
        }
        routeScopeClearCalls += 1;
        return clearResponse();
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.queryByTestId('live-route-scope')).toBeNull();
    connectForm();
    await settle();
    expect(screen.getByRole('region', { name: 'Route scope' })).toBeTruthy();
    expect(screen.getByTestId('live-route-scope-load').textContent).toBe('Load route scope');
    expect(screen.getByTestId('live-route-scope-empty').textContent).toBe('No route scope loaded.');
    expect(routeScopeListCalls).toBe(0);
    expect(routeScopeSetCalls).toBe(0);
    expect(routeScopeClearCalls).toBe(0);
    expect(pinApprovalCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-reload-tasks'));
    fireEvent.change(screen.getByTestId('live-draft'), { target: { value: 'draft text' } });
    await settle();
    expect(routeScopeListCalls).toBe(0);
    expect(routeScopeSetCalls).toBe(0);
    expect(routeScopeClearCalls).toBe(0);
    expect(pinApprovalCalls).toBe(0);

    // Explicit load sends one same-origin GET with no parameters and renders
    // every one of the ten stored setting keys.
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    expect(routeScopeListCalls).toBe(1);
    const listUrl = `/api/v1/projects/${golden.project_id}/route-scope`;
    const listCalls = calls.filter(
      (call) => call.url.endsWith(listUrl) && (call.init.method ?? 'GET') === 'GET',
    );
    expect(listCalls).toHaveLength(1);
    expect(listCalls[0]!.url).not.toContain('?');
    expect(listCalls[0]!.init.credentials).toBe('same-origin');
    expect(listCalls[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(listCalls[0]!.init.body).toBeUndefined();
    const row = screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`);
    for (const text of [
      'Scope project',
      `Scope ref ${golden.project_id}`,
      'Route mode automatic',
      'Policy standard',
      'Local only false',
      'Allowed providers provider-a, provider-b',
      'Pinned provider None',
      'Pinned model None',
      'Paid fallback authorized true',
      'Updated 2026-01-01 00:00 UTC',
    ]) {
      expect(row.textContent, text).toContain(text);
    }
    expect(screen.queryByTestId('live-route-scope-list-truncated')).toBeNull();

    // A stored empty provider list renders distinctly from an absent list.
    listResponse = () =>
      jsonResponse(200, {
        ...listBody,
        settings: [
          { ...listBody.settings[0]!, allowed_providers: [] },
          {
            ...listBody.settings[0]!,
            scope: 'task',
            scope_ref: 'task-001',
            allowed_providers: null,
          },
        ],
      });
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`).textContent,
    ).toContain('Allowed providers Empty list');
    expect(screen.getByTestId('live-route-scope-setting-task-task-001').textContent).toContain(
      'Allowed providers None',
    );

    // Explicit empty state and truncated 256-row note.
    listResponse = () => jsonResponse(200, { ...listBody, settings: [] });
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    expect(screen.getByTestId('live-route-scope-empty').textContent).toBe(
      'No route scope settings in this project.',
    );
    const cappedRows = Array.from({ length: 256 }, (_, index) => ({
      ...listBody.settings[0]!,
      scope: 'task',
      scope_ref: `task-${String(index).padStart(3, '0')}`,
    }));
    listResponse = () => jsonResponse(200, { ...listBody, settings: cappedRows, truncated: true });
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    expect(screen.getByTestId('live-route-scope-list-truncated').textContent).toContain('256');
    expect(document.querySelectorAll('[data-testid^="live-route-scope-setting-"]')).toHaveLength(
      256,
    );

    // Reset to an empty listing so the confirmed set visibly merges one row.
    listResponse = () => jsonResponse(200, { ...listBody, settings: [] });
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();

    // Client validation refuses invalid tokens/project mismatch before any request
    // and links the offending field to the alert banner.
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Scope reference');
    expect(screen.getByTestId('live-route-scope-error').id).toBe('live-route-scope-error');
    expect(screen.getByTestId('live-route-scope-set-scope-ref').getAttribute('aria-invalid')).toBe(
      'true',
    );
    expect(
      screen.getByTestId('live-route-scope-set-scope-ref').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    fireEvent.change(screen.getByTestId('live-route-scope-set-scope-ref'), {
      target: { value: 'other-project' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain(
      'Project scope requires the scope reference to equal the connected project.',
    );
    fireEvent.change(screen.getByTestId('live-route-scope-set-scope-ref'), {
      target: { value: 'bad ref' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Scope reference');
    fireEvent.change(screen.getByTestId('live-route-scope-set-scope-ref'), {
      target: { value: golden.project_id },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-allowed-providers'), {
      target: { value: 'provider-a, bad token' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Allowed providers');
    expect(
      screen.getByTestId('live-route-scope-set-allowed-providers').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-set-allowed-providers').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    expect(
      screen.getByTestId('live-route-scope-set-scope-ref').getAttribute('aria-invalid'),
    ).toBeNull();
    fireEvent.change(screen.getByTestId('live-route-scope-set-allowed-providers'), {
      target: { value: 'provider-a, provider-b, provider-a' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-provider'), {
      target: { value: 'bad provider' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Pinned provider');
    expect(
      screen.getByTestId('live-route-scope-set-pinned-provider').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-set-pinned-provider').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-provider'), {
      target: { value: '' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-model'), {
      target: { value: 'bad model' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Pinned model');
    expect(
      screen.getByTestId('live-route-scope-set-pinned-model').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-set-pinned-model').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-model'), {
      target: { value: '' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-approval-id'), {
      target: { value: 'bad approval' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Approval id');
    expect(
      screen.getByTestId('live-route-scope-set-approval-id').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-set-approval-id').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    fireEvent.change(screen.getByTestId('live-route-scope-set-approval-id'), {
      target: { value: '' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-mode'), {
      target: { value: 'automatic' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-policy'), {
      target: { value: 'standard' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-paid-fallback'), {
      target: { value: 'true' },
    });
    // Duplicate provider tokens parse into a unique list; still no request.
    expect(routeScopeSetCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    const setGateText = screen.getByTestId('live-route-scope-set-confirm-text').textContent ?? '';
    for (const text of [
      golden.project_id,
      'scope project',
      `scope_ref ${golden.project_id}`,
      'route_mode automatic',
      'policy standard',
      'local_only false',
      'allowed_providers provider-a, provider-b',
      'pinned_provider Not sent (omitted)',
      'pinned_model Not sent (omitted)',
      'paid_fallback_authorized true',
      'approval_id Not sent (omitted)',
    ]) {
      expect(setGateText).toContain(text);
    }
    expect(document.activeElement).toBe(screen.getByTestId('live-route-scope-set-confirm'));
    expect(routeScopeSetCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-route-scope-set-close'));
    expect(screen.queryByTestId('live-route-scope-set-confirm-panel')).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId('live-route-scope-set-review'));

    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(routeScopeSetCalls).toBe(1);
    const setCall = calls.filter(
      (call) => call.url.endsWith(listUrl) && call.init.method === 'POST',
    )[0]!;
    expect(setCall.init.credentials).toBe('same-origin');
    expect(setCall.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': CSRF,
    });
    const setReqBody = JSON.parse(String(setCall.init.body)) as Record<string, unknown>;
    expect(setReqBody).toEqual({
      action: 'set',
      scope: 'project',
      scope_ref: golden.project_id,
      route_mode: 'automatic',
      policy: 'standard',
      local_only: false,
      allowed_providers: ['provider-a', 'provider-b'],
      paid_fallback_authorized: true,
    });
    expect(screen.queryByTestId('live-route-scope-set-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-route-scope-status').textContent).toBe(
      `Route scope set for project:${golden.project_id}.`,
    );
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`),
    ).toBeTruthy();

    // Clear form gate names project, scope, scope_ref and approval id; one exact
    // body with approval id removes the row on 200.
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Scope reference');
    expect(
      screen.getByTestId('live-route-scope-clear-scope-ref').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-clear-scope-ref').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    fireEvent.change(screen.getByTestId('live-route-scope-clear-scope-ref'), {
      target: { value: golden.project_id },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-clear-approval-id'), {
      target: { value: 'bad approval' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain('Approval id');
    expect(
      screen.getByTestId('live-route-scope-clear-approval-id').getAttribute('aria-invalid'),
    ).toBe('true');
    expect(
      screen.getByTestId('live-route-scope-clear-approval-id').getAttribute('aria-describedby'),
    ).toBe('live-route-scope-error');
    expect(
      screen.getByTestId('live-route-scope-clear-scope-ref').getAttribute('aria-invalid'),
    ).toBeNull();
    fireEvent.change(screen.getByTestId('live-route-scope-clear-approval-id'), {
      target: { value: '' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    const clearGateText =
      screen.getByTestId('live-route-scope-clear-confirm-text').textContent ?? '';
    for (const text of [
      golden.project_id,
      'scope project',
      `scope_ref ${golden.project_id}`,
      'approval_id Not sent (omitted)',
    ]) {
      expect(clearGateText).toContain(text);
    }
    expect(routeScopeClearCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-route-scope-clear-close'));
    fireEvent.change(screen.getByTestId('live-route-scope-clear-approval-id'), {
      target: { value: 'approval-000005' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-clear-confirm'));
    await settle();
    expect(routeScopeClearCalls).toBe(1);
    const clearCall = calls.filter(
      (call) => call.url.endsWith(listUrl) && call.init.method === 'POST',
    )[1]!;
    expect(JSON.parse(String(clearCall.init.body))).toEqual({
      action: 'clear',
      scope: 'project',
      scope_ref: golden.project_id,
      approval_id: 'approval-000005',
    });
    expect(screen.getByTestId('live-route-scope-status').textContent).toBe(
      `Route scope cleared for project:${golden.project_id}.`,
    );
    expect(screen.getByTestId('live-route-scope-empty').textContent).toBe(
      'No route scope settings in this project.',
    );

    // A 200 clear with a null setting leaves the listing unchanged.
    listResponse = () => jsonResponse(200, listBody);
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    clearResponse = () =>
      jsonResponse(200, { contract_version: 18, action: 'clear', setting: null });
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-clear-confirm'));
    await settle();
    expect(routeScopeClearCalls).toBe(2);
    expect(screen.getByTestId('live-route-scope-status').textContent).toBe(
      `No route scope row existed for project:${golden.project_id}.`,
    );
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`),
    ).toBeTruthy();

    // Pin-approval request built from the set form's scope and pinned pair.
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-provider'), {
      target: { value: 'provider-a' },
    });
    fireEvent.change(screen.getByTestId('live-route-scope-set-pinned-model'), {
      target: { value: 'model-a' },
    });
    fireEvent.click(screen.getByTestId('live-route-scope-pin-request-set'));
    const pinGateText = screen.getByTestId('live-route-scope-pin-confirm-text').textContent ?? '';
    for (const text of [
      golden.project_id,
      'action set',
      'scope project',
      `scope_ref ${golden.project_id}`,
      'pinned_provider provider-a',
      'pinned_model model-a',
    ]) {
      expect(pinGateText).toContain(text);
    }
    expect(document.activeElement).toBe(screen.getByTestId('live-route-scope-pin-confirm'));
    expect(pinApprovalCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-route-scope-pin-confirm'));
    await settle();
    expect(pinApprovalCalls).toBe(1);
    const pinCall = calls.filter((call) => call.url.endsWith('/route-scope/pin-approval'))[0]!;
    expect(pinCall.init.credentials).toBe('same-origin');
    expect(pinCall.init.headers).toMatchObject({
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-CSRF-Token': CSRF,
    });
    expect(JSON.parse(String(pinCall.init.body))).toEqual({
      action: 'set',
      scope: 'project',
      scope_ref: golden.project_id,
      pinned_provider: 'provider-a',
      pinned_model: 'model-a',
    });
    expect(screen.getByTestId('live-route-scope-pin-approval-id').textContent).toContain(
      'approval-000005',
    );
    const pinStatus = screen.getByTestId('live-route-scope-status').textContent ?? '';
    expect(pinStatus).toContain('approval-000005');
    expect(pinStatus).toContain('Approval inbox');
    expect(pinStatus).toContain('approval id in the set or clear form');

    // Reloading the listing clears the stale pending-approval hint.
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    expect(screen.queryByTestId('live-route-scope-pin-approval-id')).toBeNull();

    // Clear form pin-approval request sends the three-key clear body.
    pinResponse = () => {
      const body = pinBody as { contract_version: number; approval: Record<string, unknown> };
      return jsonResponse(200, {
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
    };
    fireEvent.click(screen.getByTestId('live-route-scope-pin-request-clear'));
    const clearPinGate = screen.getByTestId('live-route-scope-pin-confirm-text').textContent ?? '';
    expect(clearPinGate).toContain('action clear');
    expect(clearPinGate).not.toContain('pinned_provider');
    fireEvent.click(screen.getByTestId('live-route-scope-pin-confirm'));
    await settle();
    expect(pinApprovalCalls).toBe(2);
    const clearPinCall = calls.filter((call) => call.url.endsWith('/route-scope/pin-approval'))[1]!;
    expect(JSON.parse(String(clearPinCall.init.body))).toEqual({
      action: 'clear',
      scope: 'project',
      scope_ref: golden.project_id,
    });
    expect(screen.getByTestId('live-route-scope-pin-approval-id').textContent).toContain(
      'approval-000005',
    );
    // A successful clear clears the stale pending-approval hint.
    fireEvent.click(screen.getByTestId('live-route-scope-clear-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-clear-confirm'));
    await settle();
    expect(screen.queryByTestId('live-route-scope-pin-approval-id')).toBeNull();
    // A successful set also clears the stale pending-approval hint.
    pinResponse = () => jsonResponse(200, pinBody);
    fireEvent.click(screen.getByTestId('live-route-scope-pin-request-set'));
    fireEvent.click(screen.getByTestId('live-route-scope-pin-confirm'));
    await settle();
    expect(screen.getByTestId('live-route-scope-pin-approval-id').textContent).toContain(
      'approval-000005',
    );
    setResponse = () => jsonResponse(200, setBody);
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(screen.queryByTestId('live-route-scope-pin-approval-id')).toBeNull();

    // Refusals show fixed labels with the listing unchanged; pin refusals keep
    // the fresh reauthentication state and typed secret.
    await settle();
    setResponse = () =>
      jsonResponse(
        golden.write.route_scope_pin_required!.status,
        golden.write.route_scope_pin_required!.body,
      );
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(routeScopeSetCalls).toBe(3);
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain(
      'Pin change requires an approval',
    );
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`),
    ).toBeTruthy();

    setResponse = () => jsonResponse(400, golden.write.route_scope_invalid_body!.body);
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(routeScopeSetCalls).toBe(4);
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain(
      'Request body rejected',
    );
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`),
    ).toBeTruthy();

    setResponse = () => jsonResponse(409, { error: 'emergency_stop_active' });
    fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(routeScopeSetCalls).toBe(5);
    expect(screen.getByTestId('live-route-scope-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect(
      screen.getByTestId(`live-route-scope-setting-project-${golden.project_id}`),
    ).toBeTruthy();

    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.queryByTestId('live-route-scope')).toBeNull();
  });

  it('ignores stale route-scope responses and refuses double activation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let enrollCount = 0;
    let holdSet = false;
    let setPending: ((response: unknown) => void) | null = null;
    const setBody = golden.write.route_scope_set!.body;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/route-scope`)) {
        if (init.method === 'POST') {
          if (holdSet) {
            return await new Promise<unknown>((resolve) => {
              setPending = resolve;
            });
          }
          return jsonResponse(200, setBody);
        }
        return jsonResponse(200, {
          contract_version: 18,
          project_id: golden.project_id,
          settings: [],
          truncated: false,
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    const prepareSetGate = () => {
      fireEvent.change(screen.getByTestId('live-route-scope-set-scope-ref'), {
        target: { value: golden.project_id },
      });
      fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    };
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const setUrl = `/api/v1/projects/${golden.project_id}/route-scope`;

    // A stale set response from the previous connection is ignored.
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    holdSet = true;
    prepareSetGate();
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(
      calls.filter((call) => call.url.endsWith(setUrl) && call.init.method === 'POST'),
    ).toHaveLength(1);
    fireEvent.click(screen.getByTestId('live-disconnect'));
    holdSet = false;
    connectForm();
    await settle();
    setPending!(jsonResponse(200, setBody));
    await settle();
    expect(screen.queryByTestId('live-route-scope-status')).toBeNull();
    expect(screen.queryByTestId('live-route-scope-list')).toBeNull();
    expect(screen.getByTestId('live-route-scope-empty').textContent).toBe('No route scope loaded.');

    // Double activation of the confirm control sends one request.
    cleanup();
    let pendingCount = 0;
    let resolveDouble: ((response: unknown) => void) | null = null;
    const holdingFetch = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith(`/projects/${golden.project_id}/route-scope`)) {
        if (init.method === 'POST') {
          pendingCount += 1;
          return await new Promise<unknown>((resolve) => {
            resolveDouble = resolve;
          });
        }
        return jsonResponse(200, {
          contract_version: 18,
          project_id: golden.project_id,
          settings: [],
          truncated: false,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      return jsonResponse(200, golden.task_list);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={holdingFetch}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    prepareSetGate();
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(pendingCount).toBe(1);
    resolveDouble!(jsonResponse(200, setBody));
    await settle();
    expect(pendingCount).toBe(1);
    expect(screen.queryByTestId('live-route-scope-set-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-route-scope-status').textContent).toBe(
      `Route scope set for project:${golden.project_id}.`,
    );
  });

  it('keeps the route-scope confirmation focusable while busy and resets busy on disconnect', async () => {
    const storage = memoryStorage();
    const pendingSets: Array<(response: unknown) => void> = [];
    let setCalls = 0;
    let enrollCount = 0;
    const setBody = golden.write.route_scope_set!.body;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-${enrollCount}`,
          cookie_value: `tok-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/route-scope`)) {
        if (init.method === 'POST') {
          setCalls += 1;
          return await new Promise<unknown>((resolve) => {
            pendingSets.push(resolve);
          });
        }
        return jsonResponse(200, {
          contract_version: 18,
          project_id: golden.project_id,
          settings: [],
          truncated: false,
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    const prepareSetGate = () => {
      fireEvent.change(screen.getByTestId('live-route-scope-set-scope-ref'), {
        target: { value: golden.project_id },
      });
      fireEvent.click(screen.getByTestId('live-route-scope-set-review'));
    };
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();

    prepareSetGate();
    const confirm = screen.getByTestId('live-route-scope-set-confirm') as HTMLButtonElement;
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(confirm);
    await settle();
    expect(setCalls).toBe(1);
    expect(confirm.disabled).toBe(false);
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(confirm);
    const close = screen.getByTestId('live-route-scope-set-close') as HTMLButtonElement;
    expect(close.disabled).toBe(false);
    expect(close.getAttribute('aria-disabled')).toBe('true');
    fireEvent.click(confirm);
    fireEvent.click(close);
    await settle();
    expect(setCalls).toBe(1);
    expect(screen.getByTestId('live-route-scope-set-confirm-panel')).toBeTruthy();

    // Disconnect resets the in-flight busy state so the next connection's
    // route-scope controls are usable before the stale promise settles.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    expect((screen.getByTestId('live-route-scope-load') as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(screen.getByTestId('live-route-scope-load'));
    await settle();
    prepareSetGate();
    fireEvent.click(screen.getByTestId('live-route-scope-set-confirm'));
    await settle();
    expect(setCalls).toBe(2);
    expect(screen.getByTestId('live-route-scope-set-confirm').getAttribute('aria-disabled')).toBe(
      'true',
    );
    pendingSets[0]!(jsonResponse(200, setBody));
    await settle();
    expect(screen.queryByTestId('live-route-scope-status')).toBeNull();
    expect(screen.getByTestId('live-route-scope-set-confirm-panel')).toBeTruthy();
    expect(screen.getByTestId('live-route-scope-set-confirm').getAttribute('aria-disabled')).toBe(
      'true',
    );
    pendingSets[1]!(jsonResponse(200, setBody));
    await settle();
    expect(screen.queryByTestId('live-route-scope-set-confirm-panel')).toBeNull();
    expect(screen.getByTestId('live-route-scope-status').textContent).toBe(
      `Route scope set for project:${golden.project_id}.`,
    );
  });
  it('loads emergency stop on demand and activates or releases only after confirmation', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    let emergencyLoadCalls = 0;
    let activateCalls = 0;
    let releaseCalls = 0;
    const loadBody = golden.write.emergency_stop_get!.body;
    let activateResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, golden.write.emergency_stop_activate!.body);
    let releaseResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, golden.write.emergency_stop_release!.body);
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-es',
          cookie_value: 'tok-es',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith('/api/v1/emergency-stop')) {
        if ((init.method ?? 'GET') === 'GET') {
          emergencyLoadCalls += 1;
          return jsonResponse(200, loadBody);
        }
        activateCalls += 1;
        return activateResponse();
      }
      if (url.endsWith('/api/v1/emergency-stop/release')) {
        releaseCalls += 1;
        return releaseResponse();
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(emergencyLoadCalls).toBe(0);
    expect(activateCalls).toBe(0);
    expect(releaseCalls).toBe(0);
    expect(screen.getByRole('region', { name: 'Emergency stop' })).toBeTruthy();
    expect(screen.getByTestId('live-emergency-empty').textContent).toBe(
      'No emergency stop loaded.',
    );

    fireEvent.click(screen.getByTestId('live-emergency-load'));
    await settle();
    expect(emergencyLoadCalls).toBe(1);
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');
    expect(screen.getByTestId('live-emergency-version').textContent).toBe('1');
    expect(screen.getByTestId('live-emergency-epoch').textContent).toBe('1');
    expect(screen.getByTestId('live-emergency-actor').textContent).toBe('remote:device-2');
    const tasks = screen.getByTestId('live-emergency-halted-tasks').textContent ?? '';
    expect(tasks).toContain('golden-project/task-alpha');
    expect(tasks).toContain('status stopped');
    expect(tasks).toContain('golden-project/task-omega');
    expect(tasks).toContain('wait reason None');
    expect(tasks).toContain('released No');
    expect(tasks).toContain('uncertain effect No');
    expect(screen.getByTestId('live-emergency-halted-triggers-empty').textContent).toBe(
      'No halted triggers in this report.',
    );
    expect(screen.getByTestId('live-emergency-uncertain-effects-empty').textContent).toBe(
      'No uncertain effects in this report.',
    );
    expect(screen.queryByTestId('live-emergency-truncated')).toBeNull();

    // Activation gate names the instance-global effect; nothing sent until confirmed.
    fireEvent.click(screen.getByTestId('live-emergency-activate'));
    const activateText = screen.getByTestId('live-emergency-activate-text').textContent ?? '';
    expect(activateText).toContain('instance-global emergency stop');
    expect(activateText).toContain(golden.project_id);
    expect(document.activeElement).toBe(screen.getByTestId('live-emergency-activate-confirm'));
    expect(activateCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-emergency-activate-close'));
    expect(screen.queryByTestId('live-emergency-activate-panel')).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId('live-emergency-activate'));
    expect(activateCalls).toBe(0);

    fireEvent.click(screen.getByTestId('live-emergency-activate'));
    fireEvent.click(screen.getByTestId('live-emergency-activate-confirm'));
    await settle(60);
    expect(activateCalls).toBe(1);
    const activateCall = calls
      .filter((call) => call.url.endsWith('/api/v1/emergency-stop') && call.init.method === 'POST')
      .pop()!;
    expect(String(activateCall.init.body)).toBe('{}');
    expect(activateCall.init.headers).toMatchObject({ 'X-CSRF-Token': CSRF });
    expect(screen.getByTestId('live-emergency-status').textContent).toContain(
      'Emergency stop activated (version 1).',
    );
    expect(screen.queryByTestId('live-emergency-report')).toBeNull();
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');

    // Reload the report and release with one selected halted task.
    fireEvent.click(screen.getByTestId('live-emergency-load'));
    await settle();
    expect(emergencyLoadCalls).toBe(2);
    fireEvent.click(screen.getByTestId('live-emergency-select-golden-project-task-alpha'));
    fireEvent.click(screen.getByTestId('live-emergency-review-release'));
    const releaseText = screen.getByTestId('live-emergency-release-text').textContent ?? '';
    expect(releaseText).toContain('in project');
    expect(releaseText).toContain(golden.project_id);
    expect(releaseText).toContain('expected version 1');
    expect(releaseText).toContain('golden-project/task-alpha');
    expect(releaseText).toContain('Only the selected halted tasks become eligible.');
    expect(document.activeElement).toBe(screen.getByTestId('live-emergency-release-confirm'));
    expect(releaseCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-emergency-release-close'));
    expect(screen.queryByTestId('live-emergency-release-panel')).toBeNull();
    expect(document.activeElement).toBe(screen.getByTestId('live-emergency-review-release'));
    expect(releaseCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-emergency-review-release'));
    fireEvent.click(screen.getByTestId('live-emergency-release-confirm'));
    await settle(60);
    expect(releaseCalls).toBe(1);
    const releaseCall = calls
      .filter((call) => call.url.endsWith('/api/v1/emergency-stop/release'))
      .pop()!;
    expect(JSON.parse(String(releaseCall.init.body))).toEqual({
      expected_version: 1,
      selected: [{ project_id: 'golden-project', task_id: 'task-alpha' }],
    });
    expect(releaseCall.init.headers).toMatchObject({ 'X-CSRF-Token': CSRF });
    expect(screen.getByTestId('live-emergency-status').textContent).toContain(
      'Emergency stop released (version 2).',
    );
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Inactive');
    expect(document.activeElement).toBe(screen.getByTestId('live-emergency-load'));
    expect(screen.queryByTestId('live-emergency-review-release')).toBeNull();
    expect(screen.queryByTestId('live-emergency-report')).toBeNull();

    // Reloading the active report supports an empty-selection release gate.
    fireEvent.click(screen.getByTestId('live-emergency-load'));
    await settle();
    expect(emergencyLoadCalls).toBe(3);
    fireEvent.click(screen.getByTestId('live-emergency-review-release'));
    const emptyText = screen.getByTestId('live-emergency-release-text').textContent ?? '';
    expect(emptyText).toContain('none');
    expect(emptyText).toContain('Every halted task stays halted.');

    // Release refusals keep the state.
    releaseResponse = () =>
      jsonResponse(409, golden.write.emergency_stop_release_version_conflict!.body);
    fireEvent.click(screen.getByTestId('live-emergency-release-confirm'));
    await settle(60);
    expect(releaseCalls).toBe(2);
    expect(screen.getByTestId('live-emergency-error').textContent).toContain(
      'Task changed; reload required',
    );
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');
    await settle();
    releaseResponse = () => jsonResponse(409, { error: 'emergency_stop_active' });
    fireEvent.click(screen.getByTestId('live-emergency-review-release'));
    fireEvent.click(screen.getByTestId('live-emergency-release-confirm'));
    await settle(60);
    expect(releaseCalls).toBe(3);
    expect(screen.getByTestId('live-emergency-error').textContent).toContain(
      'the emergency stop is active',
    );
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');

    // Activation refusal shows the fixed label and keeps the loaded state.
    activateResponse = () => jsonResponse(409, golden.write.emergency_stop_activate_conflict!.body);
    fireEvent.click(screen.getByTestId('live-emergency-activate'));
    fireEvent.click(screen.getByTestId('live-emergency-activate-confirm'));
    await settle(60);
    expect(activateCalls).toBe(2);
    expect(screen.getByTestId('live-emergency-error').textContent).toContain(
      'Refused by a safety guard',
    );
    expect(screen.getByTestId('live-emergency-active').textContent).toBe('Active');
  });

  it('keeps the emergency-stop confirmation focusable while busy and ignores stale responses', async () => {
    const storage = memoryStorage();
    const pendingActivates: Array<(response: unknown) => void> = [];
    let enrollCount = 0;
    let activateCalls = 0;
    let emergencyLoadCalls = 0;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/auth/enroll')) {
        enrollCount += 1;
        return jsonResponse(200, {
          session_id: `session-es-${enrollCount}`,
          cookie_value: `tok-es-${enrollCount}`,
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith('/api/v1/emergency-stop')) {
        if ((init.method ?? 'GET') === 'GET') {
          emergencyLoadCalls += 1;
          return jsonResponse(200, golden.write.emergency_stop_get!.body);
        }
        activateCalls += 1;
        return new Promise((resolve) => {
          pendingActivates.push(resolve);
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-emergency-load'));
    await settle();
    fireEvent.click(screen.getByTestId('live-emergency-activate'));
    const confirm = screen.getByTestId('live-emergency-activate-confirm') as HTMLButtonElement;
    expect(document.activeElement).toBe(confirm);
    fireEvent.click(confirm);
    await settle();
    expect(activateCalls).toBe(1);
    expect(confirm.disabled).toBe(false);
    expect(confirm.getAttribute('aria-disabled')).toBe('true');
    expect(document.activeElement).toBe(confirm);
    // A report load cannot start while the activation write is in flight.
    const loadWhileBusy = screen.getByTestId('live-emergency-load') as HTMLButtonElement;
    expect(loadWhileBusy.disabled).toBe(true);
    expect(emergencyLoadCalls).toBe(1);
    fireEvent.click(loadWhileBusy);
    await settle();
    expect(emergencyLoadCalls).toBe(1);
    const close = screen.getByTestId('live-emergency-activate-close') as HTMLButtonElement;
    expect(close.disabled).toBe(false);
    expect(close.getAttribute('aria-disabled')).toBe('true');
    fireEvent.click(confirm);
    fireEvent.click(close);
    await settle();
    expect(activateCalls).toBe(1);
    expect(screen.getByTestId('live-emergency-activate-panel')).toBeTruthy();

    // Disconnect resets the busy state; a stale in-flight response is ignored.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    expect(screen.getByTestId('live-emergency-empty')).toBeTruthy();
    fireEvent.click(screen.getByTestId('live-emergency-load'));
    await settle();
    fireEvent.click(screen.getByTestId('live-emergency-activate'));
    fireEvent.click(screen.getByTestId('live-emergency-activate-confirm'));
    await settle();
    expect(activateCalls).toBe(2);
    expect(
      screen.getByTestId('live-emergency-activate-confirm').getAttribute('aria-disabled'),
    ).toBe('true');
    pendingActivates[0]!(jsonResponse(200, golden.write.emergency_stop_activate!.body));
    await settle();
    expect(screen.queryByTestId('live-emergency-status')).toBeNull();
    expect(screen.getByTestId('live-emergency-activate-panel')).toBeTruthy();
    expect(
      screen.getByTestId('live-emergency-activate-confirm').getAttribute('aria-disabled'),
    ).toBe('true');
    pendingActivates[1]!(jsonResponse(200, golden.write.emergency_stop_activate!.body));
    await settle();
    expect(screen.queryByTestId('live-emergency-activate-panel')).toBeNull();
    expect(screen.getByTestId('live-emergency-status').textContent).toContain(
      'Emergency stop activated (version 1).',
    );
  });

  it('loads the read-only live extensions panel only on demand with every state', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    const extensionBody = golden.write.extensions_list!.body as {
      contract_version: number;
      project_id: string;
      extensions: Array<Record<string, unknown>>;
      truncated: boolean;
    };
    const emptyBody = { ...extensionBody, extensions: [], truncated: false };
    let extensionCalls = 0;
    let extensionResponse: () => ReturnType<typeof jsonResponse> = () =>
      jsonResponse(200, extensionBody);
    let pendingExtension: ((value: ReturnType<typeof jsonResponse>) => void) | null = null;
    let deferNextExtension = false;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/extensions`)) {
        extensionCalls += 1;
        const response = extensionResponse();
        if (deferNextExtension) {
          deferNextExtension = false;
          return new Promise<ReturnType<typeof jsonResponse>>((resolve) => {
            pendingExtension = resolve;
          });
        }
        return response;
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(screen.queryByTestId('live-extensions')).toBeNull();
    connectForm();
    await settle();

    // Project-level read-only panel: visible while connected without a task,
    // labelled live, separate from the fixture Extensions view and without any
    // install, review, activate, deactivate or revoke control.
    const region = screen.getByRole('region', { name: 'Extensions' });
    expect(region.getAttribute('data-testid')).toBe('live-extensions');
    expect(region.getAttribute('data-live-source')).toBe('live');
    expect(screen.getByTestId('live-extensions-note').textContent).toContain('impkeeper extension');
    expect(screen.getByTestId('live-extensions-note').textContent).toContain('read-only');
    const buttons = Array.from(region.querySelectorAll('button')).map(
      (button) => button.textContent ?? '',
    );
    expect(buttons).toEqual(['Load extensions']);
    for (const forbidden of ['install', 'review', 'activate', 'deactivate', 'revoke']) {
      expect(
        buttons.some((label) => new RegExp(forbidden, 'i').test(label)),
        forbidden,
      ).toBe(false);
    }
    expect(screen.getByTestId('live-extensions-empty').textContent).toBe('No extensions loaded.');
    // No extension request on connect, mount, task-list reload or draft edit.
    expect(extensionCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-reload-tasks'));
    fireEvent.change(screen.getByTestId('live-draft'), { target: { value: 'draft text' } });
    await settle();
    expect(extensionCalls).toBe(0);

    // Explicit load: one same-origin GET with no parameters and a visible
    // loading state while the request is in flight.
    deferNextExtension = true;
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(1);
    expect(screen.getByTestId('live-extensions-loading').textContent).toContain(
      'Loading extensions',
    );
    expect((screen.getByTestId('live-extensions-load') as HTMLButtonElement).disabled).toBe(true);
    // A second click while busy never starts another request.
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(1);
    pendingExtension!(jsonResponse(200, extensionBody));
    await settle();
    expect(screen.queryByTestId('live-extensions-loading')).toBeNull();
    const extensionUrl = `/api/v1/projects/${golden.project_id}/extensions`;
    const extensionCallsLogged = calls.filter((call) => call.url.endsWith(extensionUrl));
    expect(extensionCallsLogged).toHaveLength(1);
    expect(extensionCallsLogged[0]!.url).not.toContain('?');
    expect(extensionCallsLogged[0]!.init.method).toBe('GET');
    expect(extensionCallsLogged[0]!.init.credentials).toBe('same-origin');
    expect(extensionCallsLogged[0]!.init.headers).toEqual({ Accept: 'application/json' });
    expect(extensionCallsLogged[0]!.init.body).toBeUndefined();
    expect(screen.getAllByTestId(/^live-extension-release-notes-/)).toHaveLength(2);
    const row = screen.getByTestId('live-extension-release-notes-1.0.0-project');
    expect(row.textContent).toContain('release-notes@1.0.0');
    expect(row.textContent).toContain('Release notes');
    expect(row.textContent).toContain('skill');
    expect(row.textContent).toContain('Install scope project');
    expect(row.textContent).toContain('Install state installed_disabled');
    expect(row.textContent).toContain('Review reviewed');
    expect(row.textContent).toContain('Project activation active');
    expect(row.textContent).toContain('file_read: reports/test-report.json');
    expect(row.textContent).toContain('docs-token');
    const digest = extensionBody.extensions[0]!.permission_digest as string;
    expect(row.textContent).toContain(digest);
    // The global install stays metadata-only and inactive.
    const globalRow = screen.getByTestId('live-extension-release-notes-2.0.0-global');
    expect(globalRow.textContent).toContain('Install scope global');
    expect(globalRow.textContent).toContain('Project activation inactive');

    // Empty state after a reload with no installed extensions.
    extensionResponse = () => jsonResponse(200, emptyBody);
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(2);
    expect(screen.getByTestId('live-extensions-empty').textContent).toBe(
      'No extensions installed for this project.',
    );

    // Error state with no rows loaded.
    extensionResponse = () => jsonResponse(503, { error: 'source_unavailable' });
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(3);
    expect(screen.getByTestId('live-extensions-error').textContent).not.toBe('');
    expect(screen.queryByTestId('live-extensions-stale')).toBeNull();

    // Load rows, then fail a refresh: rows stay visible and are marked stale.
    extensionResponse = () => jsonResponse(200, extensionBody);
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(4);
    expect(screen.getAllByTestId(/^live-extension-release-notes-/)).toHaveLength(2);
    extensionResponse = () => jsonResponse(503, { error: 'source_unavailable' });
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(5);
    expect(screen.getAllByTestId(/^live-extension-release-notes-/)).toHaveLength(2);
    expect(screen.getByTestId('live-extensions-stale').textContent).toContain('stale');
    expect(screen.getByTestId('live-extensions-error')).toBeTruthy();

    // A truncated listing at the 256-row cap shows the truncation note and
    // clears the stale marker.
    const capped = Array.from({ length: 256 }, (_, index) => ({
      ...extensionBody.extensions[0]!,
      extension_id: `ext-${index}`,
    }));
    extensionResponse = () =>
      jsonResponse(200, { ...extensionBody, extensions: capped, truncated: true });
    fireEvent.click(screen.getByTestId('live-extensions-load'));
    await settle();
    expect(extensionCalls).toBe(6);
    expect(screen.getByTestId('live-extensions-truncated').textContent).toContain('256');
    expect(screen.queryByTestId('live-extensions-stale')).toBeNull();
    expect(screen.queryByTestId('live-extensions-error')).toBeNull();

    // Disconnect clears the loaded rows.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    expect(screen.queryByTestId('live-extensions')).toBeNull();
  });

  it('renders and decides a pending extension approval in the existing approval inbox', async () => {
    const storage = memoryStorage();
    const calls: Call[] = [];
    const approvalBody = golden.write.approvals_list!.body as {
      contract_version: number;
      project_id: string;
      approvals: Array<Record<string, unknown>>;
      truncated: boolean;
    };
    const extensionApproval = {
      approval_id: 'approval-000101',
      project_id: golden.project_id,
      task_id: 'task-alpha',
      tool: 'extension',
      operation: 'extension.review_permissions',
      target: 'release-notes@1.0.0',
      parameters: { extension_id: 'release-notes', version: '1.0.0' },
      credential_scope: [],
      risk: 'R3_sensitive',
      scope_hash: 'c'.repeat(64),
      status: 'pending',
      created_at: 1767225600,
      expires_at: 1767226500,
      one_time: false,
      decided_at: null,
      decided_by: null,
    };
    const decidedExtensionApproval = {
      ...extensionApproval,
      status: 'approved',
      decided_at: 1767225700,
      decided_by: 'owner',
    };
    let approvalListCalls = 0;
    let decisionCalls = 0;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      calls.push({ url, init });
      if (url.endsWith('/api/v1/auth/enroll')) {
        return jsonResponse(200, {
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        });
      }
      if (url.includes('/events')) {
        return streamResponse([], true);
      }
      if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
        return jsonResponse(200, golden.task_list);
      }
      if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
        approvalListCalls += 1;
        return jsonResponse(200, {
          ...approvalBody,
          approvals: [extensionApproval],
        });
      }
      if (url.endsWith('/approvals/approval-000101/decision')) {
        decisionCalls += 1;
        return jsonResponse(200, {
          contract_version: 18,
          approval: decidedExtensionApproval,
        });
      }
      return jsonResponse(404, { error: 'not_found' });
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    expect(approvalListCalls).toBe(1);
    const row = screen.getByTestId('live-approval-approval-000101');
    expect(row.textContent).toContain('extension');
    expect(row.textContent).toContain('extension.review_permissions');
    expect(row.textContent).toContain('release-notes@1.0.0');
    expect(row.textContent).toContain('R3_sensitive');
    expect(row.textContent).toContain('task-alpha');
    expect(row.textContent).toContain('c'.repeat(64));
    expect(row.textContent).toContain('pending');

    // The existing confirmation gate decides the extension approval with the
    // exact scope hash and no retry.
    fireEvent.click(screen.getByTestId('live-approval-approve-approval-000101'));
    const gateText = screen.getByTestId('live-approval-confirm-text').textContent ?? '';
    expect(gateText).toContain('approval-000101');
    expect(gateText).toContain('c'.repeat(64));
    expect(decisionCalls).toBe(0);
    fireEvent.click(screen.getByTestId('live-approval-confirm'));
    await settle();
    expect(decisionCalls).toBe(1);
    const decisionCall = calls.find((call) => call.url.endsWith('/decision'));
    expect(decisionCall?.init.method).toBe('POST');
    expect(JSON.parse(String(decisionCall?.init.body))).toEqual({
      decision: 'approve',
      expected_scope_hash: 'c'.repeat(64),
    });
    expect(screen.queryByTestId('live-approval-approval-000101')).toBeNull();
    expect(screen.getByTestId('live-approval-status').textContent).toContain('approval-000101');
  });
});

describe('live cursor retention across reload', () => {
  const CURSOR_KEY = `impkeeper.live.cursor.v1.${golden.project_id}.${golden.task_id}`;
  const BETA_KEY = `impkeeper.live.cursor.v1.${golden.project_id}.task-beta`;

  function storedCursor(cursor: string): string {
    return JSON.stringify({ version: 1, cursor });
  }

  function secondFrameCursor(block: string): string {
    const line = block.split('\n').find((entry) => entry.startsWith('data: '))!;
    return (JSON.parse(line.slice('data: '.length)) as { cursor: string }).cursor;
  }

  it('restores the stored cursor, resumes with the cursor query and never resubmits', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    storage.map.set(CURSOR_KEY, storedCursor('v1.stored-cursor-task-alpha'));
    const { calls, fetchImpl } = apiHarness(() => streamResponse([blocks.third], true));
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    // A reload only asks whether the browser is paired; nothing streams until connected.
    expect(calls.map((call) => call.url)).toEqual(['/api/v1/auth/session']);
    connectForm();
    await settle();
    const streamCall = calls.find((call) => call.url.includes('/events'))!;
    expect(streamCall.url).toBe(
      `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events?cursor=${encodeURIComponent('v1.stored-cursor-task-alpha')}`,
    );
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'restored',
    );
    expect(screen.getByTestId('live-cursor-state').textContent).toContain(
      'Resumed from the stored cursor for this task.',
    );
    expect(screen.getByTestId('live-stream-count').textContent).toContain(
      'cursor retained on this device',
    );
    expect(screen.queryByTestId('live-cursor-error')).toBeNull();
    // Only the frames after the persisted position arrive: no duplicate or gap.
    expect(screen.getAllByTestId(/^live-event-\d+$/)).toHaveLength(1);
    expect(screen.getByTestId('live-event-3')).toBeTruthy();
    expect(storage.map.get(CURSOR_KEY)).toBe(storedCursor('v1.synthetic-cursor-frame-3'));
    const posts = calls.filter((call) => call.init.method === 'POST');
    expect(posts.map((call) => new URL(call.url, 'http://localhost').pathname)).toEqual([
      '/api/v1/auth/enroll',
    ]);
    expect(calls.some((call) => call.url.includes('/control') || call.url.includes('/steer'))).toBe(
      false,
    );
  });

  it('starts fresh without a stored cursor and persists the latest received cursor', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    const { calls, fetchImpl } = apiHarness(() =>
      streamResponse([blocks.first, blocks.second], true),
    );
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    expect(calls.map((call) => call.url)).toEqual(['/api/v1/auth/session']);
    connectForm();
    await settle();
    expect(calls.find((call) => call.url.includes('/events'))!.url).not.toContain('cursor=');
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe('fresh');
    expect(screen.getByTestId('live-cursor-state').textContent).toContain(
      'Fresh stream start; no stored cursor was restored.',
    );
    expect(screen.queryByTestId('live-cursor-error')).toBeNull();
    expect(storage.map.get(CURSOR_KEY)).toBe(storedCursor(secondFrameCursor(blocks.second)));
  });

  it('surfaces a cursor write failure instead of swallowing it', async () => {
    const base = memoryStorage();
    const storage = {
      map: base.map,
      getItem: base.getItem,
      setItem: (key: string, value: string) => {
        if (key === CURSOR_KEY) {
          throw new Error('quota exceeded');
        }
        base.setItem(key, value);
      },
      removeItem: base.removeItem,
    };
    const blocks = goldenFrameBlocks();
    const { fetchImpl } = apiHarness(() => streamResponse([blocks.first], true));
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const error = screen.getByTestId('live-cursor-error');
    expect(error.getAttribute('role')).toBe('alert');
    expect(error.textContent).toContain('Cursor storage rejected: interface_live_cursor');
    expect(base.map.has(CURSOR_KEY)).toBe(false);
  });

  it('ignores malformed stored cursors with a notice and starts fresh', async () => {
    const malformed = [
      '{broken',
      '[]',
      '{"version":1}',
      '{"version":2,"cursor":"v1.stored"}',
      '{"version":1,"cursor":"v1.stored","extra":true}',
      '{"version":1,"cursor":"bad cursor"}',
    ];
    for (const raw of malformed) {
      const storage = memoryStorage();
      storage.map.set(CURSOR_KEY, raw);
      const { calls, fetchImpl } = apiHarness(() => streamResponse([], true));
      render(
        <LiveWorkspace
          storage={storage}
          fetchImpl={fetchImpl}
          sleepImpl={async () => {}}
          initialProject={golden.project_id}
        />,
      );
      connectForm();
      await settle();
      expect(calls.find((call) => call.url.includes('/events'))!.url).not.toContain('cursor=');
      expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
        'fresh',
      );
      expect(screen.getByTestId('live-cursor-error').textContent).toContain(
        'Cursor storage rejected: interface_live_cursor',
      );
      expect(storage.map.get(CURSOR_KEY)).toBe(raw);
      cleanup();
    }
    // A throwing read fails closed with the same notice.
    const storage = memoryStorage();
    storage.map.set(CURSOR_KEY, storedCursor('v1.stored-cursor'));
    const throwing = {
      map: storage.map,
      getItem: (key: string) => {
        if (key === CURSOR_KEY) {
          throw new Error('denied');
        }
        return storage.getItem(key);
      },
      setItem: storage.setItem,
      removeItem: storage.removeItem,
    };
    const { calls, fetchImpl } = apiHarness(() => streamResponse([], true));
    render(
      <LiveWorkspace
        storage={throwing}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(calls.find((call) => call.url.includes('/events'))!.url).not.toContain('cursor=');
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe('fresh');
    expect(screen.getByTestId('live-cursor-error').textContent).toContain(
      'Cursor storage rejected: interface_live_cursor',
    );
  });

  it('clears the stored cursor on resync and terminal refusals and keeps it on disconnect', async () => {
    const blocks = goldenFrameBlocks();

    // Resync (retention floor moved) clears the stored cursor.
    const resyncStorage = memoryStorage();
    resyncStorage.map.set(CURSOR_KEY, storedCursor('v1.stale-cursor'));
    const resyncHarness = apiHarness((_call, streamCalls) => {
      if (streamCalls === 1) {
        return streamResponse([blocks.first]);
      }
      return jsonResponse(409, { error: 'resync_required', min_seq: 5 });
    });
    render(
      <LiveWorkspace
        storage={resyncStorage}
        fetchImpl={resyncHarness.fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle(60);
    expect(screen.getByTestId('live-stream-phase').getAttribute('data-phase')).toBe('resync');
    expect(resyncStorage.map.has(CURSOR_KEY)).toBe(false);
    expect(screen.getByTestId('live-stream-count').textContent).not.toContain(
      'cursor retained on this device',
    );
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'cleared',
    );
    expect(screen.getByTestId('live-cursor-state').textContent).toContain(
      'Stored cursor cleared; the next stream will start fresh.',
    );
    expect(screen.queryByTestId('live-cursor-error')).toBeNull();
    cleanup();

    // Terminal refusals (including invalid_cursor and cursor_binding_mismatch) clear it.
    const refusals: Array<[number, string]> = [
      [400, 'invalid_cursor'],
      [403, 'cursor_binding_mismatch'],
      [400, 'invalid_query'],
    ];
    for (const [status, error] of refusals) {
      const storage = memoryStorage();
      storage.map.set(CURSOR_KEY, storedCursor('v1.rejected-cursor'));
      const { fetchImpl } = apiHarness(() => jsonResponse(status, { error }));
      render(
        <LiveWorkspace
          storage={storage}
          fetchImpl={fetchImpl}
          sleepImpl={async () => {}}
          initialProject={golden.project_id}
        />,
      );
      connectForm();
      await settle();
      expect(screen.getByTestId('live-stream-phase').getAttribute('data-phase')).toBe('failed');
      expect(storage.map.has(CURSOR_KEY)).toBe(false);
      expect(screen.getByTestId('live-stream-count').textContent).not.toContain(
        'cursor retained on this device',
      );
      expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
        'cleared',
      );
      expect(screen.getByTestId('live-cursor-state').textContent).toContain(
        'Stored cursor cleared; the next stream will start fresh.',
      );
      expect(screen.queryByTestId('live-cursor-error')).toBeNull();
      // A rejected cursor says what happened and what to do next.
      const failed = screen.getByTestId('live-stream-failed').textContent;
      if (error === 'invalid_cursor' || error === 'cursor_binding_mismatch') {
        expect(failed).toContain('Stored stream position no longer matches this service.');
        expect(failed).toContain('Choose Restart stream');
      } else {
        expect(failed).not.toContain('Stored stream position');
      }
      cleanup();
    }

    // An ended session clears it too and leaves the connected view.
    const endedStorage = memoryStorage();
    endedStorage.map.set(CURSOR_KEY, storedCursor('v1.rejected-cursor'));
    const ended = apiHarness(() => jsonResponse(401, { error: 'session expired or revoked' }));
    render(
      <LiveWorkspace
        storage={endedStorage}
        fetchImpl={ended.fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-session-ended')).toBeTruthy();
    expect(endedStorage.map.has(CURSOR_KEY)).toBe(false);
    cleanup();

    // A plain disconnect keeps the stored cursor for the next explicit connect.
    const keepStorage = memoryStorage();
    const blocksForKeep = goldenFrameBlocks();
    const { fetchImpl } = apiHarness(() => streamResponse([blocksForKeep.first], true));
    render(
      <LiveWorkspace
        storage={keepStorage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const saved = keepStorage.map.get(CURSOR_KEY);
    expect(saved).toBe(storedCursor(secondFrameCursor(blocksForKeep.first)));
    fireEvent.click(screen.getByTestId('live-disconnect'));
    await settle();
    expect(keepStorage.map.get(CURSOR_KEY)).toBe(saved);
  });

  it('surfaces a failed clear instead of claiming the cursor was removed', async () => {
    const base = memoryStorage();
    base.map.set(CURSOR_KEY, storedCursor('v1.stale-cursor'));
    const storage = {
      map: base.map,
      getItem: base.getItem,
      setItem: base.setItem,
      removeItem: (key: string) => {
        if (key === CURSOR_KEY) {
          throw new Error('denied');
        }
        base.removeItem(key);
      },
    };
    const { fetchImpl } = apiHarness(() =>
      jsonResponse(409, { error: 'resync_required', min_seq: 4 }),
    );
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    expect(screen.getByTestId('live-stream-phase').getAttribute('data-phase')).toBe('resync');
    expect(screen.getByTestId('live-cursor-error').textContent).toContain(
      'Cursor storage rejected: interface_live_cursor',
    );
    expect(base.map.get(CURSOR_KEY)).toBe(storedCursor('v1.stale-cursor'));
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).not.toBe(
      'cleared',
    );
    expect(screen.getByTestId('live-cursor-state').textContent).not.toContain(
      'Stored cursor cleared; the next stream will start fresh.',
    );
  });

  it('does not claim a rejected cursor was cleared when clearing failed', async () => {
    const base = memoryStorage();
    base.map.set(CURSOR_KEY, storedCursor('v1.rejected-cursor'));
    const storage = {
      ...base,
      removeItem: () => {
        throw new Error('denied');
      },
    };
    const { fetchImpl } = apiHarness(() => jsonResponse(400, { error: 'invalid_cursor' }));
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const failed = screen.getByTestId('live-stream-failed').textContent;
    expect(failed).toContain('Stored stream position no longer matches this service.');
    expect(failed).toContain('could not be cleared');
    expect(failed).not.toContain('It was cleared');
  });

  it('keeps the task list and event list in labelled, focusable scroll boxes', async () => {
    const { fetchImpl } = apiHarness(() => streamResponse([goldenFrameBlocks().first], true));
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    for (const [id, label] of [
      ['live-task-list', 'Tasks'],
      ['live-events', 'Recorded events'],
    ]) {
      const list = screen.getByTestId(id!);
      expect(list.getAttribute('tabindex')).toBe('0');
      expect(list.getAttribute('aria-label')).toBe(label);
    }
  });

  it('keeps cursors scoped per project and task across task switches', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    storage.map.set(BETA_KEY, storedCursor('v1.beta-cursor'));
    const betaFrame = `id: 1\nevent: task_event\ndata: ${JSON.stringify({
      contract_version: 18,
      cursor: 'v1.beta-frame-1',
      event: {
        seq: 1,
        project_id: golden.project_id,
        task_id: 'task-beta',
        type: 'task_created',
        payload: { project_id: golden.project_id, task_id: 'task-beta' },
        state_version: 1,
        created_at: 1767225600,
        schema_version: 1,
      },
    })}\n\n`;
    const { calls, fetchImpl } = apiHarness((call) => {
      if (call.url.includes('/tasks/task-beta/events')) {
        return streamResponse([betaFrame], true);
      }
      return streamResponse([blocks.first], true);
    });
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const alphaCall = calls.find((call) => call.url.includes(`/tasks/${golden.task_id}/events`))!;
    expect(alphaCall.url).not.toContain('cursor=');
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe('fresh');
    expect(storage.map.get(BETA_KEY)).toBe(storedCursor('v1.beta-cursor'));

    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    await settle();
    const betaCall = calls.find((call) => call.url.includes('/tasks/task-beta/events'))!;
    expect(betaCall.url).toContain(`?cursor=${encodeURIComponent('v1.beta-cursor')}`);
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'restored',
    );
    expect(storage.map.get(BETA_KEY)).toBe(storedCursor('v1.beta-frame-1'));
    expect(storage.map.get(CURSOR_KEY)).toBe(storedCursor(secondFrameCursor(blocks.first)));

    // Switching back to task-alpha never inherits task-beta's cursor.
    fireEvent.click(screen.getByTestId('live-task-task-alpha'));
    await settle();
    const alphaCalls = calls.filter((call) => call.url.includes(`/tasks/${golden.task_id}/events`));
    const lastAlpha = alphaCalls[alphaCalls.length - 1]!;
    expect(lastAlpha.url).toContain(
      `?cursor=${encodeURIComponent(secondFrameCursor(blocks.first))}`,
    );
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'restored',
    );
    expect(storage.map.get(CURSOR_KEY)).toBe(storedCursor(secondFrameCursor(blocks.first)));
  });

  it('keeps cursors scoped per project across project switches', async () => {
    const storage = memoryStorage();
    const blocks = goldenFrameBlocks();
    const FIRST_KEY = `impkeeper.live.cursor.v1.${golden.project_id}.${golden.task_id}`;
    const SECOND_PROJECT = 'project-beta';
    const SECOND_KEY = `impkeeper.live.cursor.v1.${SECOND_PROJECT}.${golden.task_id}`;
    storage.map.set(FIRST_KEY, storedCursor('v1.first-project-cursor'));
    storage.map.set(SECOND_KEY, storedCursor('v1.second-project-cursor'));
    const betaFrame = `id: 1\nevent: task_event\ndata: ${JSON.stringify({
      contract_version: 18,
      cursor: 'v1.beta-project-frame-1',
      event: {
        seq: 1,
        project_id: SECOND_PROJECT,
        task_id: golden.task_id,
        type: 'task_created',
        payload: { project_id: SECOND_PROJECT, task_id: golden.task_id },
        state_version: 1,
        created_at: 1767225600,
        schema_version: 1,
      },
    })}\n\n`;
    const { calls, fetchImpl } = apiHarness((call) => {
      if (call.url.includes(`/projects/${SECOND_PROJECT}/`)) {
        return streamResponse([betaFrame], true);
      }
      return streamResponse([blocks.first], true);
    });
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    const firstCall = calls.find((call) =>
      call.url.includes(`/projects/${golden.project_id}/tasks/${golden.task_id}/events`),
    )!;
    expect(firstCall.url).toContain(`?cursor=${encodeURIComponent('v1.first-project-cursor')}`);
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'restored',
    );
    expect(storage.map.get(FIRST_KEY)).toBe(storedCursor(secondFrameCursor(blocks.first)));
    expect(storage.map.get(SECOND_KEY)).toBe(storedCursor('v1.second-project-cursor'));

    // A different project never inherits this project's cursor and resumes from its own key.
    fireEvent.click(screen.getByTestId('live-disconnect'));
    await settle();
    connectForm(SECOND_PROJECT);
    await settle();
    const secondCall = calls.find((call) =>
      call.url.includes(`/projects/${SECOND_PROJECT}/tasks/${golden.task_id}/events`),
    )!;
    expect(secondCall.url).toContain(`?cursor=${encodeURIComponent('v1.second-project-cursor')}`);
    expect(screen.getByTestId('live-cursor-state').getAttribute('data-cursor-state')).toBe(
      'restored',
    );
    expect(storage.map.get(SECOND_KEY)).toBe(storedCursor('v1.beta-project-frame-1'));
    expect(storage.map.get(FIRST_KEY)).toBe(storedCursor(secondFrameCursor(blocks.first)));
  });
});

describe('live stream anchoring', () => {
  const ROW = 100;
  const VIEW = 150;
  const tops = new WeakMap<Element, number>();
  const names = ['scrollHeight', 'clientHeight', 'scrollTop'] as const;

  // jsdom has no layout: give ordered lists a fixed row height and viewport.
  beforeEach(() => {
    Object.defineProperties(HTMLOListElement.prototype, {
      scrollHeight: {
        configurable: true,
        get(this: HTMLOListElement) {
          return this.children.length * ROW;
        },
      },
      clientHeight: { configurable: true, get: () => VIEW },
      scrollTop: {
        configurable: true,
        get(this: HTMLOListElement) {
          return tops.get(this) ?? 0;
        },
        set(this: HTMLOListElement, value: number) {
          tops.set(this, Math.max(0, Math.min(value, this.children.length * ROW - VIEW)));
        },
      },
    });
  });
  afterEach(() => {
    for (const name of names) {
      delete (HTMLOListElement.prototype as unknown as Record<string, unknown>)[name];
    }
  });

  function frame(
    seq: number,
    taskId = golden.task_id,
    type = 'task_created',
    payload: Record<string, unknown> = { project_id: golden.project_id, task_id: taskId },
  ): string {
    return `id: ${seq}\nevent: task_event\ndata: ${JSON.stringify({
      contract_version: 18,
      cursor: `v1.anchor-${taskId}-${seq}`,
      event: {
        seq,
        project_id: golden.project_id,
        task_id: taskId,
        type,
        payload,
        state_version: seq,
        created_at: 1767225600,
        schema_version: 1,
      },
    })}\n\n`;
  }

  function openStream() {
    const queue: string[] = [];
    let waiting: ((result: unknown) => void) | null = null;
    const chunk = (text: string) => ({ done: false, value: new TextEncoder().encode(text) });
    const response = {
      ...streamResponse([]),
      body: {
        getReader: () => ({
          read: () =>
            queue.length > 0
              ? Promise.resolve(chunk(queue.shift()!))
              : new Promise((resolve) => {
                  waiting = resolve;
                }),
        }),
      },
    };
    const push = async (text: string) => {
      if (waiting) {
        waiting(chunk(text));
        waiting = null;
      } else {
        queue.push(text);
      }
      await settle();
    };
    // Ends the pending read, as a dropped connection does.
    const drop = async () => {
      waiting!({ done: true, value: undefined });
      waiting = null;
      await settle(60);
    };
    return { response, push, drop };
  }

  async function renderStream(resultFactory?: (seq: number) => unknown) {
    const streams: Array<ReturnType<typeof openStream>> = [];
    const { calls, fetchImpl } = apiHarness(() => {
      const stream = openStream();
      streams.push(stream);
      return stream.response;
    }, resultFactory);
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    await streams[0]!.push(frame(1) + frame(2) + frame(3));
    return Object.assign(streams, { calls });
  }

  const list = () => screen.getByTestId('live-events');
  const jump = () => screen.getByRole('button', { name: 'Jump to latest' });
  const readerScrollsTo = (top: number) => {
    list().scrollTop = top;
    fireEvent.scroll(list());
  };

  it('follows the latest event until the reader scrolls up, then holds position', async () => {
    const streams = await renderStream();
    expect(list().scrollTop).toBe(150);
    expect(jump().getAttribute('aria-disabled')).toBe('true');

    await streams[0]!.push(frame(4));
    expect(list().scrollTop).toBe(250);

    readerScrollsTo(40);
    expect(jump().getAttribute('aria-disabled')).toBe('false');
    await streams[0]!.push(frame(5));
    expect(list().scrollTop).toBe(40);
  });

  it('holds position when an event lands before the scroll event is delivered', async () => {
    const streams = await renderStream();
    list().scrollTop = 40;
    await streams[0]!.push(frame(4));
    expect(list().scrollTop).toBe(40);
    expect(jump().getAttribute('aria-disabled')).toBe('false');
  });

  it('restores following on Jump to latest and on scrolling back to the end', async () => {
    const streams = await renderStream();
    readerScrollsTo(0);
    jump().focus();
    fireEvent.click(jump());
    expect(list().scrollTop).toBe(150);
    expect(document.activeElement).toBe(jump());
    await streams[0]!.push(frame(4));
    expect(list().scrollTop).toBe(250);

    readerScrollsTo(0);
    readerScrollsTo(250);
    await streams[0]!.push(frame(5));
    expect(list().scrollTop).toBe(350);
  });

  it('does not take focus when events arrive', async () => {
    const streams = await renderStream();
    readerScrollsTo(0);
    screen.getByTestId('live-draft').focus();
    await streams[0]!.push(frame(4));
    expect(document.activeElement).toBe(screen.getByTestId('live-draft'));
  });

  it('starts at the latest again after a task switch and a stream restart', async () => {
    const streams = await renderStream();
    readerScrollsTo(0);
    fireEvent.click(screen.getByTestId('live-task-task-beta'));
    await settle();
    await streams[1]!.push([1, 2, 3].map((seq) => frame(seq, 'task-beta')).join(''));
    expect(list().scrollTop).toBe(150);
    expect(jump().getAttribute('aria-disabled')).toBe('true');

    readerScrollsTo(0);
    fireEvent.click(screen.getByTestId('live-restart-stream'));
    await settle();
    await streams[2]!.push([1, 2, 3].map((seq) => frame(seq, 'task-beta')).join(''));
    expect(list().scrollTop).toBe(150);
    expect(jump().getAttribute('aria-disabled')).toBe('true');
  });

  const effect = (seq: number, state: string, idemKey: unknown, effectId: unknown = idemKey) =>
    frame(seq, golden.task_id, `effect_${state}`, {
      idem_key: idemKey,
      effect_id: effectId,
      reason: 'secret free text',
    });
  const entry = (seq: number) => screen.getByTestId(`live-effect-${seq}`);
  const toggleOf = (seq: number) => within(entry(seq)).getByRole('button');
  const rows = () => [...list().children].map((row) => row.getAttribute('data-testid'));

  it('groups interleaved effect events into one entry each with the latest state', async () => {
    const streams = await renderStream();
    await streams[0]!.push(
      effect(4, 'prepared', 'key-a') +
        effect(5, 'prepared', 'key-b') +
        effect(6, 'dispatched', 'key-a') +
        effect(7, 'uncertain', 'key-b') +
        effect(8, 'confirmed', 'key-a') +
        effect(9, 'reconciled', 'key-b'),
    );
    expect(rows().slice(3)).toEqual(['live-effect-4', 'live-effect-5']);
    expect(toggleOf(4).textContent).toBe('#4Effect confirmed3 events');
    expect(toggleOf(5).textContent).toBe('#5Effect reconciled3 events');
    expect(list().textContent).not.toMatch(/key-a|key-b|secret free text/);
  });

  it('expands an entry to its events in order and keeps it across new events', async () => {
    const streams = await renderStream();
    await streams[0]!.push(effect(4, 'prepared', 'key-a') + effect(5, 'dispatched', 'key-a'));
    const toggle = toggleOf(4);
    const events = () => document.getElementById(toggle.getAttribute('aria-controls')!)!;
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(events().hidden).toBe(true);

    toggle.focus();
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(events().hidden).toBe(false);
    await streams[0]!.push(effect(6, 'compensated', 'key-a'));
    expect(toggleOf(4)).toBe(toggle);
    expect(document.activeElement).toBe(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect([...events().children].map((row) => row.textContent)).toEqual([
      '#4Effect prepared',
      '#5Effect dispatched',
      '#6Effect compensated',
    ]);
    fireEvent.click(toggle);
    expect(events().hidden).toBe(true);
  });

  it('leaves events with a missing or malformed id as ordinary rows', async () => {
    const streams = await renderStream();
    const bad: unknown[] = [null, '', 7, 'x'.repeat(1025), 'a\nb', 'key-[REDACTED]'];
    await streams[0]!.push(
      bad.map((id, index) => effect(4 + index, 'prepared', id, 'effect')).join('') +
        bad.map((id, index) => effect(10 + index, 'prepared', 'key', id)).join(''),
    );
    expect(rows()).toEqual(Array.from({ length: 15 }, (_, index) => `live-event-${index + 1}`));
    expect(within(list()).queryAllByRole('button')).toHaveLength(0);
  });

  it('keeps one open entry across a cursor reconnect', async () => {
    const streams = await renderStream();
    await streams[0]!.push(effect(4, 'prepared', 'key-a'));
    const toggle = toggleOf(4);
    fireEvent.click(toggle);

    await streams[0]!.drop();
    expect(streams).toHaveLength(2);
    expect(streams.calls.filter((call) => call.url.includes('/events')).at(-1)!.url).toContain(
      `cursor=${encodeURIComponent(`v1.anchor-${golden.task_id}-4`)}`,
    );
    await streams[1]!.push(effect(5, 'confirmed', 'key-a'));
    expect(rows().slice(3)).toEqual(['live-effect-4']);
    expect(toggleOf(4)).toBe(toggle);
    expect(toggle.textContent).toBe('#4Effect confirmed2 events');
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
  });

  const toolResult = (seq: number, report: unknown) =>
    jsonResponse(200, {
      contract_version: 18,
      project_id: golden.project_id,
      task_id: golden.task_id,
      seq,
      report,
    });
  const resultOf = (seq: number) => within(entry(seq)).getByTestId('live-effect-result');

  it('loads a confirmed result only when the entry is opened and renders it as text', async () => {
    let finish: (response: unknown) => void = () => {};
    const streams = await renderStream(() => new Promise((resolve) => (finish = resolve)));
    const requests = () => streams.calls.filter((call) => call.url.includes('/results/'));
    await streams[0]!.push(effect(4, 'prepared', 'key-a') + effect(5, 'confirmed', 'key-a'));
    expect(requests()).toHaveLength(0);

    const before = streams.calls.length;
    fireEvent.click(toggleOf(4));
    await settle();
    expect(resultOf(4).textContent).toBe('Loading result…');
    finish(toolResult(5, { test: 'tests::parses', file: 'src/lib.rs', line: 7 }));
    await settle();
    expect(resultOf(4).textContent).toBe('Testtests::parsesFilesrc/lib.rsLine7');
    expect(streams.calls.slice(before).map((call) => [call.init.method, call.url])).toEqual([
      ['GET', `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/results/5`],
    ]);

    fireEvent.click(toggleOf(4));
    fireEvent.click(toggleOf(4));
    await settle();
    expect(requests()).toHaveLength(1);
  });

  it('loads the result when the confirmation reaches an entry that is already open', async () => {
    const streams = await renderStream((seq) =>
      toolResult(seq, { test: 't', file: 'f.rs', line: 1 }),
    );
    await streams[0]!.push(effect(4, 'prepared', 'key-a'));
    fireEvent.click(toggleOf(4));
    expect(resultOf(4).textContent).toBe('No confirmed result.');
    await streams[0]!.push(effect(5, 'confirmed', 'key-a'));
    await settle();
    expect(resultOf(4).textContent).toBe('TesttFilef.rsLine1');
  });

  it('shows refused and failed result loads and retries only after reopening', async () => {
    let failures = 0;
    const streams = await renderStream((seq) => {
      if (seq === 4) {
        return jsonResponse(409, { error: 'result_unsupported' });
      }
      failures += 1;
      return failures === 1
        ? jsonResponse(503, { error: 'source_unavailable' })
        : toolResult(seq, { test: 't', file: '<img src=x>', line: 1 });
    });
    await streams[0]!.push(effect(4, 'confirmed', 'key-a') + effect(5, 'confirmed', 'key-b'));
    fireEvent.click(toggleOf(4));
    fireEvent.click(toggleOf(5));
    await settle();
    expect(resultOf(4).textContent).toBe('This result cannot be shown here.');
    expect(resultOf(5).textContent).toMatch(/^Result not loaded: .*open the entry to try again\.$/);
    expect(failures).toBe(1);

    fireEvent.click(toggleOf(5));
    fireEvent.click(toggleOf(5));
    await settle();
    expect(failures).toBe(2);
    // A response outside the contract is never rendered.
    expect(resultOf(5).textContent).toMatch(/^Result not loaded:/);
    expect(list().querySelector('img')).toBeNull();
  });

  const retryHint = 'Close and open the entry to try again.';

  it.each([
    [
      'an unreachable API',
      () => Promise.reject(new TypeError('offline')),
      'The product API is not reachable',
    ],
    ['an invalid response', () => jsonResponse(200, {}), 'Unexpected product API response'],
  ])('names %s when a result load fails', async (_name, respond, label) => {
    const streams = await renderStream(respond);
    await streams[0]!.push(effect(4, 'confirmed', 'key-a'));
    fireEvent.click(toggleOf(4));
    await settle();
    expect(resultOf(4).textContent).toBe(`Result not loaded: ${label}. ${retryHint}`);
  });

  it('retries a load that failed while the entry was closed when it is opened again', async () => {
    let attempts = 0;
    let fail = () => {};
    const streams = await renderStream((seq) => {
      attempts += 1;
      return attempts === 1
        ? new Promise((_resolve, reject) => {
            fail = () => reject(new TypeError('offline'));
          })
        : toolResult(seq, { test: 't', file: 'f.rs', line: 1 });
    });
    await streams[0]!.push(effect(4, 'confirmed', 'key-a'));
    fireEvent.click(toggleOf(4));
    await settle();
    fireEvent.click(toggleOf(4));
    fail();
    await settle();
    expect(attempts).toBe(1);

    fireEvent.click(toggleOf(4));
    await settle();
    expect(attempts).toBe(2);
    expect(resultOf(4).textContent).toBe('TesttFilef.rsLine1');
  });

  it('keeps effects with different ids apart and does not duplicate entries on replay', async () => {
    const streams = await renderStream();
    const effects =
      effect(4, 'prepared', 'key-a', 'same') +
      effect(5, 'rejected', 'key-b', 'same') +
      effect(6, 'prepared', 'key-a', 'other');
    await streams[0]!.push(effects);
    expect(rows().slice(3)).toEqual(['live-effect-4', 'live-effect-5', 'live-effect-6']);

    fireEvent.click(screen.getByTestId('live-restart-stream'));
    await settle();
    await streams[1]!.push(frame(1) + frame(2) + frame(3) + effects);
    expect(rows().slice(3)).toEqual(['live-effect-4', 'live-effect-5', 'live-effect-6']);
  });
});

describe('live Workbench layout', () => {
  async function connected(storage = memoryStorage()) {
    const harness = apiHarness(() => streamResponse([], true));
    const view = render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={harness.fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    connectForm();
    await settle();
    return { ...harness, ...view, storage };
  }
  const toggle = (name: string) => screen.getByRole('button', { name: `Toggle ${name} panel` });
  const left = () => document.getElementById('live-left-pane')!;
  const right = () => document.getElementById('live-right-pane')!;

  it('shows a plain connect form without panes before connecting', () => {
    render(<LiveWorkspace storage={memoryStorage()} initialProject={golden.project_id} />);
    expect(screen.getByTestId('live-connect-form')).toBeTruthy();
    expect(left()).toBeNull();
    expect(screen.queryByTestId('live-goto-emergency')).toBeNull();
  });

  it('collapses panes without losing input or restarting the stream', async () => {
    const { calls } = await connected();
    fireEvent.change(screen.getByTestId('live-draft'), { target: { value: 'kept draft' } });
    fireEvent.change(screen.getByTestId('live-steer-note-input'), {
      target: { value: 'kept note' },
    });
    const requests = calls.length;
    for (const [name, pane, id] of [
      ['tasks', left, 'live-left-pane'],
      ['inspector', right, 'live-right-pane'],
    ] as const) {
      expect(toggle(name).getAttribute('aria-controls')).toBe(id);
      expect(toggle(name).getAttribute('aria-expanded')).toBe('true');
      fireEvent.click(toggle(name));
      expect(toggle(name).getAttribute('aria-expanded')).toBe('false');
      expect(pane().hidden).toBe(true);
      fireEvent.click(toggle(name));
      expect(pane().hidden).toBe(false);
    }
    await settle();
    expect(screen.getByTestId<HTMLTextAreaElement>('live-draft').value).toBe('kept draft');
    expect(screen.getByTestId<HTMLInputElement>('live-steer-note-input').value).toBe('kept note');
    expect(calls).toHaveLength(requests);
  });

  it('keeps approvals and emergency stop visible and reopens the inspector on request', async () => {
    const { calls } = await connected();
    const requests = calls.length;
    for (const [testId, heading, label] of [
      ['live-goto-approvals', 'Approval inbox', 'Approvals: not loaded'],
      ['live-goto-emergency', 'Emergency stop', 'Emergency stop: not loaded'],
    ] as const) {
      fireEvent.click(toggle('inspector'));
      const goto = screen.getByTestId(testId);
      expect(right().contains(goto)).toBe(false);
      expect(goto.textContent).toBe(label);
      fireEvent.click(goto);
      expect(right().hidden).toBe(false);
      expect(document.activeElement).toBe(screen.getByRole('heading', { name: heading }));
    }
    expect(calls).toHaveLength(requests);
  });

  it('resizes by keyboard, persists only panel fields and restores them', async () => {
    const storage = memoryStorage();
    storage.setItem(
      LAYOUT_STORAGE_KEY,
      serializeLayoutState({ ...defaultLayoutState(), family: 'ion' }),
    );
    const first = await connected(storage);
    fireEvent.keyDown(screen.getByRole('separator', { name: 'Resize tasks panel' }), {
      key: 'End',
    });
    fireEvent.keyDown(screen.getByRole('separator', { name: 'Resize inspector panel' }), {
      key: 'Home',
    });
    fireEvent.click(toggle('tasks'));
    const stored = parseLayoutState(storage.getItem(LAYOUT_STORAGE_KEY));
    expect(stored.error).toBeNull();
    expect(stored.state.family).toBe('ion');
    expect(stored.state.panels).toEqual({
      leftWidth: PANEL_BOUNDS.left.max,
      rightWidth: PANEL_BOUNDS.right.min,
      leftCollapsed: true,
      rightCollapsed: false,
    });
    first.unmount();
    await connected(storage);
    expect(left().hidden).toBe(true);
    expect(
      screen
        .getByRole('separator', { name: 'Resize inspector panel' })
        .getAttribute('aria-valuenow'),
    ).toBe(String(PANEL_BOUNDS.right.min));
  });

  it('falls back to the default panels and reports an invalid stored layout', async () => {
    const storage = memoryStorage();
    storage.setItem(LAYOUT_STORAGE_KEY, '{');
    await connected(storage);
    expect(screen.getByTestId('live-layout-error').textContent).toContain('interface_layout_state');
    expect(left().hidden).toBe(false);
    expect(storage.getItem(LAYOUT_STORAGE_KEY)).toBe('{');
  });

  it('keeps errors outside the panes and the layout usable when storage refuses writes', async () => {
    const storage = memoryStorage();
    const refusing = {
      ...storage,
      setItem: () => {
        throw new Error('quota');
      },
    };
    const denied = (async (input: unknown) =>
      String(input).endsWith('/api/v1/auth/enroll')
        ? jsonResponse(200, { session_id: 's', cookie_value: 'c', csrf_token: CSRF })
        : jsonResponse(403, { error: 'project not allowed' })) as unknown as typeof fetch;
    render(
      <LiveWorkspace storage={refusing} fetchImpl={denied} initialProject={golden.project_id} />,
    );
    connectForm();
    await settle();
    fireEvent.click(toggle('tasks'));
    expect(left().hidden).toBe(true);
    expect(left().contains(screen.getByTestId('live-error'))).toBe(false);
  });
});

describe('ended session on a second device', () => {
  const REVOKED = { error: 'session expired or revoked' };

  function mount(fetchImpl: typeof fetch, storage = memoryStorage()) {
    render(
      <LiveWorkspace
        storage={storage}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    return storage;
  }

  function expectEnded(label: string) {
    const banner = screen.getByTestId('live-session-ended');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain(label);
    expect(banner.textContent).toContain('new one-time enrollment token');
    expect(document.activeElement).toBe(banner);
    expect(screen.getByTestId('live-connect-form')).toBeTruthy();
    expect(screen.queryByTestId('live-task-list')).toBeNull();
    expect((screen.getByTestId('live-project-input') as HTMLInputElement).value).toBe(
      golden.project_id,
    );
    expect((screen.getByTestId('live-token-input') as HTMLInputElement).value).toBe('');
  }

  it('leaves the view when the stream is refused and replays everything after re-enrollment', async () => {
    const blocks = goldenFrameBlocks();
    const { calls, fetchImpl } = apiHarness((_call, streamCalls) => {
      if (streamCalls === 1) {
        return streamResponse([blocks.first]);
      }
      return streamCalls === 2
        ? jsonResponse(401, REVOKED)
        : streamResponse([blocks.first, blocks.second], true);
    });
    const storage = mount(fetchImpl);
    connectForm();
    await settle(60);
    expectEnded('Session expired or revoked');
    expect([...storage.map.keys()].filter((key) => key.includes('.cursor.'))).toEqual([]);
    // Nothing keeps asking once the session is gone.
    const sent = calls.length;
    await settle();
    expect(calls).toHaveLength(sent);

    connectForm();
    await settle(60);
    expect(screen.queryByTestId('live-session-ended')).toBeNull();
    expect(screen.getByTestId('live-event-1')).toBeTruthy();
    expect(screen.getByTestId('live-event-2')).toBeTruthy();
    expect(calls.filter((call) => call.url.includes('/events')).at(-1)!.url).not.toContain(
      'cursor=',
    );
  });

  it('keeps both drafts and never resubmits when a write is refused', async () => {
    const harness = apiHarness(() => streamResponse([], true));
    const posts: string[] = [];
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/tasks') && init.method === 'POST') {
        posts.push(url);
        return jsonResponse(401, { error: 'authentication required' });
      }
      return harness.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    mount(fetchImpl);
    connectForm();
    await settle();
    const type = (testId: string, value: string) =>
      fireEvent.change(screen.getByTestId(testId), { target: { value } });
    const click = async (testId: string) => {
      fireEvent.click(screen.getByTestId(testId));
      await settle();
    };
    type('live-draft', 'note for later');
    type('live-task-id-input', 'task-new');
    type('live-goal-input', 'Cite the failing test.');
    await click('live-submit-review');
    await click('live-submit-confirm');
    expectEnded('Not signed in');

    connectForm();
    await settle();
    expect((screen.getByTestId('live-goal-input') as HTMLInputElement).value).toBe(
      'Cite the failing test.',
    );
    expect((screen.getByTestId('live-draft') as HTMLTextAreaElement).value).toBe('note for later');
    expect(screen.queryByTestId('live-submit-confirm')).toBeNull();
    expect(posts).toHaveLength(1);
  });

  it('ignores a refusal that belongs to an earlier connection', async () => {
    const harness = apiHarness(() => streamResponse([], true));
    let answerOld: (value: unknown) => void = () => {};
    let hold = false;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (hold && url.endsWith('/approvals')) {
        hold = false;
        return new Promise((resolve) => {
          answerOld = resolve;
        });
      }
      return harness.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    mount(fetchImpl);
    connectForm();
    await settle();
    hold = true;
    fireEvent.click(screen.getByTestId('live-approval-load'));
    await settle();
    fireEvent.click(screen.getByTestId('live-disconnect'));
    connectForm();
    await settle();
    await act(async () => {
      answerOld(jsonResponse(401, REVOKED));
    });
    await settle();
    expect(screen.queryByTestId('live-session-ended')).toBeNull();
    expect(screen.getByTestId('live-task-list')).toBeTruthy();
  });

  const click = async (testId: string) => {
    fireEvent.click(screen.getByTestId(testId));
    await settle();
  };

  const type = (testId: string, value: string) =>
    fireEvent.change(screen.getByTestId(testId), { target: { value } });

  /** A response the test releases when it wants to. */
  function held() {
    let release: (value: unknown) => void = () => {};
    let fail: (reason: unknown) => void = () => {};
    const promise = new Promise((resolve, reject) => {
      release = resolve;
      fail = reject;
    });
    return { promise, release, fail };
  }

  /** A live stream that delivers further chunks when the test sends them. */
  function openStream() {
    const reads: ((value: unknown) => void)[] = [];
    const response = {
      ...streamResponse([]),
      body: { getReader: () => ({ read: () => new Promise((resolve) => reads.push(resolve)) }) },
    };
    const send = (chunk: string) =>
      reads.shift()!({ done: false, value: new TextEncoder().encode(chunk) });
    return { response, send };
  }

  it('shows nothing of the ended stream after connecting to another project', async () => {
    const harness = apiHarness((_call, streamCalls) => {
      if (streamCalls === 1) {
        return streamResponse([goldenFrameBlocks().first]);
      }
      return streamCalls === 2 ? jsonResponse(401, REVOKED) : streamResponse([], true);
    });
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/projects/other/tasks')) {
        return jsonResponse(200, { ...golden.task_list, project_id: 'other' });
      }
      return harness.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    mount(fetchImpl);
    connectForm();
    await settle(60);
    expectEnded('Session expired or revoked');

    // Stale rows would be on screen only until the new stream starts.
    const touched: Node[] = [];
    const collect = (records: MutationRecord[]) =>
      touched.push(...records.flatMap((record) => [...record.addedNodes, ...record.removedNodes]));
    const observer = new MutationObserver(collect);
    observer.observe(document.body, { childList: true, subtree: true });
    connectForm('other');
    await settle(60);
    collect(observer.takeRecords());
    observer.disconnect();
    expect(screen.getByTestId('live-task-list')).toBeTruthy();
    const stale = '[data-testid="live-event-1"]';
    expect(
      touched.filter(
        (node) => node instanceof Element && (node.matches(stale) || node.querySelector(stale)),
      ),
    ).toEqual([]);
  });

  it('stores no cursor from a frame that arrives after a read ended the session', async () => {
    const stream = openStream();
    const harness = apiHarness(() => stream.response);
    const approvals = held();
    const fetchImpl = (async (url: string, init: RequestInit = {}) =>
      url.endsWith('/approvals')
        ? approvals.promise
        : harness.fetchImpl(url, init)) as unknown as typeof fetch;
    const storage = mount(fetchImpl);
    connectForm();
    await settle();
    await click('live-approval-load');
    await act(async () => {
      approvals.release(jsonResponse(401, REVOKED));
      for (let index = 0; index < 10; index += 1) {
        await Promise.resolve();
      }
      stream.send(goldenFrameBlocks().first);
      for (let index = 0; index < 10; index += 1) {
        await Promise.resolve();
      }
    });
    await settle();
    expectEnded('Session expired or revoked');
    expect([...storage.map.keys()].filter((key) => key.includes('.cursor.'))).toEqual([]);
  });

  async function mountForSubmit(
    post: () => unknown,
    stream: ReturnType<typeof openStream> | null = null,
  ) {
    const harness = apiHarness(() => stream?.response ?? streamResponse([], true));
    const approvals = held();
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/tasks') && init.method === 'POST') {
        return post();
      }
      if (url.endsWith('/approvals')) {
        return approvals.promise;
      }
      return harness.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    mount(fetchImpl);
    connectForm();
    await settle();
    type('live-task-id-input', 'task-new');
    type('live-goal-input', 'Cite the failing test.');
    await click('live-submit-review');
    await click('live-submit-confirm');
    const endSession = async () => {
      await click('live-approval-load');
      await act(async () => {
        approvals.release(jsonResponse(401, REVOKED));
      });
      await settle();
    };
    return { endSession };
  }

  const UNKNOWN = 'outcome of a write sent before the session ended is unknown';

  it('reports an unknown outcome for a write still in flight', async () => {
    const post = held();
    const { endSession } = await mountForSubmit(() => post.promise);
    await endSession();
    expectEnded('Session expired or revoked');
    expect(screen.getByTestId('live-session-ended').textContent).toContain(UNKNOWN);

    // The new connection is not held busy by the request of the old one.
    connectForm();
    await settle();
    expect((screen.getByTestId('live-submit-review') as HTMLButtonElement).disabled).toBe(false);
  });

  it.each([
    ['broke off', () => Promise.reject(new TypeError('reset'))],
    ['failed in the service', () => jsonResponse(500, { error: 'internal error' })],
  ])('reports an unknown outcome after a write %s', async (_name, post) => {
    const { endSession } = await mountForSubmit(post);
    await endSession();
    expect(screen.getByTestId('live-session-ended').textContent).toContain(UNKNOWN);
  });

  it('claims no unknown outcome when the write itself was refused', async () => {
    await mountForSubmit(() => jsonResponse(401, REVOKED));
    expectEnded('Session expired or revoked');
    expect(screen.getByTestId('live-session-ended').textContent).not.toContain(UNKNOWN);
  });

  it('keeps the newer load busy when an earlier one answers late', async () => {
    const harness = apiHarness(() => streamResponse([], true));
    const lists: ReturnType<typeof held>[] = [];
    let hold = false;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      if (hold && url.endsWith('/tasks')) {
        const list = held();
        lists.push(list);
        return list.promise;
      }
      return harness.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    mount(fetchImpl);
    connectForm();
    await settle();
    hold = true;
    const refresh = () => screen.getByTestId('live-reload-tasks') as HTMLButtonElement;
    await click('live-reload-tasks');
    await click('live-disconnect');
    connectForm();
    await settle();
    expect(lists).toHaveLength(2);
    await act(async () => {
      lists[0]!.release(jsonResponse(200, golden.task_list));
    });
    await settle();
    expect(refresh().disabled).toBe(true);
  });
});

describe('paired session', () => {
  const paired = (fetchImpl: typeof fetch, calls: Call[]) =>
    (async (url: string, init: RequestInit = {}) => {
      if (url.endsWith('/api/v1/auth/session')) {
        calls.push({ url, init });
        return jsonResponse(200, {
          session_id: 'session-2',
          csrf_token: CSRF,
          projects: [golden.project_id],
        });
      }
      if (url.endsWith('/api/v1/auth/revoke-session')) {
        calls.push({ url, init });
        return jsonResponse(200, { revoked: true });
      }
      return fetchImpl(url, init);
    }) as unknown as typeof fetch;

  it('reconnects a paired browser after a reload without a token or password', async () => {
    const api = apiHarness(() => streamResponse([], true));
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={paired(api.fetchImpl, api.calls)}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    await settle();
    expect(screen.getByTestId('live-project').textContent).toBe(golden.project_id);
    expect(api.calls.some((call) => call.url.endsWith('/api/v1/auth/enroll'))).toBe(false);
    expect(document.querySelector('input[type="password"]')).toBeNull();
  });

  it('reconnects with an empty token field after a disconnect', async () => {
    const api = apiHarness(() => streamResponse([], true));
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={paired(api.fetchImpl, api.calls)}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    await settle();
    fireEvent.click(screen.getByTestId('live-disconnect'));
    fireEvent.click(screen.getByTestId('live-connect'));
    await settle();
    expect(screen.getByTestId('live-project').textContent).toBe(golden.project_id);
    expect(api.calls.some((call) => call.url.endsWith('/api/v1/auth/enroll'))).toBe(false);
  });

  it.each([
    ['missing', () => new Response(null, { status: 204 }), 'has no active pairing'],
    [
      'revoked',
      () => jsonResponse(401, { error: 'session expired or revoked' }),
      'has no active pairing',
    ],
    [
      'for another project',
      () => jsonResponse(200, { session_id: 'session-2', csrf_token: CSRF, projects: ['other'] }),
      'no access to that project',
    ],
    [
      'behind an unavailable service',
      () => jsonResponse(503, { error: 'source_unavailable' }),
      'The product API is unavailable.',
    ],
    [
      'behind an unreachable service',
      () => {
        throw new TypeError('offline');
      },
      'The product API is not reachable.',
    ],
  ])('explains a blank-token connect with a pairing %s', async (_name, respond, message) => {
    const api = apiHarness(() => streamResponse([], true));
    let probes = 0;
    const fetchImpl = (async (url: string, init: RequestInit = {}) => {
      // The probe on load finds no pairing, so the connect form stays up.
      if (url.endsWith('/api/v1/auth/session')) {
        probes += 1;
        return probes === 1 ? new Response(null, { status: 204 }) : respond();
      }
      return api.fetchImpl(url, init);
    }) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    await settle();
    fireEvent.click(screen.getByTestId('live-connect'));
    await settle();
    expect(screen.getByTestId('live-error').textContent).toContain(message);
    expect(screen.getByTestId('live-token-input')).toBeTruthy();
    expect((screen.getByTestId('live-connect') as HTMLButtonElement).disabled).toBe(false);
    expect(api.calls.some((call) => call.url.endsWith('/api/v1/auth/enroll'))).toBe(false);
  });

  it('unpairs only after a confirmation and returns to the connect form', async () => {
    const api = apiHarness(() => streamResponse([], true));
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={paired(api.fetchImpl, api.calls)}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    await settle();
    const revokes = () => api.calls.filter((call) => call.url.endsWith('/auth/revoke-session'));
    fireEvent.click(screen.getByTestId('live-unpair'));
    expect(revokes()).toHaveLength(0);
    fireEvent.click(screen.getByTestId('live-unpair-confirm'));
    await settle();
    expect(revokes()).toHaveLength(1);
    expect(revokes()[0]!.init.body).toBe(JSON.stringify({ session_id: 'session-2' }));
    expect(screen.getByTestId('live-token-input')).toBeTruthy();
  });

  it('leaves the workspace when unpairing finds the session already revoked', async () => {
    const api = apiHarness(() => streamResponse([], true));
    const inner = paired(api.fetchImpl, api.calls);
    const fetchImpl = (async (url: string, init: RequestInit = {}) =>
      url.endsWith('/api/v1/auth/revoke-session')
        ? jsonResponse(401, { error: 'session expired or revoked' })
        : inner(url, init)) as unknown as typeof fetch;
    render(
      <LiveWorkspace
        storage={memoryStorage()}
        fetchImpl={fetchImpl}
        sleepImpl={async () => {}}
        initialProject={golden.project_id}
      />,
    );
    await settle();
    fireEvent.click(screen.getByTestId('live-unpair'));
    fireEvent.click(screen.getByTestId('live-unpair-confirm'));
    await settle();
    expect(screen.getByTestId('live-token-input')).toBeTruthy();
    expect(screen.queryByTestId('live-error')).toBeNull();
  });

  it('keeps the connect form for a browser that is not paired', async () => {
    const api = apiHarness(() => streamResponse([], true));
    render(<LiveWorkspace storage={memoryStorage()} fetchImpl={api.fetchImpl} />);
    await settle();
    expect(screen.getByTestId('live-token-input')).toBeTruthy();
    expect(screen.queryByTestId('live-error')).toBeNull();
  });
});
