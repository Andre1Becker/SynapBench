import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect, test, type Page, type Route } from 'playwright/test';
import AxeBuilder from '@axe-core/playwright';

const here = path.dirname(fileURLToPath(import.meta.url));
const BASE_URL = 'http://127.0.0.1:4173';
const ENROLL_TOKEN = 'enrollment-token-0123456789';
const RENEWED_TOKEN = 'enrollment-token-renewed-9876543210';
const CSRF = 'csrf-2-abcdef0123456789';
const HIDDEN = 'hidden-reasoning-marker-must-not-render';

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

let externalRequests: string[] = [];
let pageErrors: string[] = [];
let consoleErrors: string[] = [];
let expectedConsoleErrors: string[] = [];

test.beforeEach(async ({ page }) => {
  externalRequests = [];
  pageErrors = [];
  consoleErrors = [];
  expectedConsoleErrors = [];
  page.on('request', (request) => {
    const url = request.url();
    if (!url.startsWith(BASE_URL) && !url.startsWith('data:')) {
      externalRequests.push(url);
    }
  });
  page.on('pageerror', (error) => pageErrors.push(error.message));
  page.on('console', (message) => {
    if (message.type() === 'error') {
      consoleErrors.push(message.text());
    }
  });
});

test.afterEach(() => {
  expect(externalRequests, 'external network requests').toEqual([]);
  expect(pageErrors, 'page errors').toEqual([]);
  const unexpectedConsoleErrors = consoleErrors.filter(
    (message) => !expectedConsoleErrors.includes(message),
  );
  expect(unexpectedConsoleErrors, 'console errors').toEqual([]);
  if (expectedConsoleErrors.length > 0) {
    expect([...consoleErrors].sort()).toEqual([...expectedConsoleErrors].sort());
  }
});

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

function goldenBlocks(): { first: string; second: string; third: string } {
  const body = golden.event_stream.body;
  const split = body.indexOf('\n\n') + 2;
  const first = withHiddenPayload(body.slice(0, split));
  const second = withHiddenPayload(body.slice(split));
  const payload = JSON.parse(
    second
      .split('\n')
      .find((line) => line.startsWith('data: '))!
      .slice('data: '.length),
  ) as { event: { payload: Record<string, unknown> } };
  const third = `id: 3\nevent: task_event\ndata: ${JSON.stringify({
    contract_version: 18,
    cursor: 'v1.browser-cursor-frame-3',
    event: { ...payload.event, seq: 3, state_version: 3 },
  })}\n\n`;
  return { first, second, third };
}

interface LiveRequests {
  paths: string[];
  streamUrls: string[];
  streamHeaders: Array<Record<string, string>>;
  enrollHeaders: Array<Record<string, string>>;
}

function writeBody(key: string): unknown {
  const body = golden.write[key]!.body as {
    contract_version: number;
    task: Record<string, unknown>;
  };
  return { contract_version: body.contract_version, task: { ...body.task, task_id: 'task-alpha' } };
}

function createdTaskFrame(): string {
  return `id: 1\nevent: task_event\ndata: ${JSON.stringify({
    contract_version: 18,
    cursor: 'v1.browser-cursor-task-gamma-1',
    event: {
      seq: 1,
      project_id: golden.project_id,
      task_id: 'task-gamma',
      type: 'task_created',
      payload: { project_id: golden.project_id, task_id: 'task-gamma' },
      state_version: 1,
      created_at: 1767225600,
      schema_version: 1,
    },
  })}\n\n`;
}

async function installLiveRoutes(page: Page): Promise<LiveRequests> {
  const blocks = goldenBlocks();
  const log: LiveRequests = { paths: [], streamUrls: [], streamHeaders: [], enrollHeaders: [] };
  let streamCalls = 0;
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const headers = request.headers();
    log.paths.push(new URL(url).pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      log.enrollHeaders.push(headers);
      const token = headers['x-enrollment-token'];
      if (token !== ENROLL_TOKEN && token !== RENEWED_TOKEN) {
        await route.fulfill({
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'invalid or already used enrollment token' }),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: token === ENROLL_TOKEN ? 'session-2' : 'session-3',
          cookie_value: token === ENROLL_TOKEN ? 'tok-2' : 'tok-3',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      streamCalls += 1;
      log.streamUrls.push(url);
      log.streamHeaders.push(headers);
      if (streamCalls === 1) {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.first,
        });
      } else if (streamCalls === 2) {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.second + blocks.third,
        });
      } else {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `event: resync\ndata: ${JSON.stringify({
            contract_version: 18,
            error: 'resync_required',
            min_seq: 6,
          })}\n\n`,
        });
      }
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });
  return log;
}

async function connect(page: Page, token = ENROLL_TOKEN): Promise<void> {
  await page.getByTestId('live-project-input').fill(golden.project_id);
  await page.getByTestId('live-token-input').fill(token);
  await page.getByTestId('live-device-input').fill('laptop');
  await page.getByTestId('live-connect').click();
  await expect(page.getByTestId('live-task-list')).toBeVisible();
}

test('live workspace connects, replays with cursor reconnect, keeps drafts and shows resync', async ({
  page,
}) => {
  const log = await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await expect(page.getByTestId('live-tag')).toContainText('Live product API');
  await expect(page.locator('meta[http-equiv="Content-Security-Policy"]')).toHaveAttribute(
    'content',
    /connect-src 'self'/,
  );
  expect(await page.locator('body').innerText()).not.toContain('Local simulation');

  await connect(page);
  await expect(page.getByTestId('live-task-task-alpha')).toContainText('Running');
  await expect(page.getByTestId('live-task-task-beta')).toContainText('Queued');
  await expect(page.getByTestId('live-task-task-alpha')).toContainText('Auto resume');
  await expect(page.getByTestId('live-event-1')).toContainText('Task created');
  await expect(page.getByTestId('live-event-2')).toContainText('Status: Running');
  await expect(page.getByTestId('live-event-3')).toContainText('Status: Running');
  await expect(page.getByTestId('live-resync')).toContainText('sequence 6');
  await expect(page.getByTestId('live-stream-phase')).toHaveAttribute('data-phase', 'resync');

  expect(log.enrollHeaders).toHaveLength(1);
  expect(log.enrollHeaders[0]!['x-enrollment-token']).toBe(ENROLL_TOKEN);
  expect(log.streamUrls.length).toBeGreaterThanOrEqual(3);
  expect(log.streamUrls[0]).not.toContain('cursor=');
  expect(log.streamUrls[1]).toContain('cursor=');
  expect(log.streamUrls[2]).toContain('cursor=');
  for (const headers of log.streamHeaders) {
    expect(headers['x-csrf-token']).toBe(CSRF);
    expect(headers['origin']).toBeUndefined();
  }
  expect(await page.locator('body').innerText()).not.toContain(HIDDEN);
  expect(await page.content()).not.toContain(HIDDEN);

  const authorityButtons = await page.getByRole('button').evaluateAll((buttons) =>
    buttons
      .map((button) => ({
        testId: button.getAttribute('data-testid'),
        label: (button.textContent ?? '').trim(),
      }))
      .filter((button) => /^(approve|deny|pause|stop|cancel|steer|resume)/i.test(button.label)),
  );
  // The only authority-shaped controls are the fixed live task controls for
  // the selected task; no approve, deny, pause or invalidated-step selection
  // control exists (steering is behind review and confirmation).
  expect(authorityButtons).toEqual([
    { testId: 'live-control-pause', label: 'Pause task' },
    { testId: 'live-control-stop', label: 'Stop task' },
    { testId: 'live-control-cancel', label: 'Cancel task' },
    { testId: 'live-control-resume', label: 'Resume task' },
  ]);

  const html = await page.content();
  expect(html).not.toContain(ENROLL_TOKEN);
  expect(html).not.toContain(CSRF);

  await page.getByTestId('live-draft').fill('draft: investigate failing test');
  await page.reload();
  await expect(page.getByTestId('live-tag')).toBeVisible();
  expect(await page.content()).not.toContain(ENROLL_TOKEN);
  await connect(page, RENEWED_TOKEN);
  await expect(page.getByTestId('live-draft')).toHaveValue('draft: investigate failing test');
  await expect(page.getByTestId('live-draft-note')).toContainText('never sent');
  expect(log.enrollHeaders).toHaveLength(2);
  expect(log.enrollHeaders[1]!['x-enrollment-token']).toBe(RENEWED_TOKEN);
  const expectedEventPath = `/api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/events`;
  expect(
    log.paths.every(
      (url) =>
        url === '/api/v1/auth/session' ||
        url === '/api/v1/auth/enroll' ||
        url === `/api/v1/projects/${golden.project_id}/tasks` ||
        url === expectedEventPath,
    ),
  ).toBe(true);
});

test('live workspace passes accessibility, keyboard selection and reduced-motion checks', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  const blocks = goldenBlocks();
  let streamCalls = 0;
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const url = route.request().url();
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      streamCalls += 1;
      if (streamCalls === 1) {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.first,
        });
      } else {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `event: resync\ndata: ${JSON.stringify({
            contract_version: 18,
            error: 'resync_required',
            min_seq: 6,
          })}\n\n`,
        });
      }
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    await route.fulfill({ status: 404, contentType: 'application/json', body: '{}' });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-workspace')).toHaveAttribute('data-reduce-motion', 'true');
  await page.getByTestId('live-task-task-beta').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-task-task-beta')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('live-task-task-beta')).toHaveAttribute('aria-current', 'true');
  await expect(page.getByTestId('live-stream-phase')).toContainText('Resync required');
  const phaseText = await page.getByTestId('live-phase').innerText();
  expect(phaseText.trim().length).toBeGreaterThan(0);
  expect(await page.locator('body').innerText()).not.toContain(HIDDEN);
  expect(await page.content()).not.toContain(HIDDEN);

  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);
});

test('live writer submits a task after explicit confirmation without a password', async ({
  page,
}) => {
  const writeLog: {
    submit: Array<{ headers: Record<string, string>; body: unknown }>;
  } = { submit: [] };
  const paths: string[] = [];
  let gammaStreamCalls = 0;
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.endsWith(`/tasks/task-gamma/events`)) {
      gammaStreamCalls += 1;
      if (gammaStreamCalls === 1) {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: createdTaskFrame(),
        });
      } else {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `event: resync\ndata: ${JSON.stringify({
            contract_version: 18,
            error: 'resync_required',
            min_seq: 2,
          })}\n\n`,
        });
      }
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      if (request.method() === 'POST') {
        writeLog.submit.push({ headers: request.headers(), body: request.postDataJSON() });
        await route.fulfill({
          status: 201,
          contentType: 'application/json',
          body: JSON.stringify(golden.write.submit_created!.body),
        });
      } else {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(golden.task_list),
        });
      }
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.addInitScript((projectId: string) => {
    localStorage.setItem(`impkeeper.live.goal.v1.${projectId}`, '{broken');
  }, golden.project_id);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-goal-draft-error')).toContainText(
    'interface_live_goal_draft',
  );
  await expect(page.getByTestId('live-goal-input')).toHaveValue('');

  await page.getByTestId('live-task-id-input').fill('task-gamma');
  await page.getByTestId('live-goal-input').fill('inspect the failing report');
  await expect(page.getByTestId('live-goal-draft-error')).toHaveCount(0);
  expect(
    await page.evaluate(
      (projectId) => localStorage.getItem(`impkeeper.live.goal.v1.${projectId}`),
      golden.project_id,
    ),
  ).toBe(JSON.stringify({ version: 1, goal: 'inspect the failing report' }));
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-submit-confirm-panel')).toContainText('task-gamma');
  await expect(page.getByTestId('live-submit-confirm-panel')).toContainText(golden.project_id);
  await expect(page.getByTestId('live-submit-confirm-panel')).toContainText(
    'inspect the failing report',
  );
  expect(writeLog.submit).toHaveLength(0);
  await page.getByTestId('live-submit-close').click();
  await expect(page.getByTestId('live-submit-confirm-panel')).toHaveCount(0);
  expect(writeLog.submit).toHaveLength(0);

  await page.getByTestId('live-submit-review').click();
  await page.getByTestId('live-submit-confirm').click();
  await expect(page.getByTestId('live-task-task-gamma')).toContainText('Queued');
  await expect(page.getByTestId('live-task-task-gamma')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('live-write-status')).toContainText(
    'Task task-gamma submitted (queued).',
  );
  await expect(page.getByTestId('live-task-id-input')).toHaveValue('');
  await expect(page.getByTestId('live-goal-input')).toHaveValue('');
  expect(
    await page.evaluate(
      (projectId) => localStorage.getItem(`impkeeper.live.goal.v1.${projectId}`),
      golden.project_id,
    ),
  ).toBe(JSON.stringify({ version: 1, goal: '' }));
  expect(writeLog.submit).toHaveLength(1);
  expect(writeLog.submit[0]!.body).toEqual({
    task_id: 'task-gamma',
    goal: 'inspect the failing report',
  });
  expect(writeLog.submit[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(writeLog.submit[0]!.headers['origin']).toBe(BASE_URL);
  expect(writeLog.submit[0]!.headers['content-type']).toContain('application/json');
  await expect(page.getByTestId('live-event-1')).toContainText('Task created');
  expect(
    paths.filter(
      (pathname) =>
        pathname !== '/api/v1/auth/enroll' &&
        pathname !== `/api/v1/projects/${golden.project_id}/tasks` &&
        !pathname.startsWith(`/api/v1/projects/${golden.project_id}/tasks/`),
    ),
  ).toEqual([]);
});

test('live writer keeps refusals visible, never retries and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  ];
  let submitCalls = 0;
  const responses = [
    { status: 409, body: { error: 'emergency_stop_active' } },
    golden.write.submit_duplicate!,
    golden.write.submit_invalid_body!,
    golden.write.submit_invalid_body!,
  ];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const url = route.request().url();
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      if (route.request().method() === 'POST') {
        submitCalls += 1;
        const response = responses[Math.min(submitCalls - 1, responses.length - 1)]!;
        await route.fulfill({
          status: response.status,
          contentType: 'application/json',
          body: JSON.stringify(response.body),
        });
      } else {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(golden.task_list),
        });
      }
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);

  // Empty, over-long and control-character goals are blocked client-side
  // before any request.
  await page.getByTestId('live-task-id-input').fill('task-gamma');
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-write-error')).toContainText('Enter a goal');
  await page.getByTestId('live-goal-input').fill('   ');
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-write-error')).toContainText('Enter a goal');
  await page.getByTestId('live-goal-input').fill('x'.repeat(513));
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-write-error')).toContainText('Goal must be 1-512 characters');
  await page.getByTestId('live-goal-input').fill('tab\tgoal');
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-write-error')).toContainText(
    'Goal must not contain control characters',
  );
  await page.getByTestId('live-goal-input').fill('line\u2028separator');
  await page.getByTestId('live-submit-review').click();
  await expect(page.getByTestId('live-write-error')).toContainText(
    'Goal must not contain control characters',
  );
  expect(submitCalls).toBe(0);
  await page.getByTestId('live-goal-input').fill('inspect the failing report');
  await page.getByTestId('live-submit-review').click();
  await page.getByTestId('live-submit-confirm').click();
  await expect(page.getByTestId('live-write-error')).toContainText('the emergency stop is active');
  await expect(page.getByTestId('live-task-id-input')).toHaveValue('task-gamma');
  await expect(page.getByTestId('live-goal-input')).toHaveValue('inspect the failing report');
  await expect(page.getByTestId('live-submit-confirm-panel')).toHaveCount(0);
  expect(submitCalls).toBe(1);
  await page.waitForTimeout(600);
  expect(submitCalls).toBe(1);

  await page.getByTestId('live-submit-review').click();
  await page.getByTestId('live-submit-confirm').click();
  await expect(page.getByTestId('live-write-error')).toContainText('Task already exists');
  expect(submitCalls).toBe(2);
  await expect(page.getByTestId('live-task-task-gamma')).toHaveCount(0);
  await expect(page.getByTestId('live-task-task-alpha')).toContainText('Running');
  await expect(page.getByTestId('live-task-task-beta')).toContainText('Queued');

  // Keyboard submission: Enter on the review and confirm controls only sends
  // after the explicit confirmation step.
  await page.getByTestId('live-submit-review').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-submit-confirm-panel')).toBeVisible();
  await page.getByTestId('live-submit-confirm').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-write-error')).toContainText('Request body rejected');
  expect(submitCalls).toBe(3);

  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);
});

test('live task controls stop, cancel and resume only after confirmation and pass accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 404 (Not Found)',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  ];
  const controlLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: unknown;
  }> = [];
  const controlResponses = [
    { status: 200, body: writeBody('control_stop') },
    { status: 200, body: writeBody('control_resume') },
    { status: 200, body: writeBody('control_cancel') },
    { status: 409, body: golden.write.control_version_conflict!.body },
    { status: 409, body: { error: 'emergency_stop_active' } },
    { status: 409, body: golden.write.control_invalid_transition!.body },
    { status: 409, body: golden.write.control_missing_checkpoint!.body },
    { status: 409, body: golden.write.control_blocked!.body },
    { status: 404, body: golden.write.control_not_found!.body },
    { status: 400, body: golden.write.control_invalid_body!.body },
  ];
  let controlIndex = 0;
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks/task-alpha/control`)) {
      controlLog.push({ path: pathname, headers: request.headers(), body: request.postDataJSON() });
      const response = controlResponses[Math.min(controlIndex, controlResponses.length - 1)]!;
      controlIndex += 1;
      await route.fulfill({
        status: response.status,
        contentType: 'application/json',
        body: JSON.stringify(response.body),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const controls = page.getByRole('region', { name: 'Task controls' });
  await expect(controls).toBeVisible();
  await expect(page.getByTestId('live-control-stop')).toHaveText('Stop task');
  await expect(page.getByTestId('live-control-cancel')).toHaveText('Cancel task');
  await expect(page.getByTestId('live-control-resume')).toHaveText('Resume task');
  await expect(page.getByTestId('live-control-pause')).toHaveText('Pause task');
  expect(controlLog).toHaveLength(0);

  // The confirmation gate names project, task id, action and expected version
  // and sends nothing until confirmed.
  await page.getByTestId('live-control-stop').click();
  const confirmText = page.getByTestId('live-control-confirm-text');
  await expect(confirmText).toContainText('Stop');
  await expect(confirmText).toContainText('task-alpha');
  await expect(confirmText).toContainText(golden.project_id);
  await expect(confirmText).toContainText('expected version 2');
  await expect(page.getByTestId('live-control-confirm')).toHaveText('Confirm stop task');
  expect(controlLog).toHaveLength(0);
  await page.getByTestId('live-control-close').click();
  await expect(page.getByTestId('live-control-confirm-panel')).toHaveCount(0);
  expect(controlLog).toHaveLength(0);

  // Keyboard operation: closing the gate returned focus to the Stop action
  // button, so Enter opens the gate and moves focus to the confirm control;
  // Enter sends the one request without tabbing from the top, and focus
  // returns to the action button afterwards.
  await expect(page.getByTestId('live-control-stop')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-control-confirm-panel')).toBeVisible();
  await expect(page.getByTestId('live-control-stop')).toBeEnabled();
  await expect(page.getByTestId('live-control-confirm')).toBeFocused();
  expect(controlLog).toHaveLength(0);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-control-status')).toContainText(
    'Task task-alpha stop accepted (stopped, version 3).',
  );
  await expect(page.getByTestId('live-control-stop')).toBeFocused();
  expect(controlLog).toHaveLength(1);
  expect(controlLog[0]!.path).toBe(
    `/api/v1/projects/${golden.project_id}/tasks/task-alpha/control`,
  );
  expect(controlLog[0]!.body).toEqual({ action: 'stop', expected_version: 2 });
  expect(controlLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(controlLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(controlLog[0]!.headers['content-type']).toContain('application/json');
  const stoppedRow = page.getByTestId('live-task-task-alpha');
  await expect(stoppedRow).toContainText('Stopped');
  await expect(stoppedRow).toContainText('Version 3');
  await expect(stoppedRow).toHaveAttribute('aria-pressed', 'true');

  // The merged summary version feeds the next confirmation gate.
  await page.getByTestId('live-control-resume').click();
  await expect(confirmText).toContainText('Resume');
  await expect(confirmText).toContainText('expected version 3');
  await page.getByTestId('live-control-confirm').click();
  await expect(page.getByTestId('live-control-status')).toContainText(
    'Task task-alpha resume accepted (queued, version 4).',
  );
  expect(controlLog).toHaveLength(2);
  expect(controlLog[1]!.body).toEqual({ action: 'resume', expected_version: 3 });
  await expect(stoppedRow).toContainText('Queued');
  await expect(stoppedRow).toContainText('Version 4');

  await page.getByTestId('live-control-cancel').click();
  await expect(confirmText).toContainText('Cancel');
  await expect(confirmText).toContainText('expected version 4');
  await page.getByTestId('live-control-confirm').click();
  await expect(page.getByTestId('live-control-status')).toContainText(
    'Task task-alpha cancel accepted (cancelled, version 5).',
  );
  expect(controlLog).toHaveLength(3);
  expect(controlLog[2]!.body).toEqual({ action: 'cancel', expected_version: 4 });
  await expect(stoppedRow).toContainText('Cancelled');
  await expect(stoppedRow).toContainText('Version 5');

  // Refusals keep the fixed labels, the selection and the list; one request
  // per confirmed action and no automatic retry.
  await page.getByTestId('live-control-stop').click();
  await page.getByTestId('live-control-confirm').click();
  await expect(page.getByTestId('live-control-error')).toContainText(
    'Task changed; reload required',
  );
  expect(controlLog).toHaveLength(4);
  await expect(stoppedRow).toHaveAttribute('aria-pressed', 'true');
  await expect(stoppedRow).toContainText('Version 5');

  await page.getByTestId('live-control-stop').click();
  await page.getByTestId('live-control-confirm').click();
  await expect(page.getByTestId('live-control-error')).toContainText(
    'the emergency stop is active',
  );
  expect(controlLog).toHaveLength(5);
  await page.waitForTimeout(400);
  expect(controlLog).toHaveLength(5);

  for (const [label, expectedLength] of [
    ['Task status does not allow this action', 6],
    ['No retained checkpoint for this task', 7],
    ['the emergency stop is active', 8],
    ['Not found', 9],
    ['Request body rejected', 10],
  ] as const) {
    await page.getByTestId('live-control-stop').click();
    await page.getByTestId('live-control-confirm').click();
    await expect(page.getByTestId('live-control-error')).toContainText(label);
    expect(controlLog).toHaveLength(expectedLength);
    await expect(stoppedRow).toHaveAttribute('aria-pressed', 'true');
  }
  await expect(page.getByTestId('live-task-task-beta')).toContainText('Queued');

  // Keep the confirmation gate open while auditing accessibility.
  await page.getByTestId('live-control-stop').click();
  await expect(page.getByTestId('live-control-confirm-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // The open confirmation gate also passes axe in the light appearance.
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await page.getByTestId('live-control-stop').click();
  await expect(page.getByTestId('live-control-confirm-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === '/api/v1/auth/session' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/control`,
    ),
  ).toBe(true);
});

test('live task pause keeps the last saved checkpoint and passes keyboard and accessibility checks', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  await installLiveRoutes(page);
  const bodies: unknown[] = [];
  await page.route(/\/tasks\/task-alpha\/control$/, async (route: Route) => {
    bodies.push(route.request().postDataJSON());
    await route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify(writeBody('control_pause')),
    });
  });
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);

  await page.getByTestId('live-control-pause').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-control-confirm')).toBeFocused();
  const text = page.getByTestId('live-control-confirm-text');
  await expect(text).toContainText('keeps its last saved checkpoint');
  await expect(text).toContainText('later unsaved work is not captured');
  await expect(text).toContainText('in flight is cancelled');
  await expect(text).toContainText('repeated after resume, at extra cost');
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);
  expect(bodies).toEqual([]);

  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-control-status')).toContainText(
    'Task task-alpha pause accepted (paused, version 3).',
  );
  expect(bodies).toEqual([{ action: 'pause', expected_version: 2 }]);
  await expect(page.getByTestId('live-control-pause')).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Task controls' })).toBeFocused();
});

test('live steering sends note-only steering only after confirmation and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 404 (Not Found)',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  ];
  const steerLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: unknown;
  }> = [];
  const steerResponses = [
    { status: 200, body: writeBody('steer_success') },
    { status: 409, body: golden.write.steer_version_conflict!.body },
    { status: 409, body: { error: 'emergency_stop_active' } },
    { status: 409, body: golden.write.steer_invalid_transition!.body },
    { status: 404, body: golden.write.steer_not_found!.body },
    { status: 400, body: golden.write.steer_invalid_body!.body },
  ];
  let steerIndex = 0;
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks/task-alpha/steer`)) {
      steerLog.push({ path: pathname, headers: request.headers(), body: request.postDataJSON() });
      const response = steerResponses[Math.min(steerIndex, steerResponses.length - 1)]!;
      steerIndex += 1;
      await route.fulfill({
        status: response.status,
        contentType: 'application/json',
        body: JSON.stringify(response.body),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const steering = page.getByRole('region', { name: 'Steering' });
  await expect(steering).toBeVisible();
  await expect(page.getByTestId('live-steer-note-input')).toBeVisible();
  await expect(page.getByTestId('live-steer-review')).toHaveText('Review steering');
  expect(steerLog).toHaveLength(0);

  // Empty, over-long and control-character notes are refused client-side
  // with fixed messages and no request.
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-error')).toContainText(
    'Enter a steering note, an invalidated step or an invalidated approval.',
  );
  await page.getByTestId('live-steer-note-input').fill('x'.repeat(257));
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-error')).toContainText(
    'Steering note must be 1-256 characters.',
  );
  await page.getByTestId('live-steer-note-input').fill('bad\u007fnote');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-error')).toContainText(
    'Steering note must not contain control characters or unpaired surrogates.',
  );
  await expect(page.locator('[data-testid="live-steer-confirm-panel"]')).toHaveCount(0);
  expect(steerLog).toHaveLength(0);

  // The confirmation gate names project, task id, expected version, from step
  // and note and sends nothing until confirmed.
  const note = 'focus on the failing report';
  await page.getByTestId('live-steer-note-input').fill(note);
  await page.getByTestId('live-steer-review').click();
  const confirmText = page.getByTestId('live-steer-confirm-text');
  await expect(confirmText).toContainText('task-alpha');
  await expect(confirmText).toContainText(golden.project_id);
  await expect(confirmText).toContainText('expected version 2');
  await expect(confirmText).toContainText('from step 1');
  await expect(confirmText).toContainText(note);
  await expect(page.getByTestId('live-steer-confirm')).toHaveText('Confirm steering');
  await expect(page.getByTestId('live-steer-confirm')).toBeFocused();
  expect(steerLog).toHaveLength(0);
  await page.getByTestId('live-steer-close').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toHaveCount(0);
  await expect(page.getByTestId('live-steer-review')).toBeFocused();
  expect(steerLog).toHaveLength(0);

  // Keyboard operation: closing the gate returned focus to the Review
  // steering button, so Enter opens the gate and moves focus to the confirm
  // control; Enter sends the one request without tabbing from the top, and
  // focus returns to the review button afterwards.
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  await expect(page.getByTestId('live-steer-confirm')).toBeFocused();
  expect(steerLog).toHaveLength(0);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-steer-status')).toContainText(
    'Task task-alpha steered (queued, version 3).',
  );
  await expect(page.getByTestId('live-steer-review')).toBeFocused();
  expect(steerLog).toHaveLength(1);
  expect(steerLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`);
  expect(steerLog[0]!.body).toEqual({
    expected_version: 2,
    from_step: 1,
    invalidated_steps: [],
    invalidated_approvals: [],
    note,
  });
  expect(steerLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(steerLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(steerLog[0]!.headers['content-type']).toContain('application/json');
  await expect(page.getByTestId('live-steer-note-input')).toHaveValue('');
  const steeredRow = page.getByTestId('live-task-task-alpha');
  await expect(steeredRow).toContainText('Queued');
  await expect(steeredRow).toContainText('Version 3');
  await expect(steeredRow).toHaveAttribute('aria-pressed', 'true');

  // The merged summary version and step feed the next gate; a stale version
  // refusal keeps the list, selection and fresh reauthentication state.
  await page.getByTestId('live-steer-note-input').fill('second steering note');
  await page.getByTestId('live-steer-review').click();
  await expect(confirmText).toContainText('expected version 3');
  await expect(confirmText).toContainText('from step 0');
  await page.getByTestId('live-steer-confirm').click();
  await expect(page.getByTestId('live-steer-error')).toContainText('Task changed; reload required');
  expect(steerLog).toHaveLength(2);
  await expect(steeredRow).toHaveAttribute('aria-pressed', 'true');
  await expect(steeredRow).toContainText('Version 3');

  // A fresh_reauth_required refusal clears the reauthentication state and the
  // one request per confirmed action and no automatic retry.
  await page.getByTestId('live-steer-note-input').fill('third steering note');
  await page.getByTestId('live-steer-review').click();
  await page.getByTestId('live-steer-confirm').click();
  await expect(page.getByTestId('live-steer-error')).toContainText('the emergency stop is active');
  expect(steerLog).toHaveLength(3);
  await page.waitForTimeout(400);
  expect(steerLog).toHaveLength(3);

  for (const [label, expectedLength] of [
    ['Task status does not allow this action', 4],
    ['Not found', 5],
    ['Request body rejected', 6],
  ] as const) {
    await page.getByTestId('live-steer-note-input').fill('refused steering note');
    await page.getByTestId('live-steer-review').click();
    await page.getByTestId('live-steer-confirm').click();
    await expect(page.getByTestId('live-steer-error')).toContainText(label);
    expect(steerLog).toHaveLength(expectedLength);
    await expect(steeredRow).toHaveAttribute('aria-pressed', 'true');
  }

  // Keep the steering confirmation gate open while auditing accessibility.
  await page.getByTestId('live-steer-note-input').fill('audit steering note');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // The open steering gate also passes axe in the light appearance.
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await page.getByTestId('live-steer-note-input').fill('light appearance steering note');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(steerLog).toHaveLength(6);
  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === '/api/v1/auth/session' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`,
    ),
  ).toBe(true);
});

test('live steering sends invalidation-only steering only after confirmation and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  const steerLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: unknown;
  }> = [];
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-invalidation',
          cookie_value: 'tok-invalidation',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks/task-alpha/steer`)) {
      steerLog.push({ path: pathname, headers: request.headers(), body: request.postDataJSON() });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(writeBody('steer_invalidated')),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-steering')).toBeVisible();
  await expect(page.getByTestId('live-steer-steps-input')).toBeVisible();
  await expect(page.getByTestId('live-steer-approvals-input')).toBeVisible();
  expect(steerLog).toHaveLength(0);

  // Malformed invalidation fields are refused client-side with fixed messages.
  await page.getByTestId('live-steer-steps-input').fill('0');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-error')).toContainText(
    'Invalidated steps must be at least from step 1.',
  );
  await expect(page.getByTestId('live-steer-steps-input')).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByTestId('live-steer-steps-input')).toHaveAttribute(
    'aria-describedby',
    'live-steer-steps-hint live-steer-steps-error',
  );
  await expect(page.locator('[data-testid="live-steer-confirm-panel"]')).toHaveCount(0);
  await page.getByTestId('live-steer-steps-input').fill('');
  await page.getByTestId('live-steer-approvals-input').fill('bad id');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-error')).toContainText(
    'Invalidated approvals must be comma-separated approval ids of 1-64 characters',
  );
  await expect(page.getByTestId('live-steer-approvals-input')).toHaveAttribute(
    'aria-invalid',
    'true',
  );
  expect(steerLog).toHaveLength(0);

  // The confirmation gate names the invalidation values and sends nothing until confirmed.
  await page.getByTestId('live-steer-approvals-input').fill('approval-1, approval:2');
  await page.getByTestId('live-steer-steps-input').fill('1, 2');
  await page.getByTestId('live-steer-review').click();
  const confirmText = page.getByTestId('live-steer-confirm-text');
  await expect(confirmText).toContainText('task-alpha');
  await expect(confirmText).toContainText(golden.project_id);
  await expect(confirmText).toContainText('expected version 2');
  await expect(confirmText).toContainText('from step 1');
  await expect(confirmText).toContainText('with the note none');
  await expect(confirmText).toContainText('invalidated steps 1, 2');
  await expect(confirmText).toContainText('invalidated approvals approval-1, approval:2');
  await expect(page.getByTestId('live-steer-confirm')).toBeFocused();
  expect(steerLog).toHaveLength(0);
  await page.getByTestId('live-steer-close').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toHaveCount(0);
  await expect(page.getByTestId('live-steer-review')).toBeFocused();
  expect(steerLog).toHaveLength(0);

  // Keyboard operation sends the exact body without a note key and clears all inputs.
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  await expect(page.getByTestId('live-steer-confirm')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-steer-status')).toContainText(
    'Task task-alpha steered (queued, version 4).',
  );
  await expect(page.getByTestId('live-steer-review')).toBeFocused();
  expect(steerLog).toHaveLength(1);
  expect(steerLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`);
  expect(steerLog[0]!.body).toEqual({
    expected_version: 2,
    from_step: 1,
    invalidated_steps: [1, 2],
    invalidated_approvals: ['approval-1', 'approval:2'],
  });
  expect(Object.keys(steerLog[0]!.body as Record<string, unknown>)).not.toContain('note');
  expect(steerLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(steerLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(steerLog[0]!.headers['content-type']).toContain('application/json');
  await expect(page.getByTestId('live-steer-steps-input')).toHaveValue('');
  await expect(page.getByTestId('live-steer-approvals-input')).toHaveValue('');
  await expect(page.getByTestId('live-steer-note-input')).toHaveValue('');

  // Accessibility with an open invalidation gate, at 200 % zoom and in light appearance.
  await page.getByTestId('live-steer-steps-input').fill('1');
  await page.getByTestId('live-steer-approvals-input').fill('approval-1');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await page.getByTestId('live-steer-steps-input').fill('1');
  await page.getByTestId('live-steer-approvals-input').fill('approval-1');
  await page.getByTestId('live-steer-review').click();
  await expect(page.getByTestId('live-steer-confirm-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(steerLog).toHaveLength(1);
  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/steer`,
    ),
  ).toBe(true);
});

test('live emergency stop loads on demand and activates or releases only after confirmation and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  const emergencyLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: unknown;
  }> = [];
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-emergency',
          cookie_value: 'tok-emergency',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith('/api/v1/emergency-stop/release')) {
      emergencyLog.push({
        path: pathname,
        headers: request.headers(),
        body: request.postDataJSON(),
      });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.write.emergency_stop_release!.body),
      });
      return;
    }
    if (url.endsWith('/api/v1/emergency-stop')) {
      if (request.method() === 'POST') {
        emergencyLog.push({
          path: pathname,
          headers: request.headers(),
          body: request.postDataJSON(),
        });
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(golden.write.emergency_stop_activate!.body),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.write.emergency_stop_get!.body),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const section = page.getByRole('region', { name: 'Emergency stop' });
  await expect(section).toBeVisible();
  await expect(page.getByTestId('live-emergency-empty')).toHaveText('No emergency stop loaded.');
  expect(emergencyLog).toHaveLength(0);

  await page.getByTestId('live-emergency-load').click();
  await expect(page.getByTestId('live-emergency-active')).toHaveText('Active');
  await expect(page.getByTestId('live-emergency-version')).toHaveText('1');
  await expect(page.getByTestId('live-emergency-epoch')).toHaveText('1');
  await expect(page.getByTestId('live-emergency-actor')).toHaveText('remote:device-2');
  const tasks = page.getByTestId('live-emergency-halted-tasks');
  await expect(tasks).toContainText('golden-project/task-alpha');
  await expect(tasks).toContainText('status stopped');
  await expect(tasks).toContainText('golden-project/task-omega');
  await expect(page.getByTestId('live-emergency-halted-triggers-empty')).toBeVisible();
  await expect(page.getByTestId('live-emergency-uncertain-effects-empty')).toBeVisible();

  // The activation gate names the instance-global effect and sends nothing until confirmed.
  await page.getByTestId('live-emergency-activate').click();
  const activateText = page.getByTestId('live-emergency-activate-text');
  await expect(activateText).toContainText('instance-global emergency stop');
  await expect(activateText).toContainText(golden.project_id);
  await expect(page.getByTestId('live-emergency-activate-confirm')).toBeFocused();
  expect(emergencyLog).toHaveLength(0);
  await page.getByTestId('live-emergency-activate-close').click();
  await expect(page.getByTestId('live-emergency-activate-panel')).toHaveCount(0);
  await expect(page.getByTestId('live-emergency-activate')).toBeFocused();
  expect(emergencyLog).toHaveLength(0);

  // Keyboard operation: Enter opens the gate from the focused activate control and
  // a second Enter sends the exact empty JSON object body with the CSRF header.
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-emergency-activate-panel')).toBeVisible();
  await expect(page.getByTestId('live-emergency-activate-confirm')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-emergency-status')).toContainText(
    'Emergency stop activated (version 1).',
  );
  await expect(page.getByTestId('live-emergency-activate')).toBeFocused();
  expect(emergencyLog).toHaveLength(1);
  expect(emergencyLog[0]!.path).toBe('/api/v1/emergency-stop');
  expect(emergencyLog[0]!.body).toEqual({});
  expect(emergencyLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(emergencyLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(emergencyLog[0]!.headers['content-type']).toContain('application/json');
  await expect(page.getByTestId('live-emergency-report')).toHaveCount(0);

  // Reload the report and release with one selected halted task.
  await page.getByTestId('live-emergency-load').click();
  await expect(page.getByTestId('live-emergency-report')).toBeVisible();
  await page.getByTestId('live-emergency-select-golden-project-task-alpha').check();
  await page.getByTestId('live-emergency-review-release').click();
  const releaseText = page.getByTestId('live-emergency-release-text');
  await expect(releaseText).toContainText(golden.project_id);
  await expect(releaseText).toContainText('expected version 1');
  await expect(releaseText).toContainText('golden-project/task-alpha');
  await expect(releaseText).toContainText('Only the selected halted tasks become eligible.');
  await expect(page.getByTestId('live-emergency-release-confirm')).toBeFocused();
  expect(emergencyLog).toHaveLength(1);
  await page.getByTestId('live-emergency-release-close').click();
  await expect(page.getByTestId('live-emergency-release-panel')).toHaveCount(0);
  await expect(page.getByTestId('live-emergency-review-release')).toBeFocused();
  expect(emergencyLog).toHaveLength(1);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-emergency-release-confirm')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-emergency-status')).toContainText(
    'Emergency stop released (version 2).',
  );
  await expect(page.getByTestId('live-emergency-load')).toBeFocused();
  await expect(page.getByTestId('live-emergency-active')).toHaveText('Inactive');
  await expect(page.getByTestId('live-emergency-review-release')).toHaveCount(0);
  expect(emergencyLog).toHaveLength(2);
  expect(emergencyLog[1]!.path).toBe('/api/v1/emergency-stop/release');
  expect(emergencyLog[1]!.body).toEqual({
    expected_version: 1,
    selected: [{ project_id: 'golden-project', task_id: 'task-alpha' }],
  });
  expect(emergencyLog[1]!.headers['x-csrf-token']).toBe(CSRF);
  expect(emergencyLog[1]!.headers['origin']).toBe(BASE_URL);
  await expect(page.getByTestId('live-emergency-report')).toHaveCount(0);

  // Accessibility with an open activation gate, at 200 % zoom and in light appearance.
  await page.getByTestId('live-emergency-load').click();
  await page.getByTestId('live-emergency-activate').click();
  await expect(page.getByTestId('live-emergency-activate-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await page.getByTestId('live-emergency-load').click();
  await page.getByTestId('live-emergency-activate').click();
  await expect(page.getByTestId('live-emergency-activate-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(emergencyLog).toHaveLength(2);
  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === '/api/v1/emergency-stop' ||
        pathname === '/api/v1/emergency-stop/release',
    ),
  ).toBe(true);
});

test('live approval inbox loads on demand and decides only after confirmation and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 404 (Not Found)',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
    'Failed to load resource: the server responded with a status of 400 (Bad Request)',
  ];
  const approvalListBody = golden.write.approvals_list!.body as {
    contract_version: number;
    project_id: string;
    approvals: Array<{ approval_id: string; scope_hash: string }>;
    truncated: boolean;
  };
  const approvalHash = (approvalId: string) =>
    approvalListBody.approvals.find((row) => row.approval_id === approvalId)!.scope_hash;
  const approvalListLog: Array<{
    path: string;
    method: string;
    headers: Record<string, string>;
    body: string | null;
  }> = [];
  const decisionLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: unknown;
  }> = [];
  const decisionResponses = [
    { status: 409, body: golden.write.approval_decision_scope_mismatch!.body },
    { status: 200, body: golden.write.approval_decision_approve!.body },
    { status: 200, body: golden.write.approval_decision_deny!.body },
    { status: 409, body: golden.write.approval_decision_expired!.body },
    { status: 409, body: golden.write.approval_decision_invalid_transition!.body },
    { status: 409, body: { error: 'emergency_stop_active' } },
    { status: 404, body: golden.write.approval_decision_not_found!.body },
    { status: 400, body: golden.write.approval_decision_invalid_body!.body },
  ];
  let decisionIndex = 0;
  let approvalListInvalidQuery = false;
  let approvalListOmitLast = false;
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/approvals`)) {
      approvalListLog.push({
        path: pathname,
        method: request.method(),
        headers: request.headers(),
        body: request.postData(),
      });
      if (approvalListInvalidQuery) {
        await route.fulfill({
          status: 400,
          contentType: 'application/json',
          body: JSON.stringify(golden.write.approvals_list_invalid_query!.body),
        });
        return;
      }
      const listBody = golden.write.approvals_list!.body as {
        approvals: Array<{ approval_id: string }>;
      };
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(
          approvalListOmitLast
            ? {
                ...listBody,
                approvals: listBody.approvals.filter(
                  (approval) => approval.approval_id !== 'approval-000003',
                ),
              }
            : listBody,
        ),
      });
      return;
    }
    if (/\/approvals\/[^/]+\/decision$/.test(pathname)) {
      decisionLog.push({
        path: pathname,
        headers: request.headers(),
        body: request.postDataJSON(),
      });
      const response = decisionResponses[Math.min(decisionIndex, decisionResponses.length - 1)]!;
      decisionIndex += 1;
      await route.fulfill({
        status: response.status,
        contentType: 'application/json',
        body: JSON.stringify(response.body),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByRole('region', { name: 'Approval inbox' })).toBeVisible();
  await expect(page.getByTestId('live-approval-load')).toHaveText('Load pending approvals');
  await expect(page.getByTestId('live-approval-empty')).toHaveText('No pending approvals loaded.');
  expect(approvalListLog).toHaveLength(0);
  expect(decisionLog).toHaveLength(0);
  await page.getByTestId('live-reload-tasks').click();
  await expect(page.getByTestId('live-approval-empty')).toHaveText('No pending approvals loaded.');
  expect(approvalListLog).toHaveLength(0);
  expect(decisionLog).toHaveLength(0);

  // The explicit load action sends one same-origin GET with no parameters and
  // renders the pending summaries with the escaped bounded parameters object.
  await page.getByTestId('live-approval-load').click();
  await expect(page.getByTestId('live-approval-list')).toBeVisible();
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(4);
  expect(approvalListLog).toHaveLength(1);
  expect(approvalListLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/approvals`);
  expect(approvalListLog[0]!.method).toBe('GET');
  expect(approvalListLog[0]!.headers['accept']).toContain('application/json');
  expect(approvalListLog[0]!.headers['x-csrf-token']).toBeUndefined();
  expect(approvalListLog[0]!.body).toBeNull();
  const firstRow = page.getByTestId('live-approval-approval-000001');
  await expect(firstRow).toContainText('task-alpha');
  await expect(firstRow).toContainText('filesystem');
  await expect(firstRow).toContainText('write_file');
  await expect(firstRow).toContainText('src/report.txt');
  await expect(firstRow).toContainText('workspace-files');
  await expect(firstRow).toContainText('R2_modify');
  await expect(firstRow).toContainText(approvalHash('approval-000001'));
  await expect(firstRow).toContainText('pending');
  await expect(firstRow).toContainText('One-time: no');
  await expect(firstRow).toContainText('Expires ');
  await expect(page.getByTestId('live-approval-parameters-approval-000001')).toContainText(
    '"path": "src/report.txt"',
  );
  const secondRow = page.getByTestId('live-approval-approval-000002');
  await expect(secondRow).toContainText('One-time: yes');
  await expect(secondRow).toContainText('No expiry');
  await expect(page.getByRole('button', { name: 'Approve approval', exact: true })).toHaveCount(4);
  await expect(page.getByRole('button', { name: 'Deny approval', exact: true })).toHaveCount(4);

  // The confirmation gate names project, approval id, decision and expected
  // scope hash and sends nothing until confirmed.
  const approveOne = page.getByTestId('live-approval-approve-approval-000001');
  await approveOne.click();
  const confirmText = page.getByTestId('live-approval-confirm-text');
  await expect(confirmText).toContainText('Approve');
  await expect(confirmText).toContainText('approval-000001');
  await expect(confirmText).toContainText(golden.project_id);
  await expect(confirmText).toContainText(approvalHash('approval-000001'));
  await expect(page.getByTestId('live-approval-confirm')).toHaveText('Confirm approval decision');
  await expect(page.getByTestId('live-approval-confirm')).toBeFocused();
  expect(decisionLog).toHaveLength(0);
  await page.getByTestId('live-approval-close').click();
  await expect(page.getByTestId('live-approval-confirm-panel')).toHaveCount(0);
  await expect(approveOne).toBeFocused();
  expect(decisionLog).toHaveLength(0);

  // Keyboard operation: focus returned to the Approve approval button, so Enter
  // opens the gate and moves focus to the confirm control; Enter sends the one
  // request and the refused row keeps the list and receives focus back.
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-approval-confirm-panel')).toBeVisible();
  await expect(page.getByTestId('live-approval-confirm')).toBeFocused();
  expect(decisionLog).toHaveLength(0);
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-approval-error')).toContainText(
    'Approval scope changed; reload required',
  );
  await expect(approveOne).toBeFocused();
  expect(decisionLog).toHaveLength(1);
  expect(decisionLog[0]!.path).toBe(
    `/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`,
  );
  expect(decisionLog[0]!.body).toEqual({
    decision: 'approve',
    expected_scope_hash: approvalHash('approval-000001'),
  });
  expect(decisionLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(decisionLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(decisionLog[0]!.headers['content-type']).toContain('application/json');
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(4);

  // Confirming approve sends one exact request, removes the decided approval
  // and reports it in a status line.
  await page.getByTestId('live-approval-approve-approval-000001').click();
  await expect(page.getByTestId('live-approval-confirm')).toBeFocused();
  await page.getByTestId('live-approval-confirm').click();
  await expect(page.getByTestId('live-approval-status')).toHaveText(
    'Approval approval-000001 approved.',
  );
  expect(decisionLog).toHaveLength(2);
  expect(decisionLog[1]!.body).toEqual({
    decision: 'approve',
    expected_scope_hash: approvalHash('approval-000001'),
  });
  await expect(page.getByTestId('live-approval-approval-000001')).toHaveCount(0);
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(3);
  // The decided row and its focused trigger are gone, so focus falls back to
  // the stable Load pending approvals control instead of the document body.
  await expect(page.getByTestId('live-approval-load')).toBeFocused();

  // Deny names the decision and hash; the response removes the row.
  await page.getByTestId('live-approval-deny-approval-000002').click();
  await expect(confirmText).toContainText('Deny');
  await expect(confirmText).toContainText('approval-000002');
  await expect(confirmText).toContainText(approvalHash('approval-000002'));
  await page.getByTestId('live-approval-confirm').click();
  await expect(page.getByTestId('live-approval-status')).toHaveText(
    'Approval approval-000002 denied.',
  );
  expect(decisionLog).toHaveLength(3);
  expect(decisionLog[2]!.path).toBe(
    `/api/v1/projects/${golden.project_id}/approvals/approval-000002/decision`,
  );
  expect(decisionLog[2]!.body).toEqual({
    decision: 'deny',
    expected_scope_hash: approvalHash('approval-000002'),
  });
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(2);

  // approval_expired, decision invalid_transition and the approval-specific
  // text keep the list and the fresh reauthentication state.
  await page.getByTestId('live-approval-approve-approval-000003').click();
  await expect(confirmText).toContainText(approvalHash('approval-000003'));
  await page.getByTestId('live-approval-confirm').click();
  await expect(page.getByTestId('live-approval-error')).toContainText('Approval expired');
  expect(decisionLog).toHaveLength(4);
  expect(decisionLog[3]!.body).toEqual({
    decision: 'approve',
    expected_scope_hash: approvalHash('approval-000003'),
  });
  await expect(page.getByTestId('live-approval-approval-000003')).toBeVisible();

  await page.getByTestId('live-approval-deny-approval-000003').click();
  await page.getByTestId('live-approval-confirm').click();
  await expect(page.getByTestId('live-approval-error')).toContainText(
    'Approval is no longer pending',
  );
  expect(await page.getByTestId('live-approval-error').innerText()).not.toContain(
    'Task status does not allow this action',
  );
  expect(decisionLog).toHaveLength(5);
  expect(decisionLog[4]!.body).toEqual({
    decision: 'deny',
    expected_scope_hash: approvalHash('approval-000003'),
  });
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(2);

  // A fresh_reauth_required refusal clears the reauthentication state and the
  // one request per confirmed action and no automatic retry.
  await page.getByTestId('live-approval-approve-approval-000003').click();
  await page.getByTestId('live-approval-confirm').click();
  await expect(page.getByTestId('live-approval-error')).toContainText(
    'the emergency stop is active',
  );
  expect(decisionLog).toHaveLength(6);
  await page.waitForTimeout(400);
  expect(decisionLog).toHaveLength(6);
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(2);

  // A load refusal shows the fixed label with the list unchanged.
  approvalListInvalidQuery = true;
  await page.getByTestId('live-approval-load').click();
  await expect(page.getByTestId('live-approval-error')).toContainText('Request query rejected');
  expect(approvalListLog).toHaveLength(2);
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(2);
  approvalListInvalidQuery = false;

  for (const [decision, expectedText] of [
    ['approve', 'Not found'],
    ['deny', 'Request body rejected'],
  ] as const) {
    await page
      .getByTestId(`live-approval-${decision === 'approve' ? 'approve' : 'deny'}-approval-000003`)
      .click();
    await page.getByTestId('live-approval-confirm').click();
    await expect(page.getByTestId('live-approval-error')).toContainText(expectedText);
    expect(decisionLog).toHaveLength(decision === 'approve' ? 7 : 8);
    await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(2);
  }
  expect(decisionLog[6]!.body).toEqual({
    decision: 'approve',
    expected_scope_hash: approvalHash('approval-000003'),
  });
  expect(decisionLog[7]!.body).toEqual({
    decision: 'deny',
    expected_scope_hash: approvalHash('approval-000003'),
  });

  // A reload that removes the row whose trigger held focus (the gate was open
  // on that row) moves focus to the stable Load pending approvals control.
  await page.getByTestId('live-approval-approve-approval-000003').click();
  await expect(page.getByTestId('live-approval-confirm')).toBeFocused();
  approvalListOmitLast = true;
  await page.getByTestId('live-approval-load').click();
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(3);
  await expect(page.getByTestId('live-approval-approval-000003')).toHaveCount(0);
  await expect(page.getByTestId('live-approval-load')).toBeFocused();
  approvalListOmitLast = false;
  await page.getByTestId('live-approval-load').click();
  await expect(page.locator('[data-testid^="live-approval-approval-"]')).toHaveCount(4);

  // Keep the approval confirmation gate open while auditing accessibility.
  await page.getByTestId('live-approval-deny-approval-000003').click();
  await expect(page.getByTestId('live-approval-confirm-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // The open approval gate also passes axe in the light appearance.
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await expect(page.getByTestId('live-approval-inbox')).toBeVisible();
  await page.getByTestId('live-approval-load').click();
  await expect(page.getByTestId('live-approval-list')).toBeVisible();
  await page.getByTestId('live-approval-approve-approval-000003').click();
  await expect(page.getByTestId('live-approval-confirm-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(decisionLog).toHaveLength(8);
  expect(decisionLog.map((entry) => entry.path)).toEqual([
    `/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000001/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000002/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000003/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000003/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000003/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000003/decision`,
    `/api/v1/projects/${golden.project_id}/approvals/approval-000003/decision`,
  ]);
  for (const entry of decisionLog) {
    expect(entry.headers['x-csrf-token']).toBe(CSRF);
    expect(entry.headers['origin']).toBe(BASE_URL);
    expect(entry.headers['content-type']).toContain('application/json');
  }
  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === '/api/v1/auth/session' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === `/api/v1/projects/${golden.project_id}/approvals` ||
        /^\/api\/v1\/projects\/golden-project\/approvals\/approval-\d+\/decision$/.test(pathname),
    ),
  ).toBe(true);
});

test('live route scope loads on demand and changes only after confirmation and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
    'Failed to load resource: the server responded with a status of 409 (Conflict)',
  ];
  const listBody = golden.write.route_scope_list!.body;
  const setBody = golden.write.route_scope_set!.body;
  const setApprovedBody = golden.write.route_scope_set_approved!.body;
  const clearBody = golden.write.route_scope_clear!.body;
  const pinBody = golden.write.route_scope_pin_approval!.body;
  const listLog: Array<{
    path: string;
    method: string;
    headers: Record<string, string>;
    body: string | null;
  }> = [];
  const writeLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: Record<string, unknown>;
  }> = [];
  const pinLog: Array<{
    path: string;
    headers: Record<string, string>;
    body: Record<string, unknown>;
  }> = [];
  const paths: string[] = [];
  let setMode: 'normal' | 'pinRequired' | 'approved' | 'beforeReauth' = 'normal';
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/route-scope/pin-approval`)) {
      const body = request.postDataJSON() as Record<string, unknown>;
      pinLog.push({ path: pathname, headers: request.headers(), body });
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(pinBody),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/route-scope`)) {
      if (request.method() === 'GET') {
        listLog.push({
          path: pathname,
          method: request.method(),
          headers: request.headers(),
          body: request.postData(),
        });
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(listBody),
        });
        return;
      }
      const body = request.postDataJSON() as Record<string, unknown>;
      writeLog.push({ path: pathname, headers: request.headers(), body });
      if (body.action === 'clear') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(clearBody),
        });
        return;
      }
      if (
        setMode === 'pinRequired' &&
        body.pinned_provider === 'provider-a' &&
        body.pinned_model === 'model-a' &&
        !('approval_id' in body)
      ) {
        await route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify(golden.write.route_scope_pin_required!.body),
        });
        return;
      }
      if (setMode === 'beforeReauth') {
        await route.fulfill({
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'emergency_stop_active' }),
        });
        return;
      }
      if (setMode === 'approved' && body.approval_id === 'approval-000005') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(setApprovedBody),
        });
        return;
      }
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(setBody),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByRole('region', { name: 'Route scope' })).toBeVisible();
  await expect(page.getByTestId('live-route-scope-load')).toHaveText('Load route scope');
  await expect(page.getByTestId('live-route-scope-empty')).toHaveText('No route scope loaded.');
  expect(listLog).toHaveLength(0);
  expect(writeLog).toHaveLength(0);
  expect(pinLog).toHaveLength(0);
  await page.getByTestId('live-reload-tasks').click();
  await expect(page.getByTestId('live-route-scope-empty')).toHaveText('No route scope loaded.');
  expect(listLog).toHaveLength(0);

  // Explicit load sends one same-origin GET with no parameters and renders all
  // ten stored setting keys.
  await page.getByTestId('live-route-scope-load').click();
  await expect(page.getByTestId('live-route-scope-list')).toBeVisible();
  expect(listLog).toHaveLength(1);
  expect(listLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/route-scope`);
  expect(listLog[0]!.method).toBe('GET');
  expect(listLog[0]!.headers['accept']).toContain('application/json');
  expect(listLog[0]!.headers['x-csrf-token']).toBeUndefined();
  expect(listLog[0]!.body).toBeNull();
  const row = page.getByTestId(`live-route-scope-setting-project-${golden.project_id}`);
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
    await expect(row).toContainText(text);
  }

  // Client validation refuses invalid scope references without any request.
  await page.getByTestId('live-route-scope-set-review').click();
  await expect(page.getByTestId('live-route-scope-error')).toContainText('Scope reference');
  await page.getByTestId('live-route-scope-set-scope-ref').fill('other-project');
  await page.getByTestId('live-route-scope-set-review').click();
  await expect(page.getByTestId('live-route-scope-error')).toContainText(
    'Project scope requires the scope reference to equal the connected project.',
  );
  expect(writeLog).toHaveLength(0);

  await page.getByTestId('live-route-scope-set-scope-ref').fill(golden.project_id);
  await page.getByTestId('live-route-scope-set-allowed-providers').fill('provider-a, provider-b');
  await page.getByTestId('live-route-scope-set-paid-fallback').selectOption('true');
  await page.getByTestId('live-route-scope-set-review').click();
  const setGate = page.getByTestId('live-route-scope-set-confirm-text');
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
    await expect(setGate).toContainText(text);
  }
  await expect(page.getByTestId('live-route-scope-set-confirm')).toBeFocused();
  expect(writeLog).toHaveLength(0);
  await page.getByTestId('live-route-scope-set-close').click();
  await expect(page.getByTestId('live-route-scope-set-confirm-panel')).toHaveCount(0);
  await expect(page.getByTestId('live-route-scope-set-review')).toBeFocused();
  expect(writeLog).toHaveLength(0);

  // Keyboard operation: Enter on the focused review button opens the gate and
  // moves focus to confirm; Enter sends one exact set request.
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-route-scope-set-confirm-panel')).toBeVisible();
  await expect(page.getByTestId('live-route-scope-set-confirm')).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-route-scope-status')).toHaveText(
    `Route scope set for project:${golden.project_id}.`,
  );
  expect(writeLog).toHaveLength(1);
  expect(writeLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/route-scope`);
  expect(writeLog[0]!.body).toEqual({
    action: 'set',
    scope: 'project',
    scope_ref: golden.project_id,
    route_mode: 'automatic',
    policy: 'standard',
    local_only: false,
    allowed_providers: ['provider-a', 'provider-b'],
    paid_fallback_authorized: true,
  });
  expect(writeLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(writeLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(writeLog[0]!.headers['content-type']).toContain('application/json');

  // Clear form gate names project, scope, scope_ref and approval id; one exact
  // body removes the row on 200.
  await page.getByTestId('live-route-scope-clear-scope-ref').fill(golden.project_id);
  await page.getByTestId('live-route-scope-clear-review').click();
  const clearGate = page.getByTestId('live-route-scope-clear-confirm-text');
  await expect(clearGate).toContainText(golden.project_id);
  await expect(clearGate).toContainText('scope project');
  await expect(clearGate).toContainText(`scope_ref ${golden.project_id}`);
  await expect(clearGate).toContainText('approval_id Not sent (omitted)');
  await expect(page.getByTestId('live-route-scope-clear-confirm')).toBeFocused();
  expect(writeLog).toHaveLength(1);
  await page.getByTestId('live-route-scope-clear-confirm').click();
  await expect(page.getByTestId('live-route-scope-status')).toHaveText(
    `Route scope cleared for project:${golden.project_id}.`,
  );
  expect(writeLog).toHaveLength(2);
  expect(writeLog[1]!.body).toEqual({
    action: 'clear',
    scope: 'project',
    scope_ref: golden.project_id,
  });
  await expect(page.getByTestId('live-route-scope-empty')).toHaveText(
    'No route scope settings in this project.',
  );

  // Planned pin-approval request then Approved set: a pin-changing set without
  // an approval id is refused 409 pin_approval_required with no listing change.
  setMode = 'pinRequired';
  await page.getByTestId('live-route-scope-set-pinned-provider').fill('provider-a');
  await page.getByTestId('live-route-scope-set-pinned-model').fill('model-a');
  await page.getByTestId('live-route-scope-set-allowed-providers').fill('');
  await page.getByTestId('live-route-scope-set-paid-fallback').selectOption('absent');
  await page.getByTestId('live-route-scope-set-mode').selectOption('pinned');
  await page.getByTestId('live-route-scope-set-review').click();
  await page.getByTestId('live-route-scope-set-confirm').click();
  await expect(page.getByTestId('live-route-scope-error')).toContainText(
    'Pin change requires an approval',
  );
  expect(writeLog).toHaveLength(3);
  expect(writeLog[2]!.body).toEqual({
    action: 'set',
    scope: 'project',
    scope_ref: golden.project_id,
    route_mode: 'pinned',
    policy: 'standard',
    local_only: false,
    pinned_provider: 'provider-a',
    pinned_model: 'model-a',
  });
  await expect(page.getByTestId('live-route-scope-empty')).toHaveText(
    'No route scope settings in this project.',
  );

  await page.getByTestId('live-route-scope-pin-request-set').click();
  const pinGate = page.getByTestId('live-route-scope-pin-confirm-text');
  await expect(pinGate).toContainText(golden.project_id);
  await expect(pinGate).toContainText('action set');
  await expect(pinGate).toContainText(`scope_ref ${golden.project_id}`);
  await expect(pinGate).toContainText('pinned_provider provider-a');
  await expect(pinGate).toContainText('pinned_model model-a');
  await expect(page.getByTestId('live-route-scope-pin-confirm')).toBeFocused();
  expect(pinLog).toHaveLength(0);
  await page.getByTestId('live-route-scope-pin-confirm').click();
  await expect(page.getByTestId('live-route-scope-pin-approval-id')).toContainText(
    'approval-000005',
  );
  await expect(page.getByTestId('live-route-scope-status')).toContainText('Approval inbox');
  expect(pinLog).toHaveLength(1);
  expect(pinLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/route-scope/pin-approval`);
  expect(pinLog[0]!.body).toEqual({
    action: 'set',
    scope: 'project',
    scope_ref: golden.project_id,
    pinned_provider: 'provider-a',
    pinned_model: 'model-a',
  });
  expect(pinLog[0]!.headers['x-csrf-token']).toBe(CSRF);
  expect(pinLog[0]!.headers['origin']).toBe(BASE_URL);
  expect(pinLog[0]!.headers['content-type']).toContain('application/json');

  setMode = 'approved';
  await page.getByTestId('live-route-scope-set-approval-id').fill('approval-000005');
  await page.getByTestId('live-route-scope-set-review').click();
  const approvedGate = page.getByTestId('live-route-scope-set-confirm-text');
  await expect(approvedGate).toContainText('approval_id approval-000005');
  await expect(approvedGate).toContainText('pinned_provider provider-a');
  await page.getByTestId('live-route-scope-set-confirm').click();
  await expect(page.getByTestId('live-route-scope-status')).toHaveText(
    `Route scope set for project:${golden.project_id}.`,
  );
  expect(writeLog).toHaveLength(4);
  expect(writeLog[3]!.body).toEqual({
    action: 'set',
    scope: 'project',
    scope_ref: golden.project_id,
    route_mode: 'pinned',
    policy: 'standard',
    local_only: false,
    pinned_provider: 'provider-a',
    pinned_model: 'model-a',
    approval_id: 'approval-000005',
  });
  const approvedRow = page.getByTestId(`live-route-scope-setting-project-${golden.project_id}`);
  await expect(approvedRow).toContainText('Route mode pinned');
  await expect(approvedRow).toContainText('Pinned provider provider-a');
  await expect(approvedRow).toContainText('Pinned model model-a');

  // fresh_reauth_required clears the reauthentication state and typed secret
  // with the listing unchanged and no automatic retry.
  setMode = 'beforeReauth';
  await page.getByTestId('live-route-scope-set-review').click();
  await page.getByTestId('live-route-scope-set-confirm').click();
  await expect(page.getByTestId('live-route-scope-error')).toContainText(
    'the emergency stop is active',
  );
  expect(writeLog).toHaveLength(5);
  await page.waitForTimeout(400);
  expect(writeLog).toHaveLength(5);
  await expect(approvedRow).toBeVisible();

  // Keep a route-scope confirmation gate open while auditing accessibility.
  await page.getByTestId('live-route-scope-set-review').click();
  await expect(page.getByTestId('live-route-scope-set-confirm-panel')).toBeVisible();
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // The open route-scope gate also passes axe in the light appearance.
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await expect(page.getByTestId('live-route-scope')).toBeVisible();
  await page.getByTestId('live-route-scope-load').click();
  await expect(page.getByTestId('live-route-scope-list')).toBeVisible();
  await page.getByTestId('live-route-scope-set-scope-ref').fill(golden.project_id);
  await page.getByTestId('live-route-scope-set-review').click();
  await expect(page.getByTestId('live-route-scope-set-confirm-panel')).toBeVisible();
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(writeLog).toHaveLength(5);
  expect(
    paths.every(
      (pathname) =>
        pathname === '/api/v1/auth/enroll' ||
        pathname === '/api/v1/auth/session' ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks` ||
        pathname === `/api/v1/projects/${golden.project_id}/tasks/task-alpha/events` ||
        pathname === `/api/v1/projects/${golden.project_id}/route-scope` ||
        pathname === `/api/v1/projects/${golden.project_id}/route-scope/pin-approval`,
    ),
  ).toBe(true);
});

test('live cursor retention resumes the stored cursor on reload without duplicates and passes accessibility', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  const blocks = goldenBlocks();
  const cursorFor = (block: string): string => {
    const line = block.split('\n').find((entry) => entry.startsWith('data: '))!;
    return (JSON.parse(line.slice('data: '.length)) as { cursor: string }).cursor;
  };
  const secondCursor = cursorFor(blocks.second);
  const thirdCursor = cursorFor(blocks.third);
  const cursorKey = `impkeeper.live.cursor.v1.${golden.project_id}.${golden.task_id}`;
  const requests: string[] = [];
  const streamUrls: string[] = [];
  let generation = 0;
  let streamCalls = 0;
  let secondSent = false;
  let thirdSent = false;
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    requests.push(
      `${request.method()} ${pathname}${url.includes('?') ? `?${url.split('?')[1]}` : ''}`,
    );
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-cursor',
          cookie_value: 'tok-cursor',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      streamCalls += 1;
      streamUrls.push(url);
      if (generation === 0 && streamCalls === 1) {
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.first + blocks.second,
        });
        return;
      }
      if (
        generation === 1 &&
        !secondSent &&
        url.includes(`cursor=${encodeURIComponent(secondCursor)}`)
      ) {
        secondSent = true;
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.third,
        });
        return;
      }
      if (
        generation === 2 &&
        !thirdSent &&
        url.includes(`cursor=${encodeURIComponent(thirdCursor)}`)
      ) {
        thirdSent = true;
        await route.fulfill({
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: blocks.third,
        });
        return;
      }
      // Hold the reconnect open: no further frame, no resync and no clear.
      await new Promise<void>(() => {});
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await expect(page.getByTestId('live-tag')).toContainText('Live product API');
  await expect(page.getByTestId('live-connect')).toBeVisible();
  expect(streamUrls).toHaveLength(0);
  await connect(page);
  await expect(page.getByTestId('live-event-1')).toBeVisible();
  await expect(page.getByTestId('live-event-2')).toBeVisible();
  await expect(page.getByTestId('live-cursor-state')).toHaveAttribute('data-cursor-state', 'fresh');
  await expect(page.getByTestId('live-cursor-state')).toContainText(
    'Fresh stream start; no stored cursor was restored.',
  );
  await expect(page.getByTestId('live-stream-count')).toContainText(
    'cursor retained on this device',
  );
  await expect(page.getByTestId('live-cursor-error')).toHaveCount(0);
  expect(streamUrls[0]).not.toContain('cursor=');
  expect(await page.evaluate((key) => localStorage.getItem(key), cursorKey)).toBe(
    JSON.stringify({ version: 1, cursor: secondCursor }),
  );
  const stored = await page.evaluate(() => JSON.stringify(localStorage));
  expect(stored).not.toContain(ENROLL_TOKEN);
  expect(stored).not.toContain(CSRF);
  expect(stored).not.toContain(HIDDEN);
  const requestsBeforeReload = requests.length;
  const enrollsBeforeReload = requests.filter((entry) =>
    entry.startsWith('POST /api/v1/auth/enroll'),
  ).length;

  // Reload: the fresh page makes no request and shows no restored state until
  // the owner explicitly connects again.
  await page.reload();
  await expect(page.getByTestId('live-connect')).toBeVisible();
  await expect(page.getByTestId('live-cursor-state')).toHaveCount(0);
  expect(requests).toHaveLength(requestsBeforeReload);

  // Keyboard connect resumes the same task's stream from the persisted cursor.
  generation = 1;
  await page.getByTestId('live-token-input').fill(ENROLL_TOKEN);
  await page.getByTestId('live-device-input').fill('laptop');
  await page.getByTestId('live-connect').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-task-list')).toBeVisible();
  await expect(page.getByTestId('live-event-3')).toBeVisible();
  await expect(page.getByTestId('live-cursor-state')).toHaveAttribute(
    'data-cursor-state',
    'restored',
  );
  await expect(page.getByTestId('live-cursor-state')).toContainText(
    'Resumed from the stored cursor for this task.',
  );
  await expect(page.getByTestId('live-cursor-error')).toHaveCount(0);
  const resumedUrl = streamUrls[streamUrls.length - 1]!;
  expect(resumedUrl).toContain(`cursor=${encodeURIComponent(secondCursor)}`);
  // No duplicate and no gap: only the resumed frame after the persisted position.
  await expect(page.getByTestId('live-event-1')).toHaveCount(0);
  await expect(page.getByTestId('live-event-2')).toHaveCount(0);
  await expect(page.getByTestId('live-event-3')).toHaveCount(1);
  await expect(page.locator('[data-testid^="live-event-"]')).toHaveCount(1);
  expect(await page.evaluate((key) => localStorage.getItem(key), cursorKey)).toBe(
    JSON.stringify({ version: 1, cursor: thirdCursor }),
  );
  // No automatic command resubmission: only enroll POSTs and task reads exist.
  expect(
    requests
      .filter((entry) => entry.startsWith('POST'))
      .every((entry) => entry.startsWith('POST /api/v1/auth/enroll')),
  ).toBe(true);
  expect(requests.filter((entry) => entry.startsWith('POST'))).toHaveLength(
    enrollsBeforeReload + 1,
  );
  expect(requests.some((entry) => entry.includes('/control'))).toBe(false);
  expect(requests.filter((entry) => entry.startsWith('POST /api/v1/projects/'))).toHaveLength(0);

  // Accessibility in the dark appearance and at 200 % zoom.
  const darkAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(darkAxe.violations).toEqual([]);
  const metrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    verticalOverflow: document.documentElement.scrollHeight - document.documentElement.clientHeight,
  }));
  expect(metrics.horizontalOverflow).toBeLessThanOrEqual(1);
  expect(metrics.verticalOverflow).toBeLessThanOrEqual(1);
  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // Light appearance reload resumes again from the cursor persisted after the first resume.
  await page.setViewportSize({ width: 1280, height: 720 });
  await page.emulateMedia({ colorScheme: 'light' });
  await page.reload();
  generation = 2;
  await connect(page);
  await expect(page.getByTestId('live-event-3')).toBeVisible();
  await expect(page.getByTestId('live-cursor-state')).toHaveAttribute(
    'data-cursor-state',
    'restored',
  );
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);

  expect(
    requests.every(
      (entry) =>
        entry.startsWith('GET /api/v1/projects/') || entry.startsWith('POST /api/v1/auth/enroll'),
    ),
  ).toBe(true);
  expect(streamCalls).toBeGreaterThanOrEqual(3);
});

test('live extensions panel loads on demand, stays read-only and passes accessibility at 200 % zoom in dark and light', async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'dark' });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 503 (Service Unavailable)',
  ];
  const extensionBody = golden.write.extensions_list!.body as {
    contract_version: number;
    project_id: string;
    extensions: Array<Record<string, unknown>>;
    truncated: boolean;
  };
  const extensionLog: Array<{
    path: string;
    method: string;
    headers: Record<string, string>;
    body: string | null;
  }> = [];
  let extensionMode: 'success' | 'loading' | 'empty' | 'error' | 'truncated' = 'success';
  let releaseExtension: (() => void) | null = null;
  const paths: string[] = [];
  await page.route(/\/api\/v1\//, async (route: Route) => {
    if (route.request().url().endsWith('/api/v1/auth/session')) {
      await route.fulfill({ status: 204 });
      return;
    }
    const request = route.request();
    const url = request.url();
    const pathname = new URL(url).pathname;
    paths.push(pathname);
    if (url.endsWith('/api/v1/auth/enroll')) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          session_id: 'session-2',
          cookie_value: 'tok-2',
          csrf_token: CSRF,
        }),
      });
      return;
    }
    if (url.includes('/events')) {
      await route.fulfill({
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
        body: `event: resync\ndata: ${JSON.stringify({
          contract_version: 18,
          error: 'resync_required',
          min_seq: 2,
        })}\n\n`,
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/tasks`)) {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(golden.task_list),
      });
      return;
    }
    if (url.endsWith(`/projects/${golden.project_id}/extensions`)) {
      extensionLog.push({
        path: pathname,
        method: request.method(),
        headers: request.headers(),
        body: request.postData(),
      });
      if (extensionMode === 'loading') {
        await new Promise<void>((resolve) => {
          releaseExtension = resolve;
        });
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify(extensionBody),
        });
        return;
      }
      if (extensionMode === 'empty') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ ...extensionBody, extensions: [], truncated: false }),
        });
        return;
      }
      if (extensionMode === 'error') {
        await route.fulfill({
          status: 503,
          contentType: 'application/json',
          body: JSON.stringify({ error: 'source_unavailable' }),
        });
        return;
      }
      const body =
        extensionMode === 'truncated'
          ? {
              ...extensionBody,
              extensions: Array.from({ length: 256 }, (_, index) => ({
                ...extensionBody.extensions[0]!,
                extension_id: `ext-${index}`,
              })),
              truncated: true,
            }
          : extensionBody;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify(body),
      });
      return;
    }
    await route.fulfill({
      status: 404,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'not_found' }),
    });
  });

  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const region = page.getByRole('region', { name: 'Extensions' });
  await expect(region).toBeVisible();
  await expect(page.getByTestId('live-extensions')).toHaveAttribute('data-live-source', 'live');
  await expect(page.getByTestId('live-extensions-note')).toContainText('impkeeper extension');
  // Read-only boundary: the only control in the panel is the explicit load action.
  await expect(region.getByRole('button')).toHaveCount(1);
  await expect(region.getByRole('button', { name: 'Load extensions', exact: true })).toBeVisible();
  await expect(page.getByTestId('live-extensions-empty')).toHaveText('No extensions loaded.');
  expect(extensionLog).toHaveLength(0);
  await page.getByTestId('live-reload-tasks').click();
  await expect(page.getByTestId('live-extensions-empty')).toHaveText('No extensions loaded.');
  expect(extensionLog).toHaveLength(0);
  expect(paths.filter((pathname) => pathname.endsWith('/extensions'))).toHaveLength(0);

  // Keyboard operation: Enter on the focused Load button sends one GET with no
  // parameters or CSRF header and renders the golden rows.
  await page.getByTestId('live-extensions-load').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByTestId('live-extensions-list')).toBeVisible();
  expect(extensionLog).toHaveLength(1);
  expect(extensionLog[0]!.path).toBe(`/api/v1/projects/${golden.project_id}/extensions`);
  expect(extensionLog[0]!.method).toBe('GET');
  expect(extensionLog[0]!.headers['accept']).toContain('application/json');
  expect(extensionLog[0]!.headers['x-csrf-token']).toBeUndefined();
  expect(extensionLog[0]!.body).toBeNull();
  await expect(page.locator('[data-testid^="live-extension-release-notes-"]')).toHaveCount(2);
  const projectRow = page.getByTestId('live-extension-release-notes-1.0.0-project');
  await expect(projectRow).toContainText('release-notes@1.0.0');
  await expect(projectRow).toContainText('Release notes');
  await expect(projectRow).toContainText('skill');
  await expect(projectRow).toContainText('Install scope project');
  await expect(projectRow).toContainText('Install state installed_disabled');
  await expect(projectRow).toContainText('Review reviewed');
  await expect(projectRow).toContainText('Project activation active');
  await expect(projectRow).toContainText('file_read: reports/test-report.json');
  await expect(projectRow).toContainText('docs-token');
  await expect(projectRow).toContainText(extensionBody.extensions[0]!.permission_digest as string);
  const globalRow = page.getByTestId('live-extension-release-notes-2.0.0-global');
  await expect(globalRow).toContainText('Install scope global');
  await expect(globalRow).toContainText('Project activation inactive');
  await expect(page.locator('body')).not.toContainText('GOLDEN_BODY_CANARY_DO_NOT_SHIP');

  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);
  await page.setViewportSize({ width: 640, height: 450 });
  const zoomMetrics = await page.evaluate(() => ({
    horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(zoomMetrics.horizontalOverflow).toBeLessThanOrEqual(1);
  const zoomAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(zoomAxe.violations).toEqual([]);

  // Loading state: an explicit load shows the busy indicator and disables the button.
  extensionMode = 'loading';
  await page.getByTestId('live-extensions-load').click();
  await expect(page.getByTestId('live-extensions-loading')).toHaveText('Loading extensions…');
  await expect(page.getByTestId('live-extensions-load')).toBeDisabled();
  await expect.poll(() => releaseExtension !== null).toBe(true);
  releaseExtension!();
  await expect(page.getByTestId('live-extensions-list')).toBeVisible();
  expect(extensionLog).toHaveLength(2);

  // Stale state: a failed refresh keeps the rows and marks them stale.
  await page.setViewportSize({ width: 1280, height: 720 });
  extensionMode = 'error';
  await page.getByTestId('live-extensions-load').click();
  await expect(page.getByTestId('live-extensions-stale')).toBeVisible();
  await expect(page.getByTestId('live-extensions-error')).toBeVisible();
  await expect(page.locator('[data-testid^="live-extension-release-notes-"]')).toHaveCount(2);
  expect(extensionLog).toHaveLength(3);

  // Truncated listing at the 256-row cap shows the note and clears stale.
  extensionMode = 'truncated';
  await page.getByTestId('live-extensions-load').click();
  await expect(page.getByTestId('live-extensions-truncated')).toContainText('256');
  await expect(page.getByTestId('live-extensions-stale')).toHaveCount(0);
  expect(extensionLog).toHaveLength(4);

  // Loaded-empty state after a successful empty listing clears rows, stale and truncation.
  extensionMode = 'empty';
  await page.getByTestId('live-extensions-load').click();
  await expect(page.getByTestId('live-extensions-empty')).toHaveText(
    'No extensions installed for this project.',
  );
  await expect(page.getByTestId('live-extensions-stale')).toHaveCount(0);
  await expect(page.getByTestId('live-extensions-truncated')).toHaveCount(0);
  expect(extensionLog).toHaveLength(5);

  // Light appearance passes axe with the live extensions rows rendered.
  extensionMode = 'success';
  await page.emulateMedia({ reducedMotion: 'reduce', colorScheme: 'light' });
  await page.reload();
  await connect(page);
  await expect(page.locator('html')).toHaveAttribute('data-resolved', 'light');
  await page.getByTestId('live-extensions-load').click();
  await expect(page.getByTestId('live-extensions-list')).toBeVisible();
  const lightAxe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(lightAxe.violations).toEqual([]);
});

async function horizontalOverflow(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    const found: string[] = [];
    for (const element of [
      document.documentElement,
      ...document.querySelectorAll<HTMLElement>(
        '.sb-live, .sb-live-pane-scroll, .sb-live-centre, .sb-live-card',
      ),
    ]) {
      if (element.scrollWidth > element.clientWidth + 1) {
        found.push(`${element.tagName}.${element.className} scrolls`);
      }
    }
    for (const element of document.querySelectorAll<HTMLElement>('button, input, textarea, h2')) {
      const box = element.getBoundingClientRect();
      if (box.width > 0 && (box.left < -1 || box.right > width + 1)) {
        found.push(element.getAttribute('data-testid') ?? element.textContent ?? element.tagName);
      }
    }
    return found;
  });
}

async function axeViolations(page: Page) {
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  return axe.violations;
}

test('live Workbench panes collapse and resize by keyboard without losing state', async ({
  page,
}) => {
  await page.setViewportSize({ width: 1280, height: 720 });
  const log = await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-resync')).toBeVisible();

  const box = async (selector: string) => (await page.locator(selector).boundingBox())!;
  const left = await box('#live-left-pane');
  const centre = await box('.sb-live-centre');
  const right = await box('#live-right-pane');
  expect([left.x, left.width]).toEqual([0, 264]);
  expect(centre.x).toBe(264);
  expect([right.x + right.width, right.width]).toEqual([1280, 388]);
  expect(await horizontalOverflow(page)).toEqual([]);

  await page.getByTestId('live-draft').fill('draft survives collapse');
  await page.getByTestId('live-steer-note-input').fill('note survives collapse');
  const streams = log.streamUrls.length;
  for (const name of ['tasks', 'inspector']) {
    const toggle = page.getByRole('button', { name: `Toggle ${name} panel` });
    await toggle.focus();
    await page.keyboard.press('Enter');
    await expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await expect(toggle).toBeFocused();
  }
  await expect(page.locator('#live-left-pane')).toBeHidden();
  await expect(page.locator('#live-right-pane')).toBeHidden();
  expect((await box('.sb-live-centre')).width).toBe(1280);
  await expect(page.getByTestId('live-goto-approvals')).toBeVisible();
  await expect(page.getByTestId('live-goto-emergency')).toBeVisible();
  expect(await axeViolations(page)).toEqual([]);

  await page.getByRole('button', { name: 'Toggle tasks panel' }).click();
  await page.getByTestId('live-goto-emergency').focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Emergency stop' })).toBeFocused();
  await expect(page.getByTestId('live-emergency-stop')).toBeInViewport();
  await expect(page.getByTestId('live-steer-note-input')).toHaveValue('note survives collapse');
  await expect(page.getByTestId('live-draft')).toHaveValue('draft survives collapse');
  expect(log.streamUrls.length).toBe(streams);

  await page.getByRole('separator', { name: 'Resize tasks panel' }).focus();
  await page.keyboard.press('End');
  expect((await box('#live-left-pane')).width).toBe(420);
  const separator = await box('.sb-live-pane--right .sb-resizer');
  await page.mouse.move(separator.x + 4, separator.y + 100);
  await page.mouse.down();
  await page.mouse.move(1280 - 480, separator.y + 100);
  await page.mouse.up();
  await expect(page.getByRole('separator', { name: 'Resize inspector panel' })).toHaveAttribute(
    'aria-valuenow',
    '480',
  );
  expect(await horizontalOverflow(page)).toEqual([]);
  expect(await axeViolations(page)).toEqual([]);
});

async function expectReachable(page: Page, width: number, height: number): Promise<void> {
  await page.setViewportSize({ width, height });
  await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  expect(await horizontalOverflow(page)).toEqual([]);
  await connect(page);
  await expect(page.getByTestId('live-resync')).toBeVisible();
  expect(await horizontalOverflow(page)).toEqual([]);

  for (const [goto, heading] of [
    ['live-goto-approvals', 'Approval inbox'],
    ['live-goto-emergency', 'Emergency stop'],
  ] as const) {
    await page.getByTestId(goto).click();
    await expect(page.getByRole('heading', { name: heading })).toBeFocused();
    await expect(page.getByRole('heading', { name: heading })).toBeInViewport();
  }
  await expect(page.getByTestId('live-emergency-load')).toBeVisible();
  expect(await horizontalOverflow(page)).toEqual([]);
  expect(await axeViolations(page)).toEqual([]);
}

test('live Workbench is one column without horizontal scroll on a phone width', async ({
  page,
}) => {
  await expectReachable(page, 390, 844);
});

test('live Workbench shows an ended session on a phone width and reconnects with a new token', async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  expectedConsoleErrors = [
    'Failed to load resource: the server responded with a status of 401 (Unauthorized)',
  ];
  await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-resync')).toBeVisible();
  await page.getByTestId('live-draft').fill('draft: kept across revocation');

  // The owner revokes this session: the next request is refused.
  const refusal = `**/api/v1/projects/${golden.project_id}/tasks`;
  await page.route(refusal, (route) =>
    route.fulfill({
      status: 401,
      contentType: 'application/json',
      body: JSON.stringify({ error: 'session expired or revoked' }),
    }),
  );
  await page.getByTestId('live-reload-tasks').click();
  const ended = page.getByTestId('live-session-ended');
  await expect(ended).toContainText('Session expired or revoked');
  await expect(ended).toContainText('new one-time enrollment token');
  await expect(ended).toBeFocused();
  await expect(ended).toBeInViewport();
  await expect(page.getByTestId('live-task-list')).toHaveCount(0);
  expect(await horizontalOverflow(page)).toEqual([]);
  expect(await axeViolations(page)).toEqual([]);

  await page.unroute(refusal);
  await connect(page, RENEWED_TOKEN);
  await expect(ended).toHaveCount(0);
  await expect(page.getByTestId('live-draft')).toHaveValue('draft: kept across revocation');
});

// 640x360 is the CSS viewport of a 1280x720 window at 200 % zoom.
test('live Workbench stays reachable at the 200 percent zoom equivalent', async ({ page }) => {
  await expectReachable(page, 640, 360);
});

test('live Workbench stays reachable without horizontal scroll on a tablet width', async ({
  page,
}) => {
  await expectReachable(page, 900, 700);
});

async function expectUnobscuredShiftTab(page: Page, width: number, height: number): Promise<void> {
  await page.setViewportSize({ width, height });
  await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-resync')).toBeVisible();

  await page.locator('#live-right-pane button:not([disabled])').last().focus();
  const obscured: string[] = [];
  let stops = 0;
  for (; stops < 200; stops += 1) {
    await page.keyboard.press('Shift+Tab');
    const stop = await page.evaluate(() => {
      const element = document.activeElement as HTMLElement | null;
      const bar = document.querySelector('.sb-live-topbar')!;
      if (element === null || element === document.body || bar.contains(element)) {
        return null;
      }
      const top = element.getBoundingClientRect().top;
      const limit = bar.getBoundingClientRect().bottom;
      const name = element.getAttribute('data-testid') ?? element.textContent?.slice(0, 40);
      return { hidden: top < limit - 1 ? `${name} ${top} < ${limit}` : null };
    });
    if (stop === null) {
      break;
    }
    if (stop.hidden !== null) {
      obscured.push(stop.hidden);
    }
  }
  expect(stops).toBeGreaterThan(10);
  expect(obscured).toEqual([]);

  // The reserved scroll space covers the bar with its longest status texts.
  const reserved = await page.evaluate(() => {
    for (const [testId, text] of [
      ['live-goto-approvals', 'Approvals: 256+ pending (last read)'],
      ['live-goto-emergency', 'Emergency stop: inactive (last read)'],
    ]) {
      document.querySelector(`[data-testid="${testId}"]`)!.lastChild!.textContent = text!;
    }
    const root = document.querySelector('.sb-live--app')!;
    return {
      padding: Number.parseFloat(getComputedStyle(root).scrollPaddingTop) || 0,
      bar: document.querySelector('.sb-live-topbar')!.getBoundingClientRect().height,
    };
  });
  expect(reserved.padding).toBeGreaterThanOrEqual(reserved.bar);
}

test('live Workbench sticky bar leaves focus visible on Shift+Tab at 390x844', async ({ page }) => {
  await expectUnobscuredShiftTab(page, 390, 844);
});

test('live Workbench sticky bar leaves focus visible on Shift+Tab at 320x640', async ({ page }) => {
  await expectUnobscuredShiftTab(page, 320, 640);
});

test('live Workbench sticky bar leaves focus visible on Shift+Tab at 640x600', async ({ page }) => {
  await expectUnobscuredShiftTab(page, 640, 600);
});

test('live Workbench separators report the rendered pane width just above 860 px', async ({
  page,
}) => {
  await page.setViewportSize({ width: 861, height: 700 });
  await installLiveRoutes(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-resync')).toBeVisible();

  const expectReported = async (name: string, side: string) => {
    const separator = page.getByRole('separator', { name: `Resize ${name} panel` });
    const width = (await page.locator(`#live-${side}-pane`).boundingBox())!.width;
    const value = async (attribute: string) => Number(await separator.getAttribute(attribute));
    expect(Math.abs((await value('aria-valuenow')) - width)).toBeLessThanOrEqual(1);
    expect(await value('aria-valuemin')).toBeLessThanOrEqual(await value('aria-valuenow'));
    expect(await value('aria-valuenow')).toBeLessThanOrEqual(await value('aria-valuemax'));
  };
  await expectReported('tasks', 'left');
  await expectReported('inspector', 'right');
  await page.getByRole('separator', { name: 'Resize tasks panel' }).focus();
  await page.keyboard.press('ArrowRight');
  await expectReported('tasks', 'left');
  await page.keyboard.press('End');
  await expectReported('tasks', 'left');
  await expectReported('inspector', 'right');
  expect(await axeViolations(page)).toEqual([]);
});

// route.fulfill cannot hold a stream open, so only the events request is replaced in the page.
async function installOpenStream(
  page: Page,
  eventFor?: (seq: number) => { type: string; payload: Record<string, unknown> } | undefined,
): Promise<(seqs: number[]) => Promise<void>> {
  await installLiveRoutes(page);
  await page.route(/\/results\/\d+$/, (route) =>
    route.fulfill({
      json: {
        contract_version: 18,
        project_id: golden.project_id,
        task_id: golden.task_id,
        seq: Number(route.request().url().split('/').at(-1)),
        report: { test: 'tests::parses', file: 'src/lib.rs', line: 7 },
      },
    }),
  );
  await page.addInitScript(() => {
    const realFetch = window.fetch.bind(window);
    const target = window as unknown as { pushFrames?: (text: string) => void };
    window.fetch = (input, init) => {
      if (!String(input).includes('/events')) {
        return realFetch(input, init);
      }
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          target.pushFrames = (text) => controller.enqueue(new TextEncoder().encode(text));
          init?.signal?.addEventListener('abort', () => controller.error(new Error('aborted')));
        },
      });
      return Promise.resolve(
        new Response(body, { headers: { 'content-type': 'text/event-stream' } }),
      );
    };
  });
  return async (seqs) => {
    const task = await page.getByTestId('live-task-task-beta').getAttribute('aria-pressed');
    const taskId = task === 'true' ? 'task-beta' : golden.task_id;
    const text = seqs
      .map(
        (seq) =>
          `id: ${seq}\nevent: task_event\ndata: ${JSON.stringify({
            contract_version: 18,
            cursor: `v1.anchor-${taskId}-${seq}`,
            event: {
              seq,
              project_id: golden.project_id,
              task_id: taskId,
              // Long details wrap in a narrow pane, so row heights are mixed.
              ...(eventFor?.(seq) ??
                (seq % 3 === 0
                  ? {
                      type: 'task_status_changed',
                      payload: { from: 'running', to: 'waiting', reason: 'approval' },
                    }
                  : {
                      type: 'task_created',
                      payload: { project_id: golden.project_id, task_id: taskId },
                    })),
              state_version: seq,
              created_at: 1767225600,
              schema_version: 1,
            },
          })}\n\n`,
      )
      .join('');
    await page.evaluate(
      (frames) => (window as unknown as { pushFrames: (text: string) => void }).pushFrames(frames),
      text,
    );
    await expect(page.getByTestId(`live-event-${seqs.at(-1)}`)).toBeAttached();
  };
}

test('live task stream follows the latest event, holds a scrolled position and jumps back', async ({
  page,
}) => {
  const push = await installOpenStream(page);
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const range = (from: number, to: number) =>
    Array.from({ length: to - from + 1 }, (_, index) => from + index);
  const list = page.getByTestId('live-events');
  const jump = page.getByRole('button', { name: 'Jump to latest' });
  const fromEnd = () =>
    list.evaluate((node) => node.scrollHeight - node.clientHeight - node.scrollTop);
  const top = () => list.evaluate((node) => node.scrollTop);

  await push(range(1, 40));
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);
  expect(await top()).toBeGreaterThan(0);
  await push(range(41, 45));
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);
  await expect(jump).toHaveAttribute('aria-disabled', 'true');

  // Keyboard reader: leave the end, then receive more events.
  await list.focus();
  await page.keyboard.press('Home');
  await expect(jump).toHaveAttribute('aria-disabled', 'false');
  await expect.poll(top).toBe(0);
  await push(range(46, 50));
  expect(await top()).toBe(0);
  await expect(list).toBeFocused();

  await page.keyboard.press('Tab');
  await expect(jump).toBeFocused();
  await page.keyboard.press('Enter');
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);
  await expect(jump).toBeFocused();
  await push(range(51, 53));
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);

  // Narrowing rewraps the rows and native scroll anchoring moves the list without the reader.
  const settle = () =>
    page.evaluate(
      () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
    );
  const resize = async (width: number) => {
    await page.setViewportSize({ width, height: 720 });
    await settle();
    await settle();
  };
  let seq = 53;
  for (const width of [700, 300, 700, 300]) {
    await resize(width);
    await expect.poll(fromEnd).toBeLessThanOrEqual(2);
    await expect(jump).toHaveAttribute('aria-disabled', 'true');
    await push([++seq]);
    await expect.poll(fromEnd).toBeLessThanOrEqual(2);
    await expect(jump).toHaveAttribute('aria-disabled', 'true');
  }

  // A reader away from the end stays there through the same resizes and appends.
  await resize(700);
  await list.evaluate((node) => (node.scrollTop = node.scrollHeight / 2));
  await expect(jump).toHaveAttribute('aria-disabled', 'false');
  // The first row in view is the one the reader is on.
  const readingRow = await list.evaluate((node) => {
    const top = node.getBoundingClientRect().top;
    return [...node.children]
      .find((row) => row.getBoundingClientRect().bottom > top + 1)!
      .getAttribute('data-testid')!;
  });
  const rowInView = () =>
    page.getByTestId(readingRow).evaluate((row) => {
      const box = row.getBoundingClientRect();
      const view = row.parentElement!.getBoundingClientRect();
      return box.bottom > view.top && box.top < view.bottom;
    });
  for (const width of [300, 700, 300]) {
    await resize(width);
    await push([++seq]);
    await settle();
    expect(await rowInView()).toBe(true);
    expect(await fromEnd()).toBeGreaterThan(2);
    await expect(jump).toHaveAttribute('aria-disabled', 'false');
  }
  await jump.click();
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);

  await page.setViewportSize({ width: 390, height: 844 });
  await list.evaluate((node) => (node.scrollTop = 0));
  await expect(jump).toHaveAttribute('aria-disabled', 'false');
  await push(range(seq + 1, seq + 2));
  expect(await top()).toBe(0);
  await jump.click();
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    ),
  ).toBeLessThanOrEqual(1);
  const axe = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();
  expect(axe.violations).toEqual([]);

  await list.evaluate((node) => (node.scrollTop = 0));
  await page.getByTestId('live-task-task-beta').click();
  await expect(page.getByTestId('live-task-task-beta')).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByTestId('live-events-empty')).toBeVisible();
  await push(range(1, 30));
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);
  await expect(jump).toHaveAttribute('aria-disabled', 'true');
});

test('live task stream groups effect activity and keeps the reader anchored on expansion', async ({
  page,
}) => {
  // Two interleaved effects start at 11 and 12; 41 to 44 finish them.
  const effects: Record<number, [string, string]> = {
    11: ['prepared', 'key-a'],
    12: ['prepared', 'key-b'],
    41: ['dispatched', 'key-a'],
    42: ['dispatched', 'key-b'],
    43: ['confirmed', 'key-a'],
    44: ['uncertain', 'key-b'],
    46: ['reconciled', 'key-b'],
    48: ['reconciled', 'key-a'],
  };
  const push = await installOpenStream(page, (seq) => {
    const found = effects[seq];
    return (
      found && { type: `effect_${found[0]}`, payload: { idem_key: found[1], effect_id: found[1] } }
    );
  });
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const range = (from: number, to: number) =>
    Array.from({ length: to - from + 1 }, (_, index) => from + index);
  const list = page.getByTestId('live-events');
  const jump = page.getByRole('button', { name: 'Jump to latest' });
  const first = page.getByRole('button', { name: /^#11 ?Effect/ });
  const fromEnd = () =>
    list.evaluate((node) => node.scrollHeight - node.clientHeight - node.scrollTop);
  const settle = () =>
    page.evaluate(
      () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))),
    );
  const offset = () =>
    first.evaluate(
      (node) =>
        node.getBoundingClientRect().top -
        node.closest('[data-testid="live-events"]')!.getBoundingClientRect().top,
    );

  await push(range(1, 45));
  await expect(first).toHaveAccessibleName(/Effect confirmed ?3 events/);
  await expect(
    page.getByRole('button', { name: /^#12 ?Effect uncertain ?3 events/ }),
  ).toBeVisible();
  await expect(list).not.toContainText('key-');
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);

  // A reader away from the end opens and closes an entry by keyboard without moving.
  await first.evaluate((node) => {
    const view = node.closest('[data-testid="live-events"]')!;
    view.scrollTop += node.getBoundingClientRect().top - view.getBoundingClientRect().top - 100;
  });
  await expect(jump).toHaveAttribute('aria-disabled', 'false');
  await first.focus();
  const before = await offset();
  for (const [key, expanded] of [
    ['Enter', 'true'],
    ['Space', 'false'],
    ['Enter', 'true'],
  ] as const) {
    await page.keyboard.press(key);
    await expect(first).toHaveAttribute('aria-expanded', expanded);
    await settle();
    expect(Math.abs((await offset()) - before)).toBeLessThanOrEqual(1);
    await expect(first).toBeFocused();
  }
  await expect(page.getByTestId('live-event-41')).toBeVisible();
  await push([46, 47]);
  await settle();
  expect(Math.abs((await offset()) - before)).toBeLessThanOrEqual(1);
  await expect(first).toBeFocused();

  // A row added to the open entry above the reader leaves the rows in view in place.
  const read = page.getByTestId('live-event-25');
  const readOffset = () =>
    read.evaluate(
      (row) => row.getBoundingClientRect().top - row.parentElement!.getBoundingClientRect().top,
    );
  await read.evaluate((row) => {
    const view = row.parentElement!;
    view.scrollTop += row.getBoundingClientRect().top - view.getBoundingClientRect().top;
  });
  await settle();
  expect(
    await first.evaluate(
      (node) =>
        node.parentElement!.getBoundingClientRect().bottom -
        node.closest('[data-testid="live-events"]')!.getBoundingClientRect().top,
    ),
  ).toBeLessThan(0);
  expect(await fromEnd()).toBeGreaterThan(2);
  const readBefore = await readOffset();
  await push([48]);
  await expect(first).toHaveAccessibleName(/Effect reconciled ?4 events/);
  await settle();
  expect(Math.abs((await readOffset()) - readBefore)).toBeLessThanOrEqual(1);

  // Back at the end the list follows again, with the entry still open.
  await jump.click();
  await push(range(49, 60));
  await expect.poll(fromEnd).toBeLessThanOrEqual(2);

  await page.setViewportSize({ width: 390, height: 844 });
  await expect(first).toHaveAttribute('aria-expanded', 'true');
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    ),
  ).toBeLessThanOrEqual(1);
  expect(await list.evaluate((node) => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
  expect(await axeViolations(page)).toEqual([]);
});

test('live task stream shows a confirmed tool result without moving the reader', async ({
  page,
}) => {
  const push = await installOpenStream(page, (seq) =>
    seq === 11 || seq === 12
      ? {
          type: seq === 11 ? 'effect_prepared' : 'effect_confirmed',
          payload: { idem_key: 'key-a', effect_id: 'key-a' },
        }
      : undefined,
  );
  const requests: string[] = [];
  let release = () => {};
  const held = new Promise<void>((resolve) => (release = resolve));
  await page.route(/\/results\/\d+$/, async (route) => {
    requests.push(`${route.request().method()} ${new URL(route.request().url()).pathname}`);
    await held;
    await route.fulfill({
      json: {
        contract_version: 18,
        project_id: golden.project_id,
        task_id: golden.task_id,
        seq: 12,
        report: {
          test: `tests::${'long_name_'.repeat(12)}`,
          file: `crates/${'deep/'.repeat(20)}lib.rs`,
          line: 7,
        },
      },
    });
  });
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  const list = page.getByTestId('live-events');
  const toggle = page.getByRole('button', { name: /^#11 ?Effect confirmed/ });
  const offset = () =>
    toggle.evaluate(
      (node) =>
        node.getBoundingClientRect().top -
        node.closest('[data-testid="live-events"]')!.getBoundingClientRect().top,
    );

  await push(Array.from({ length: 40 }, (_, index) => index + 1));
  await toggle.evaluate((node) => {
    const view = node.closest('[data-testid="live-events"]')!;
    view.scrollTop += node.getBoundingClientRect().top - view.getBoundingClientRect().top - 100;
  });
  expect(requests).toEqual([]);
  await toggle.focus();
  const before = await offset();
  await page.keyboard.press('Enter');
  const result = page.getByTestId('live-effect-result');
  await expect(result).toHaveText('Loading result…');
  release();
  await expect(result).toContainText('crates/deep/');
  expect(Math.abs((await offset()) - before)).toBeLessThanOrEqual(1);
  await expect(toggle).toBeFocused();
  expect(requests).toEqual([
    `GET /api/v1/projects/${golden.project_id}/tasks/${golden.task_id}/results/12`,
  ]);

  await page.setViewportSize({ width: 390, height: 844 });
  expect(await list.evaluate((node) => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
  expect(await axeViolations(page)).toEqual([]);
});

// The list is short here: expanding it grows the box, which must not move the reader.
test('live task stream keeps a short list in place when an entry overflows it', async ({
  page,
}) => {
  const states = ['prepared', 'dispatched', 'confirmed'];
  const push = await installOpenStream(page, (seq) =>
    seq > 6
      ? {
          type: `effect_${states[(seq - 7) % 3]}`,
          payload: { idem_key: 'key-a', effect_id: 'key-a' },
        }
      : undefined,
  );
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await push(Array.from({ length: 30 }, (_, index) => index + 1));
  const list = page.getByTestId('live-events');
  const toggle = page.getByRole('button', { name: /^#7 ?Effect confirmed ?24 events/ });
  expect(await list.evaluate((node) => node.scrollHeight - node.clientHeight)).toBeLessThanOrEqual(
    0,
  );
  await toggle.click();
  await expect(page.getByRole('button', { name: 'Jump to latest' })).toHaveAttribute(
    'aria-disabled',
    'false',
  );
  expect(await list.evaluate((node) => node.scrollTop)).toBe(0);
  await toggle.click();
  await expect(page.getByRole('button', { name: 'Jump to latest' })).toHaveAttribute(
    'aria-disabled',
    'true',
  );
});

test('live workspace resumes a paired browser after a reload without a token', async ({ page }) => {
  await installLiveRoutes(page);
  let paired = false;
  await page.route('**/api/v1/auth/session', (route) =>
    paired
      ? route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({
            session_id: 'session-2',
            csrf_token: CSRF,
            projects: [golden.project_id],
          }),
        })
      : route.fulfill({ status: 204 }),
  );
  await page.goto(`/?live=1&project=${golden.project_id}`);
  await connect(page);
  await expect(page.getByTestId('live-project')).toHaveText(golden.project_id);
  paired = true;
  await page.reload();
  await expect(page.getByTestId('live-project')).toHaveText(golden.project_id);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
});
