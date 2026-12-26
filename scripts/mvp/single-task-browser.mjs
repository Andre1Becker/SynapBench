#!/usr/bin/env node
// Browser step of scripts/mvp/single-task.sh: pair a headless Chromium with the
// live UI over TLS, submit the task, wait until the UI shows it `running` and
// close the browser. With BROWSER_SSH the browser runs on that device (second
// LAN device); otherwise it runs locally. Reads its JSON input, including a
// one-time enrollment token, from stdin and prints no secret. `--check` only
// verifies Playwright and, without BROWSER_SSH, the local Chromium.
//
// Needs Playwright (ui/node_modules or NODE_PATH) and a Chromium:
// CHROMIUM_PATH locally, REMOTE_CHROME and optionally SSH_KEY on a device.
// The certificate is pinned by SPKI, not installed in a trust store.
import { spawn, execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import { createRequire } from 'node:module';
import { createHash, X509Certificate } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const load = createRequire(path.join(repo, 'ui/package.json'));
let playwright;
try {
  playwright = load('playwright');
} catch {
  playwright = createRequire(path.join(process.env.NODE_PATH ?? '', 'x'))('playwright');
}
const { chromium } = playwright;
const env = process.env;
if (process.argv[2] === '--check') {
  const local = env.CHROMIUM_PATH || chromium.executablePath();
  if (!env.BROWSER_SSH && !existsSync(local)) {
    console.error(`FAIL no Chromium at ${local} (set CHROMIUM_PATH)`);
    process.exit(1);
  }
  process.exit(0);
}
const input = JSON.parse(readFileSync(0, 'utf8'));
const spki = createHash('sha256')
  .update(new X509Certificate(readFileSync(input.ca)).publicKey.export({ type: 'spki', format: 'der' }))
  .digest('base64');
const flags = [`--ignore-certificate-errors-spki-list=${spki}`];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Returns the browser and a function that ends its whole process. */
async function open() {
  if (!env.BROWSER_SSH) {
    const profile = mkdtempSync(path.join(tmpdir(), 'impkeeper-single-task-'));
    const context = await chromium.launchPersistentContext(profile, {
      args: flags,
      ...(env.CHROMIUM_PATH ? { executablePath: env.CHROMIUM_PATH } : {}),
    });
    return {
      context,
      close: async () => {
        await context.close();
        rmSync(profile, { recursive: true, force: true });
      },
    };
  }
  const ssh = [...(env.SSH_KEY ? ['-i', env.SSH_KEY, '-o', 'IdentitiesOnly=yes'] : []), '-o', 'BatchMode=yes'];
  const remote = (command) => execFileSync('ssh', [...ssh, env.BROWSER_SSH, command]).toString().trim();
  const directory = remote('mktemp -d /tmp/impkeeper-browser.XXXXXX');
  const chrome = env.REMOTE_CHROME ?? '~/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome';
  // Port 0: the device picks a free port and writes it to DevToolsActivePort.
  const device = spawn(
    'ssh',
    [...ssh, '-tt', env.BROWSER_SSH,
      `exec ${chrome} --headless=new --disable-gpu --no-first-run --remote-debugging-port=0 --user-data-dir=${directory} ${flags[0]} about:blank`],
    { stdio: 'ignore' },
  );
  let tunnel;
  const end = () => {
    tunnel?.kill();
    device.kill();
    remote(`pkill -f "[u]ser-data-dir=${directory}"; sleep 1; rm -rf ${directory}`);
  };
  let port = '';
  for (let i = 0; i < 50 && !port; i++) {
    await sleep(300);
    port = remote(`head -n 1 ${directory}/DevToolsActivePort 2>/dev/null || true`);
  }
  if (!/^[0-9]+$/.test(port)) {
    end();
    throw new Error('the remote browser reported no debugging port');
  }
  const local = await new Promise((resolve) => {
    const probe = createServer().listen(0, '127.0.0.1', () => {
      const free = probe.address().port;
      probe.close(() => resolve(free));
    });
  });
  tunnel = spawn('ssh', [...ssh, '-N', '-L', `127.0.0.1:${local}:127.0.0.1:${port}`, env.BROWSER_SSH], {
    stdio: 'ignore',
  });
  let browser;
  for (let i = 0; i < 50 && !browser; i++) {
    await sleep(300);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${local}`).catch(() => null);
  }
  if (!browser) {
    end();
    throw new Error('no CDP connection to the remote browser');
  }
  return {
    context: browser.contexts()[0],
    close: async () => {
      await (await browser.newBrowserCDPSession()).send('Browser.close').catch(() => {});
      end();
    },
  };
}

let session;
try {
  session = await open();
  const page = await session.context.newPage();
  page.setDefaultTimeout(30_000);
  const id = (name) => page.getByTestId(name);
  await page.goto(`${input.origin}/?live=1&project=${input.project}`);
  await id('live-token-input').fill(input.token);
  await id('live-connect').click();
  await id('live-project').waitFor();
  await id('live-task-id-input').fill(input.task_id);
  await id('live-goal-input').fill(input.goal);
  await id('live-submit-review').click();
  await id('live-submit-confirm').click();
  const row = id(`live-task-${input.task_id}`);
  const deadline = Date.now() + 30_000;
  let text = '';
  while (!/running/i.test(text)) {
    if (Date.now() > deadline || /completed|failed|waiting/i.test(text)) {
      throw new Error(`the UI never showed the task running (${text.replace(/\s+/g, ' ')})`);
    }
    await id('live-reload-tasks').click();
    await page.waitForTimeout(200);
    text = (await row.count()) ? await row.innerText() : '';
  }
  console.error('ok   browser showed the task running');
} catch (error) {
  console.error(`FAIL browser step: ${String(error.message).replace(/(enroll|tok)-[0-9a-f]{16,}/g, '[secret]').slice(0, 300)}`);
  process.exitCode = 1;
} finally {
  await session?.close();
}
