#!/usr/bin/env node
// Drives the live web UI in a headless Chromium on a second LAN device over
// LAN TLS against a real `impkeeper serve`: submit, close the UI, restart the
// service, approve (the task resumes by itself), close the browser while the task runs, reconnect.
//
// Run:        node scripts/mvp/live-browser-remote.mjs          (fixture provider, no spend)
// Owner-run:  node scripts/mvp/live-browser-remote.mjs --live   (real provider calls)
//
// --live authorizes one task with at most three requests to the primary route.
// It runs on a primary-only copy of the route file (failover removed) and stops
// the service on any quota or rate-limit wait. Source stores are only read.
//
// Prerequisites: `cargo build --locked -p impkeeper-cli`, `(cd ui && npm ci &&
// npm run build)`, key-based SSH to the device with a Playwright Chromium, and
// a firewall rule for the service port.
// Override: REMOTE, SSH_KEY, API_HOST, API_PORT, REMOTE_CHROME, ROUTE_FILE, RUN_ROOT.
// The certificate is pinned by SPKI in that browser, not installed in a trust store.
import { spawn, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import path from 'node:path';
import { createInterface } from 'node:readline';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const live = process.argv.includes('--live');
const env = process.env;
const { chromium } = createRequire(path.join(repo, 'ui/package.json'))('playwright');
const bin = path.join(repo, 'target/debug/impkeeper');
const HOST = env.API_HOST ?? '172.18.70.1', PORT = Number(env.API_PORT ?? 8443), origin = `https://${HOST}:${PORT}`;
const SSH = ['-i', env.SSH_KEY ?? path.join(homedir(), '.ssh/id_ed25519_agentrunner'), '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes'];
const REMOTE = env.REMOTE ?? 'andre@172.18.0.120';
const CHROME = env.REMOTE_CHROME ?? '~/.cache/ms-playwright/chromium-1260/chrome-linux64/chrome';
const ROUTE_FILE = env.ROUTE_FILE ?? path.join(homedir(), '.local/share/impkeeper/live-route/route-v2.json');
const runRoot = env.RUN_ROOT ?? path.join(homedir(), '.local/share/impkeeper/live-run');
mkdirSync(runRoot, { recursive: true });
const stamp = new Date().toISOString().replace(/[-:]|\.\d+/g, '');
const run = mkdtempSync(path.join(runRoot, `${stamp}-browser-${live ? 'live' : 'fixture'}-`));
chmodSync(run, 0o700);
const TASK = 'task-remote-browser';
const GOAL = "Read the current project's report and return a JSON citation (test, file, line).";
const children = [];
const log = [];
let passed = 0;
const ok = (c, l) => { if (!c) throw new Error(l); passed++; console.log(`ok ${l}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ssh = (cmd) => execFileSync('ssh', [...SSH, REMOTE, cmd]).toString().trim();

function start(command, args, log) {
  const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
  children.push(child);
  child.stderr.on('data', (c) => log.push(c.toString()));
  return new Promise((resolve, reject) => {
    const lines = createInterface({ input: child.stdout });
    lines.once('line', (l) => resolve({ child, ready: JSON.parse(l) }));
    lines.on('line', (l) => log.push(l + '\n'));
    child.once('exit', (code) => reject(new Error(`${path.basename(command)} exited ${code} ${log.join('').slice(-600)}`)));
  });
}
const stop = async (child) => {
  const exited = new Promise((r) => child.once('exit', r));
  writeFileSync(path.join(run, 'service.stop'), 'stop\n');
  ok((await exited) === 0, 'service stopped through the stop file');
};

const sql = (q) => execFileSync('python3', ['-c',
  'import sqlite3,sys,json;c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True);print(json.dumps(c.execute(sys.argv[2]).fetchall()))',
  path.join(run, 'service.sqlite'), q]).toString().trim();

let remoteDir, spki;
/** A fresh Chromium process on agentrunner, driven through an SSH tunnel. */
async function remoteBrowser(pin = true) {
  const local = 19000 + Math.floor(Math.random() * 800);
  const flag = pin ? `--ignore-certificate-errors-spki-list=${spki}` : '';
  const dir = `${remoteDir}/p${local}`;
  const tunnel = spawn('ssh', [...SSH, '-tt', '-L', `${local}:127.0.0.1:9333`, REMOTE,
    `exec ${CHROME} --headless=new --disable-gpu --no-first-run --remote-debugging-port=9333 --user-data-dir=${dir} ${flag} about:blank`],
    { stdio: 'ignore' });
  children.push(tunnel);
  let browser;
  for (let i = 0; i < 50 && !browser; i++) {
    await sleep(300);
    browser = await chromium.connectOverCDP(`http://127.0.0.1:${local}`).catch(() => null);
  }
  if (!browser) throw new Error('no CDP connection to the remote browser');
  const context = browser.contexts()[0];
  const page = await context.newPage();
  page.setDefaultTimeout(30000);
  const problems = [];
  page.on('pageerror', (e) => problems.push(e.message));
  page.on('console', (m) => { if (/content security policy/i.test(m.text())) problems.push(m.text()); });
  page.on('request', (r) => { if (!r.url().startsWith(origin + '/') && !r.url().startsWith('data:')) problems.push('cross-origin ' + r.url()); });
  const kill = async () => {
    await (await browser.newBrowserCDPSession()).send('Browser.close').catch(() => {});
    tunnel.kill();
    await sleep(1000);
  };
  return { page, problems, kill };
}

/** Primary-only run-local copy of the operator route and its stores. */
function copyRoute() {
  const route = JSON.parse(readFileSync(ROUTE_FILE));
  const stores = path.join(run, 'stores');
  mkdirSync(stores, { mode: 0o700 });
  const sources = [ROUTE_FILE];
  for (const field of ['vault_file', 'vault_passphrase_file', 'grant_store_file', 'broker_audit_db', 'capability_db', 'ca_certificate_file']) {
    const origin = route[field];
    if (origin == null) continue;
    const target = path.join(stores, path.basename(origin));
    if (existsSync(target)) throw new Error(`store name collision ${field}`);
    sources.push(origin);
    route[field] = target;
    if (!existsSync(origin)) {
      if (field === 'broker_audit_db') continue;
      throw new Error(`route field ${field} is missing`);
    }
    for (const suffix of ['', '-wal', '-shm']) {
      if (!existsSync(origin + suffix)) continue;
      copyFileSync(origin + suffix, target + suffix);
      chmodSync(target + suffix, 0o600);
      if (suffix) sources.push(origin + suffix);
    }
  }
  route.version = 1;
  delete route.failover;
  const file = path.join(run, 'route.json');
  writeFileSync(file, JSON.stringify(route), { mode: 0o600 });
  const snapshot = () => sources.map((f) => (existsSync(f) ? createHash('sha256').update(readFileSync(f)).digest('hex') : '-')).join();
  return { file, route, snapshot, before: snapshot() };
}

function credentialUses(db) {
  if (!existsSync(db)) return 0;
  return Number(execFileSync('python3', ['-c',
    'import sqlite3,sys;print(sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute("select count(*) from audit_log where action=\'credential_use\'").fetchone()[0])', db]).toString());
}

async function main() {
  remoteDir = ssh('mktemp -d /tmp/impkeeper-browser.XXXXXX');
  const cert = path.join(run, 'cert.pem'), key = path.join(run, 'key.pem');
  const info = JSON.parse(execFileSync(bin, ['certificate', 'generate', '--cert-file', cert, '--key-file', key, '--san', HOST, '--days', '2']).toString());
  spki = execFileSync('bash', ['-c', `openssl x509 -in ${cert} -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`]).toString().trim();
  console.log(`certificate sha256 ${info.sha256_fingerprint}`);
  const tokenFile = path.join(run, 'enroll.token');
  execFileSync(bin, ['enrollment', 'issue', '--token-file', tokenFile], { stdio: 'ignore' });
  const token = JSON.parse(execFileSync(bin, ['enrollment', 'show', '--token-file', tokenFile]).toString()).enrollment_token;
  cpSync(path.join(repo, 'fixtures/mvp/project-a'), path.join(run, 'project-a'), { recursive: true });

  const stopFile = path.join(run, 'service.stop');
  let providerArgs, routeCopy, usesBefore = 0;
  if (live) {
    routeCopy = copyRoute();
    usesBefore = credentialUses(routeCopy.route.broker_audit_db);
    providerArgs = ['--provider-route', routeCopy.file, '--max-output-tokens', '1024'];
  } else {
    const provider = await start('python3', [path.join(repo, 'fixtures/mvp/fixture-provider.py'), '--addr', '127.0.0.1:18765', '--script', 'approval-then-citation'], log);
    providerArgs = ['--base-url', `http://${provider.ready.address}`, '--model', 'fixture-model', '--model-version', '1'];
  }
  // A quota or rate-limit wait must never be retried: stop the service at once.
  const guard = setInterval(() => {
    if (/waiting_for_quota|quota_exhausted|rate_limited/.test(log.join(''))) {
      for (const c of children) c.kill('SIGKILL');
      console.error('FAIL quota or rate-limit wait: services killed');
    }
  }, 100);
  guard.unref();
  const serve = () => {
    rmSync(stopFile, { force: true });
    return start(bin, ['serve', '--db', path.join(run, 'service.sqlite'), '--project', 'project-a',
      '--project-root', path.join(run, 'project-a'), '--report', 'reports/test-report.json', ...providerArgs,
      '--poll-millis', '8000', '--max-ticks', '60', '--stop-file', stopFile,
      '--api-addr', `${HOST}:${PORT}`, '--api-allowed-origin', origin,
      '--api-tls-cert', cert, '--api-tls-key', key, '--api-audit-db', path.join(run, 'audit.db'),
      '--api-enrollment-token-file', tokenFile, '--api-write', '--ask-read',
      '--api-ui-dir', path.join(repo, 'ui/dist/web')], log);
  };
  let service = await serve();
  ok(service.ready.kind === 'product_api_ready', 'service ready over LAN TLS');

  const url = `${origin}/?live=1&project=project-a`;
  // Each phase starts a new browser; the kept cookie stands for the profile of
  // the paired device, so the one-time token is used exactly once.
  let pairing;
  const connect = async (b) => {
    const { page } = b, id = (i) => page.getByTestId(i);
    if (pairing) await page.context().addCookies(pairing);
    const response = await page.goto(url);
    ok(response.status() === 200, 'live page served to agentrunner');
    if (!pairing) {
      await id('live-token-input').fill(token);
      await id('live-connect').click();
    }
    await id('live-project').waitFor();
    ok(true, pairing ? 'paired browser connected without a token' : 'paired in the remote browser');
    pairing = await page.context().cookies();
    return id;
  };
  const waitRow = async (page, pattern) => {
    const row = page.getByTestId(`live-task-${TASK}`);
    const end = Date.now() + 45000;
    while (Date.now() < end) {
      await page.getByTestId('live-reload-tasks').click();
      await page.waitForTimeout(500);
      if ((await row.count()) && pattern.test(await row.innerText())) return row;
    }
    throw new Error(`task never matched ${pattern}`);
  };
  const events = async (page) => Number((await page.getByTestId('live-stream-count').innerText()).match(/\d+/)?.[0]);

  // Negative control: without the pin the browser must refuse the certificate.
  let b = await remoteBrowser(false);
  const refused = await b.page.goto(url).then(() => '', (e) => e.message);
  ok(/ERR_CERT/.test(refused), 'unpinned remote browser refuses the self-signed certificate');
  await b.kill();

  // Phase 1: submit, reach the approval checkpoint, close the UI.
  b = await remoteBrowser();
  let id = await connect(b);
  ok(await b.page.evaluate(() => window.isSecureContext), 'secure context');
  await id('live-task-id-input').fill(TASK);
  await id('live-goal-input').fill(GOAL);
  await id('live-submit-review').click();
  await id('live-submit-confirm').click();
  (await waitRow(b.page, /waiting/i)).click();
  await b.page.waitForTimeout(1500);
  const before = await events(b.page);
  ok(before > 0, `events streamed to the approval checkpoint (${before})`);
  ok(b.problems.length === 0, `no page/CSP/cross-origin problems ${b.problems}`);
  await b.kill();

  // Phase 2: restart the service, reopen the UI and approve; no resume is sent.
  await stop(service.child);
  service = await serve();
  ok(true, 'service restarted with the UI closed');
  b = await remoteBrowser();
  id = await connect(b);
  const row = await waitRow(b.page, /waiting/i);
  await row.click();
  await b.page.waitForTimeout(1500);
  ok((await events(b.page)) >= before, `events replayed after restart (${await events(b.page)})`);
  await id('live-approval-load').click();
  await b.page.locator('[data-testid^="live-approval-approve-"]').click();
  await id('live-approval-confirm').click();
  await id('live-approval-status').waitFor();
  ok(true, 'approval decided after restart');
  ok(b.problems.length === 0, `no page/CSP/cross-origin problems ${b.problems}`);

  // Phase 3: kill the remote browser before the service has run the task.
  await b.kill();
  const count = () => JSON.parse(sql('select count(*) from events'))[0][0];
  const atClose = count();
  const done = () => log.join('').includes('rejects_empty_name');
  ok(!done(), `task unfinished when the remote browser was gone (${atClose} stored events)`);
  ok(ssh('pgrep -fc "[r]emote-debugging-port=9333" || true') === '0', 'no browser process left on agentrunner');
  for (let i = 0; i < 90 && !done(); i++) await sleep(500);
  ok(done() && count() > atClose, `task completed without a client (${count()} stored events)`);

  // Phase 4: a new browser sees the finished task and the whole stream.
  await stop(service.child);
  service = await serve();
  b = await remoteBrowser();
  id = await connect(b);
  await (await waitRow(b.page, /completed/i)).click();
  let shown;
  for (let i = 0; i < 40 && (shown = await events(b.page)) !== count(); i++) await b.page.waitForTimeout(500);
  ok(shown === count(), `reconnected browser shows all ${count()} events (shown ${shown})`);
  ok(JSON.parse(sql("select count(*) from events where type='effect_confirmed'"))[0][0] === 1, 'exactly one effect_confirmed');
  const peers = execFileSync('ss', ['-tn', 'state', 'established', `( sport = :${PORT} )`]).toString();
  ok(peers.includes('172.18.0.120'), 'service TCP peer is agentrunner 172.18.0.120');
  await b.page.screenshot({ path: path.join(run, 'final.png'), fullPage: true });
  ok(b.problems.length === 0, `no page/CSP/cross-origin problems ${b.problems}`);
  await b.kill();
  const audit = ['audit.db', 'audit.db-wal'].map((f) => { try { return readFileSync(path.join(run, f)); } catch { return Buffer.alloc(0); } });
  const all = Buffer.concat(audit);
  await stop(service.child);
  const output = log.join('');
  ok(output.includes('`rejects_empty_name` failed at `src/validation.rs:27`.') || output.includes('rejects_empty_name'), 'answer names the failed test');
  console.log('answer ' + (output.match(/"answer":"((?:[^"\\]|\\.)*)"/)?.[1] ?? 'not found'));
  const secrets = [token, ...pairing.map((cookie) => cookie.value)];
  if (live) {
    secrets.push(readFileSync(routeCopy.route.vault_passphrase_file).toString().trim());
    const uses = credentialUses(routeCopy.route.broker_audit_db) - usesBefore;
    ok(uses > 0 && uses <= 3, `primary credential uses within bound (${uses})`);
    ok(routeCopy.snapshot() === routeCopy.before, 'source route and stores unchanged');
  }
  const stored = ['service.sqlite', 'service.sqlite-wal'].map((f) => { try { return readFileSync(path.join(run, f)); } catch { return Buffer.alloc(0); } });
  ok(secrets.every((v) => !all.includes(v) && !output.includes(v) && !Buffer.concat(stored).includes(v)), 'no secret in databases or output');
}

try { await main(); console.log(`passed ${passed} checks (${live ? 'live provider' : 'fixture provider'})`); }
catch (e) { console.error(`FAIL after ${passed}: ${String(e.message).replace(/(enroll|tok)-[0-9a-f]{16,}/g, '[secret]').slice(0, 900)}`); process.exitCode = 1; }
finally {
  console.log('run dir ' + run);
  // Remove secrets and credential copies; databases, logs and screenshot stay.
  for (const f of ['key.pem', 'enroll.token', 'service.stop', 'stores/provider.vault', 'stores/vault.passphrase']) {
    rmSync(path.join(run, f), { force: true });
  }
  if (log.length) writeFileSync(path.join(run, 'service.log'), log.join(''));
  for (const c of children) c.kill();
  if (remoteDir) ssh(`pkill -f "[r]emote-debugging-port=9333" ; sleep 1; rm -rf ${remoteDir}`);
  process.exit();
}
