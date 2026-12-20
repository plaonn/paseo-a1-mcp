// Fixtures only: wire-level fake Paseo daemon on 127.0.0.1 and an injected callback transport.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Attention, eventIdFor, isUserQuestion, RETRY } from '../src/attention/core.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { sign } from '../src/events/net.js';
import { agentSnapshot, FakeDaemon } from './fake-daemon.mjs';

const HOST = 'callbacks.example.com';
const AGENT = 'aaaaaaaa-1111-2222-3333-444444444444';
const OTHER = 'bbbbbbbb-1111-2222-3333-444444444444';
const SECRET = `whsec_${Buffer.alloc(32, 7).toString('base64')}`;
const PRIVATE = ['PROMPT_TEXT', 'rm -rf /Users/secret', '/Users/secret', 'permission-req'];
const subscribeParams = (url = `https://${HOST}/cb?t=CALLBACKTOKEN`) => ({
  name: 'paseo.attention_required',
  arguments: {},
  delivery: { mode: 'webhook', url, secret: SECRET },
  cursor: null,
});

const request = (id, over = {}) => ({
  id, provider: 'claude', name: 'AskUserQuestion', kind: 'question', title: 'PROMPT_TEXT which one?', description: 'PROMPT_TEXT',
  input: { questions: [{ question: 'PROMPT_TEXT', command: 'rm -rf /Users/secret' }] }, metadata: { path: '/Users/secret' }, ...over,
});

async function setup(t) {
  const fake = await new FakeDaemon().start();
  fake.agents = [
    agentSnapshot(AGENT, 'wks_aaaaaaaa', 'running'),
    agentSnapshot(OTHER, 'wks_aaaaaaaa', 'running', { pendingPermissions: [request('permission-req-other')] }),
  ];
  const clock = { t: Date.parse('2026-12-13T00:00:00Z') };
  const rx = { posts: [], status: 200 };
  rx.post = async (req) => {
    const body = JSON.parse(req.body);
    rx.posts.push({ ...req, json: body });
    assert.equal(req.headers['webhook-signature'], sign(SECRET, req.headers['webhook-id'], req.headers['webhook-timestamp'], req.body));
    return body.type === 'verification' ? { status: 200, body: JSON.stringify({ challenge: body.challenge }) } : { status: rx.status, body: '' };
  };
  rx.events = () => rx.posts.filter((p) => !p.json.type);
  const root = mkdtempSync(join(tmpdir(), 'attention-'));
  const stateDir = join(root, 'state');
  const config = {
    enabled: true,
    allowAgents: new Set([AGENT]),
    allowedHosts: new Set([HOST]),
    stateDir,
    daemon: loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '1000' }),
  };
  const logs = [];
  const daemons = [];
  const make = (cfg = config) => {
    const daemon = new Daemon(cfg.daemon);
    daemons.push(daemon);
    return new Attention(cfg, { daemon, post: rx.post, now: () => clock.t, log: (e) => logs.push(e) });
  };
  t.after(async () => {
    for (const d of daemons) await d.close();
    await fake.stop();
    rmSync(root, { recursive: true, force: true });
  });
  const pend = (...requests) => { fake.agents[0].pendingPermissions = requests; };
  const fetched = () => fake.frames.filter((f) => f.type === 'fetch_agent_request').map((f) => f.agentId);
  return { fake, rx, config, clock, logs, make, pend, fetched, stateDir, attention: make() };
}
const noPrivate = (value) => {
  const s = JSON.stringify(value);
  for (const bad of [...PRIVATE, SECRET, 'CALLBACKTOKEN', HOST]) assert.ok(!s.includes(bad), `leaked ${bad}`);
};

test('disabled watcher neither reads Paseo nor sends', async (t) => {
  const s = await setup(t);
  await s.attention.subscribe(subscribeParams());
  s.pend(request('permission-req-1'));
  await s.make({ ...s.config, enabled: false }).tick();
  assert.equal(s.fetched().length, 0);
  assert.equal(s.rx.events().length, 0);
});

test('positive: one minimal signed event per pending question, only for the monitored agent', async (t) => {
  const s = await setup(t);
  s.pend(request('permission-req-1'));
  await s.attention.tick();
  assert.equal(s.fetched().length, 0, 'no subscriber: Paseo is not read');
  await s.attention.subscribe(subscribeParams());
  await s.attention.tick();
  await s.attention.tick();
  const [e, ...rest] = s.rx.events();
  assert.equal(rest.length, 0);
  assert.deepEqual(e.json, {
    eventId: eventIdFor(AGENT, 'permission-req-1'),
    name: 'paseo.attention_required',
    timestamp: '2026-12-13T00:00:00.000Z',
    data: { agentId: AGENT, kind: 'question' },
    cursor: null,
  });
  assert.deepEqual([...new Set(s.fetched())], [AGENT]);
  s.pend(request('permission-req-2', { provider: 'codex', name: 'request_user_input' }));
  await s.attention.tick();
  assert.equal(s.rx.events().length, 2);
  noPrivate([s.rx.events().map((p) => p.body), s.logs, await s.attention.status()]);
  const stored = readFileSync(join(s.stateDir, 'canary.json'), 'utf8');
  for (const bad of ['PROMPT_TEXT', '/Users/secret', 'permission-req']) assert.ok(!stored.includes(bad), bad);
});

test('negative: approvals, plans, modes, unverified question sources and archived agents do not alert', async (t) => {
  const s = await setup(t);
  await s.attention.subscribe(subscribeParams());
  s.pend(
    request('permission-req-t', { kind: 'tool', name: 'Bash' }),
    request('permission-req-p', { kind: 'plan', name: 'ExitPlanMode' }),
    request('permission-req-m', { kind: 'mode', name: 'SetMode' }),
    request('permission-req-o', { kind: 'other' }),
    request('permission-req-x', { provider: 'opencode', name: 'question' }),
    request('permission-req-y', { kind: 'tool', name: 'AskUserQuestion' })
  );
  await s.attention.tick();
  Object.assign(s.fake.agents[0], { pendingPermissions: [request('permission-req-a')], archivedAt: '2026-12-13T00:00:00Z' });
  await s.attention.tick();
  assert.equal(s.rx.events().length, 0);
  assert.equal(isUserQuestion(request('')), false);
});

test('restart and reconnect: same pending request is not repeated; daemon outage costs no attempts', async (t) => {
  const s = await setup(t);
  await s.attention.subscribe(subscribeParams());
  s.pend(request('permission-req-1'));
  await s.attention.tick();
  s.fake.dropConnections();
  await s.attention.tick();
  await s.make().tick();
  assert.equal(s.rx.events().length, 1);

  s.rx.status = 503;
  s.pend(request('permission-req-2'));
  await s.attention.tick();
  await s.fake.stop();
  s.clock.t += 60_000;
  const restarted = s.make();
  await restarted.tick();
  assert.equal(s.rx.events().length, 2);
  await s.fake.start();
  s.rx.status = 200;
  await restarted.tick();
  const attempts = s.rx.events().filter((p) => p.json.eventId === eventIdFor(AGENT, 'permission-req-2'));
  assert.equal(attempts.length, 2);
  assert.equal(attempts[0].body, attempts[1].body);
});

test('retry is finite with backoff; answered question is not retried; 410 ends subscription', async (t) => {
  const s = await setup(t);
  await s.attention.subscribe(subscribeParams());
  s.rx.status = 500;
  s.pend(request('permission-req-retry'));
  for (let i = 0; i < RETRY.maxAttempts + 2; i++) {
    await s.attention.tick();
    s.clock.t += 120_000;
  }
  assert.equal(s.rx.events().length, RETRY.maxAttempts);

  s.pend(request('permission-req-answered'));
  await s.attention.tick();
  s.pend();
  s.clock.t += 120_000;
  await s.attention.tick();
  assert.equal(s.rx.events().filter((p) => p.json.eventId === eventIdFor(AGENT, 'permission-req-answered')).length, 1);

  s.rx.status = 410;
  s.pend(request('permission-req-gone'));
  await s.attention.tick();
  assert.equal((await s.attention.subscribers()).length, 0);
});
