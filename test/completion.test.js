// Fixtures only: wire-level fake daemon on loopback, injected callback transport.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Completion, turnEventId, WATCH } from '../src/completion/core.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { sign } from '../src/events/net.js';
import { agentSnapshot, FakeDaemon } from './fake-daemon.mjs';

const HOST = 'callbacks.example.com';
const AGENT = 'aaaaaaaa-1111-2222-3333-444444444444';
const SECRET = `whsec_${Buffer.alloc(32, 9).toString('base64')}`;
const TASK = 'SECRET_TASK_BODY';

async function setup(t) {
  const fake = await new FakeDaemon().start();
  fake.agents = [agentSnapshot(AGENT, 'wks_aaaaaaaa', 'idle')];
  fake.timelines[AGENT] = [];
  const clock = { t: Date.parse('2026-12-13T00:00:00Z') };
  const rx = { posts: [], status: 200 };
  rx.post = async (req) => {
    const body = JSON.parse(req.body);
    rx.posts.push({ ...req, json: body });
    assert.equal(req.headers['webhook-signature'], sign(SECRET, req.headers['webhook-id'], req.headers['webhook-timestamp'], req.body));
    return body.type === 'verification' ? { status: 200, body: JSON.stringify({ challenge: body.challenge }) } : { status: rx.status, body: '' };
  };
  rx.events = () => rx.posts.filter((p) => !p.json.type).map((p) => p.json);
  const dir = mkdtempSync(join(tmpdir(), 'completion-'));
  const logs = [];
  const stateDir = join(dir, 'completion');
  const stateFile = join(dir, 'deliveries.json');
  const config = {
    enabled: true,
    allowSend: true,
    allowAgents: new Set([AGENT]),
    allowedHosts: new Set([HOST]),
    lostGraceMs: 10_000,
    stateDir,
    daemon: {
      ...loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '1000', PASEO_BRIDGE_STATE_FILE: stateFile }),
      allowAll: true,
      allowAgents: new Set([AGENT]),
    },
  };
  let daemon = new Daemon(config.daemon);
  let comp = new Completion(config, { daemon, post: rx.post, now: () => clock.t, log: (e) => logs.push(e) });
  const restart = async () => {
    await comp.close();
    await daemon.close();
    daemon = new Daemon(config.daemon);
    comp = new Completion(config, { daemon, post: rx.post, now: () => clock.t, log: (e) => logs.push(e) });
  };
  t.after(async () => {
    await comp.close();
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });
  const subscribe = () => comp.subscribe({ name: 'paseo.turn_finished', arguments: {}, delivery: { mode: 'webhook', url: `https://${HOST}/cb`, secret: SECRET }, cursor: null });
  const handoff = (request_id = 'request-0001', text = TASK, extra = {}) => comp.handoff({ agent_id: AGENT, request_id, text, ...extra });
  const watch = (request_id = 'request-0001') => comp.getWatch({ agent_id: AGENT, request_id });
  const startTurn = (turnId) => {
    const [m] = fake.queues[AGENT];
    assert.ok(m, 'expected queued message');
    fake.turnIds[m.id] = turnId;
    fake.deliver(AGENT, m.id);
    Object.assign(fake.agents[0], { status: 'running', activeTurn: { turnId, startedAt: null } });
  };
  const endTurn = async (turnId, type = 'turn_completed') => {
    Object.assign(fake.agents[0], { status: type === 'turn_failed' ? 'error' : 'idle', activeTurn: null });
    const extra = type === 'turn_failed' ? { error: 'PRIVATE_ERROR' } : type === 'turn_canceled' ? { reason: 'user' } : {};
    const n = fake.stream(AGENT, { type, turnId, ...extra });
    await new Promise((r) => setTimeout(r, 40));
    return n;
  };
  return {
    fake, clock, rx, dir, stateDir, logs, config,
    get comp() { return comp; },
    subscribe, handoff, watch, startTurn, endTurn, restart,
    tick: () => comp.tick(),
  };
}

test('handoff: queued, then running, then completed exactly once; duplicates and restart do not resend', async (t) => {
  const s = await setup(t);
  assert.ok((await s.subscribe()).id);
  const first = await s.handoff();
  assert.equal(first.watch.state, 'watching');
  // Default watch TTL is 7 days (not 6h!)
  const ttlMs = Date.parse(first.watch.expires_at) - Date.parse(first.watch.registered_at);
  assert.equal(ttlMs, WATCH.defaultTtlMs);
  assert.ok(ttlMs >= 7 * 24 * 3600_000);
  await s.tick();
  assert.equal((await s.watch()).state, 'watching');
  s.startTurn('turn-1');
  await s.tick();
  assert.equal((await s.watch()).turn_id, 'turn-1');
  assert.equal(await s.endTurn('turn-1'), 1);
  await s.tick();
  await s.tick();
  const again = await s.handoff();
  assert.equal(again.delivery.deduplicated, true);
  assert.equal(again.watch.state, 'completed');
  await s.endTurn('turn-1');
  await s.restart();
  await s.tick();
  assert.deepEqual(s.rx.events(), [{ eventId: turnEventId(AGENT, 'request-0001'), name: 'paseo.turn_finished', timestamp: '2026-12-13T00:00:00.000Z', data: { agentId: AGENT, requestId: 'request-0001', status: 'completed' }, cursor: null }]);
  assert.equal(s.fake.sends.length, 1);
  const w = await s.watch();
  assert.deepEqual([w.succeeded, w.notifications], [true, [{ attempts: 1, result: 'delivered' }]]);
  const stored = readFileSync(join(s.stateDir, 'canary.json'), 'utf8');
  assert.ok(!stored.includes(TASK));
});

test('idle is not success; earlier or other turns are ignored; failed and canceled are distinct', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  for (const [req, turn, type, status] of [['request-fail', 'turn-f', 'turn_failed', 'failed'], ['request-canc', 'turn-c', 'turn_canceled', 'canceled']]) {
    await s.handoff(req);
    s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-earlier' });
    await s.tick();
    assert.equal((await s.watch(req)).state, 'watching');
    s.startTurn(turn);
    await s.tick();
    s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-other' });
    s.fake.stream(AGENT, { type: 'turn_completed' });
    await s.tick();
    assert.equal((await s.watch(req)).state, 'watching');
    await s.endTurn(turn, type);
    await s.tick();
    const w = await s.watch(req);
    assert.deepEqual([w.state, w.succeeded], [status, false]);
  }
  assert.deepEqual(s.rx.events().map((e) => e.data.status), ['failed', 'canceled']);
});

test('a terminal event that arrives before the turn is bound is still matched', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff();
  s.startTurn('turn-fast');
  await s.endTurn('turn-fast');
  await s.tick();
  assert.equal(s.rx.events()[0].data.status, 'completed');
});

test('lost signal => unknown after grace period, never success', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff();
  s.startTurn('turn-1');
  await s.tick();
  await s.comp.close();
  await s.endTurn('turn-1');
  await s.restart();
  await s.tick();
  assert.equal((await s.watch()).state, 'watching');
  s.clock.t += s.config.lostGraceMs;
  await s.tick();
  assert.equal((await s.watch()).state, 'unknown');
  assert.deepEqual(s.rx.events().map((e) => e.data.status), ['unknown']);
});

test('expiry => timed_out; cancel suppresses; late subscriber gets bounded replay only', async (t) => {
  const s = await setup(t);
  await s.handoff('request-exp1', 'a', { ttl_ms: 60_000 });
  s.clock.t += 60_000;
  await s.tick();
  assert.equal((await s.watch('request-exp1')).state, 'timed_out');
  await s.handoff('request-cancel', 'b');
  await s.comp.cancelWatch({ agent_id: AGENT, request_id: 'request-cancel' });
  s.startTurn('turn-x');
  s.startTurn('turn-y');
  await s.endTurn('turn-y');
  await s.tick();
  await s.subscribe();
  await s.tick();
  assert.deepEqual(s.rx.events().map((e) => e.data.requestId), ['request-exp1']);

  const n = await setup(t);
  await n.handoff('request-old1', 'a', { ttl_ms: 60_000 });
  n.clock.t += 60_000;
  await n.tick();
  n.clock.t += WATCH.replayMs + 1;
  await n.subscribe();
  await n.tick();
  assert.equal(n.rx.events().length, 0);
});

test('retry is bounded and unsubscribe stops it', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  s.rx.status = 500;
  await s.handoff();
  s.startTurn('turn-1');
  await s.endTurn('turn-1');
  for (let i = 0; i < 8; i++) { await s.tick(); s.clock.t += 90_000; }
  assert.equal(s.rx.events().length, 5);
  await s.handoff('request-0002');
  s.startTurn('turn-2');
  await s.endTurn('turn-2');
  await s.subscribe();
  await s.tick();
  await s.comp.unsubscribe({ name: 'paseo.turn_finished', arguments: {}, delivery: { mode: 'webhook', url: `https://${HOST}/cb` } });
  s.clock.t += 90_000;
  const before = s.rx.events().length;
  await s.tick();
  assert.equal(s.rx.events().length, before);
});

test('explicit watchTurn: only the running turn or own request; conflicts checked', async (t) => {
  const s = await setup(t);
  await assert.rejects(s.comp.watchTurn({ agent_id: AGENT, request_id: 'existing-01' }), (e) => e.code === 'not_watchable');
  Object.assign(s.fake.agents[0], { status: 'running', activeTurn: { turnId: 'turn-live', startedAt: null } });
  await assert.rejects(s.comp.watchTurn({ agent_id: AGENT, request_id: 'existing-01', turn_id: 'turn-old' }), (e) => e.code === 'not_watchable');
  const w = await s.comp.watchTurn({ agent_id: AGENT, request_id: 'existing-01' });
  assert.equal(w.turn_id, 'turn-live');
  await assert.rejects(s.comp.watchTurn({ agent_id: AGENT, request_id: 'existing-01', turn_id: 'turn-other' }), (e) => e.code === 'request_id_conflict');
});
