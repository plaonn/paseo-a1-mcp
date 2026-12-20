// Synthetic proof for the exact-turn outcome boundary (see docs/turn-receipt.md).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Completion, turnEventId } from '../src/completion/core.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { sign } from '../src/events/net.js';
import { agentSnapshot, assistantMsg, FakeDaemon } from './fake-daemon.mjs';

const HOST = 'callbacks.example.com';
const AGENT = 'aaaaaaaa-1111-2222-3333-444444444444';
const OTHER = 'bbbbbbbb-1111-2222-3333-444444444444';
const SECRET = `whsec_${Buffer.alloc(32, 9).toString('base64')}`;
const TASK = 'SECRET_TASK_BODY';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const liveSubscribers = (fake, agentId) => [...fake.watchers].filter(([ws, subs]) => ws.readyState === 1 && [...subs.values()].some((ids) => ids.has(agentId))).length;
async function untilTrue(fn, ms = 8000) {
  const end = Date.now() + ms;
  while (!(await fn())) {
    if (Date.now() > end) throw new Error('condition not reached');
    await sleep(50);
  }
}

async function setup(t) {
  const fake = await new FakeDaemon().start();
  fake.agents = [agentSnapshot(AGENT, 'wks_aaaaaaaa', 'idle'), agentSnapshot(OTHER, 'wks_aaaaaaaa', 'idle')];
  fake.timelines[AGENT] = [];
  const clock = { t: Date.parse('2026-12-13T00:00:00Z') };
  const rx = { posts: [] };
  rx.post = async (req) => {
    const body = JSON.parse(req.body);
    rx.posts.push({ ...req, json: body });
    assert.equal(req.headers['webhook-signature'], sign(SECRET, req.headers['webhook-id'], req.headers['webhook-timestamp'], req.body));
    return body.type === 'verification' ? { status: 200, body: JSON.stringify({ challenge: body.challenge }) } : { status: 200, body: '' };
  };
  rx.events = () => rx.posts.filter((p) => !p.json.type).map((p) => p.json);
  const dir = mkdtempSync(join(tmpdir(), 'turn-receipt-'));
  const stateDir = join(dir, 'completion');
  const stateFile = join(dir, 'deliveries.json');
  const logs = [];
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
  const handoff = (request_id = 'request-0001', text = TASK) => comp.handoff({ agent_id: AGENT, request_id, text });
  const watch = (request_id = 'request-0001') => comp.getWatch({ agent_id: AGENT, request_id });
  const startTurn = (turnId) => {
    const [m] = fake.queues[AGENT];
    fake.turnIds[m.id] = turnId;
    fake.deliver(AGENT, m.id);
    Object.assign(fake.agents[0], { status: 'running', activeTurn: { turnId, startedAt: null } });
  };
  const endTurn = async (turnId, type = 'turn_completed') => {
    Object.assign(fake.agents[0], { status: type === 'turn_failed' ? 'error' : 'idle', activeTurn: null });
    const extra = type === 'turn_failed' ? { error: 'PRIVATE_ERROR' } : type === 'turn_canceled' ? { reason: 'user' } : {};
    const n = fake.stream(AGENT, { type, turnId, ...extra });
    await sleep(50);
    return n;
  };
  return { fake, clock, rx, dir, stateDir, logs, config, subscribe, handoff, watch, startTurn, endTurn, restart, tick: () => comp.tick() };
}

const persisted = (s) => readdirSync(s.stateDir).filter((f) => f.endsWith('.json')).map((f) => readFileSync(join(s.stateDir, f), 'utf8')).join('\n');

test('reconnect gap: terminal event fires while connection is down => unknown, never completed', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff();
  s.startTurn('turn-1');
  await s.tick();
  assert.equal((await s.watch()).turn_id, 'turn-1');

  s.fake.dropConnections();
  s.fake.timelines[AGENT].push(assistantMsg('Done. The task completed successfully.', 'm-ai'));
  assert.equal(await s.endTurn('turn-1'), 0);
  Object.assign(s.fake.agents[0], { status: 'idle', lastUsage: { inputTokens: 0, outputTokens: 0, totalCostUsd: 0 } });

  await untilTrue(() => liveSubscribers(s.fake, AGENT) > 0);
  await s.tick();
  assert.equal((await s.watch()).state, 'watching');
  s.clock.t += s.config.lostGraceMs;
  await s.tick();
  const w = await s.watch();
  assert.deepEqual([w.state, w.succeeded], ['unknown', false]);
  assert.deepEqual(s.rx.events().map((e) => e.data.status), ['unknown']);
  assert.equal(s.fake.sends.length, 1);
});

test('reconnect before terminal event: exact event after restoration still resolves', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff();
  s.startTurn('turn-1');
  await s.tick();
  s.fake.dropConnections();
  await untilTrue(() => liveSubscribers(s.fake, AGENT) > 0);
  assert.equal(await s.endTurn('turn-1'), 1);
  await s.tick();
  assert.equal((await s.watch()).state, 'completed');
});

test('turn_failed.code is untyped in 0.21.1: reported as plain "failed", no provider text exposed or stored', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff();
  s.startTurn('turn-1');
  await s.tick();
  Object.assign(s.fake.agents[0], { status: 'error', activeTurn: null, lastError: 'PRIVATE_LAST_ERROR' });
  s.fake.stream(AGENT, { type: 'turn_failed', turnId: 'turn-1', error: 'PRIVATE_ERROR', code: 'usage_limit_exceeded', diagnostic: 'PRIVATE_DIAG' });
  await sleep(60);
  await s.tick();
  const w = await s.watch();
  assert.deepEqual([w.state, w.succeeded, w.reason], ['failed', false, 'terminal event for this exact turn']);
  assert.deepEqual(Object.keys(s.rx.events()[0].data).sort(), ['agentId', 'requestId', 'status']);
  const seen = JSON.stringify([w, s.rx.posts.map((p) => p.body), s.logs]) + persisted(s);
  for (const bad of ['usage_limit_exceeded', 'PRIVATE_DIAG', 'PRIVATE_ERROR', 'PRIVATE_LAST_ERROR', TASK]) assert.ok(!seen.includes(bad), bad);
});

test('zero usage is not failure; error status without exact event is unknown, not failed', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff('request-zero');
  s.startTurn('turn-z');
  await s.tick();
  s.fake.stream(AGENT, { type: 'usage_updated', turnId: 'turn-z', usage: { inputTokens: 0, outputTokens: 0, totalCostUsd: 0 } });
  await s.tick();
  assert.equal((await s.watch('request-zero')).state, 'watching');
  s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-z', usage: { inputTokens: 0, outputTokens: 0, totalCostUsd: 0 } });
  await sleep(60);
  await s.tick();
  assert.equal((await s.watch('request-zero')).state, 'completed');

  await s.handoff('request-err');
  s.startTurn('turn-e');
  await s.tick();
  Object.assign(s.fake.agents[0], { status: 'error', activeTurn: null, lastError: 'quota: 0 remaining' });
  await s.tick();
  s.clock.t += s.config.lostGraceMs;
  await s.tick();
  assert.equal((await s.watch('request-err')).state, 'unknown');
});

test('turn identity and dedup: stale turn ignored; conflicting re-delivery keeps first exact outcome', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.handoff('request-0001');
  s.startTurn('turn-1');
  await s.endTurn('turn-1', 'turn_completed');
  await s.endTurn('turn-1', 'turn_failed');
  await s.tick();
  await s.restart();
  await s.endTurn('turn-1', 'turn_canceled');
  await s.tick();
  assert.equal((await s.watch('request-0001')).state, 'completed');
  assert.deepEqual(s.rx.events().map((e) => [e.eventId, e.data.status]), [[turnEventId(AGENT, 'request-0001'), 'completed']]);

  await s.handoff('request-0002');
  s.startTurn('turn-2');
  await s.tick();
  assert.equal(await s.endTurn('turn-1'), 1);
  assert.equal(s.fake.stream(OTHER, { type: 'turn_completed', turnId: 'turn-2' }), 0);
  await s.tick();
  assert.equal((await s.watch('request-0002')).state, 'watching');
  await s.endTurn('turn-2', 'turn_canceled');
  await s.tick();
  assert.equal((await s.watch('request-0002')).state, 'canceled');
});
