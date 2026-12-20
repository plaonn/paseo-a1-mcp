// End-to-end tests for watch_thread, unwatch_thread, paseo.thread_event, and get_turn
// against the wire-level FakeDaemon fixture (never touches a real Paseo daemon or network).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { Completion } from '../src/completion/core.js';
import { sign } from '../src/events/net.js';
import { surface } from '../src/gateway/server.js';
import { targetService, MONITOR_TTL_MS, configureTargets } from '../src/gateway/target.js';
import { ThreadWatch, THREAD_WATCH, threadTurnEventId, threadQuestionEventId } from '../src/thread-watch/core.js';
import { Tools } from '../src/tools.js';
import { Store } from '../src/store.js';
import { digest } from '../src/gateway/oauth.js';
import { agentSnapshot, assistantMsg, FakeDaemon, userMsg } from './fake-daemon.mjs';

configureTargets({ alpha: 6767, beta: 46767, gamma: 26767 });

const HOST = 'callbacks.example.com';
const AGENT = 'aaaaaaaa-1111-2222-3333-444444444444';
const OTHER = 'bbbbbbbb-1111-2222-3333-444444444444';
const SECRET = `whsec_${Buffer.alloc(32, 7).toString('base64')}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const liveSubscribers = (fake, agentId) =>
  [...fake.watchers].filter(
    ([ws, subs]) => ws.readyState === 1 && [...subs.values()].some((ids) => ids.has(agentId))
  ).length;

async function untilTrue(fn, ms = 8000) {
  const end = Date.now() + ms;
  while (!(await fn())) {
    if (Date.now() > end) throw new Error('condition not reached');
    await sleep(40);
  }
}

function patchHosts(daemon, serverId = 'fake-daemon') {
  const realEnsure = daemon.ensure.bind(daemon);
  daemon.ensure = async () => {
    const c = await realEnsure();
    if (!c._hostsPatched) {
      c.hosts = { list: async () => ({ self: { serverId } }) };
      c._hostsPatched = true;
    }
    return c;
  };
  return daemon;
}

async function setup(t, { lostGraceMs = 10_000 } = {}) {
  const fake = await new FakeDaemon().start();
  fake.features.creationLifecycle = true;
  fake.handleCreates = true;
  fake.agents = [agentSnapshot(AGENT, 'wks_aaaaaaaa', 'idle'), agentSnapshot(OTHER, 'wks_aaaaaaaa', 'idle')];
  fake.timelines[AGENT] = [];
  fake.timelines[OTHER] = [];

  const dir = mkdtempSync(join(tmpdir(), 'thread-watch-'));
  const clock = { t: Date.parse('2026-12-19T00:00:00Z') };
  const rx = { posts: [], status: 200 };
  rx.post = async (req) => {
    const body = JSON.parse(req.body);
    rx.posts.push({ ...req, json: body });
    assert.equal(
      req.headers['webhook-signature'],
      sign(SECRET, req.headers['webhook-id'], req.headers['webhook-timestamp'], req.body)
    );
    return body.type === 'verification'
      ? { status: 200, body: JSON.stringify({ challenge: body.challenge }) }
      : { status: rx.status, body: '' };
  };
  rx.events = () => rx.posts.filter((p) => !p.json.type).map((p) => p.json);
  const logs = [];

  const makeDaemon = () =>
    patchHosts(
      new Daemon(
        loadConfig({
          PASEO_BRIDGE_DAEMON_URL: fake.url,
          PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '2000',
        })
      )
    );

  let daemon = makeDaemon();
  const makeService = (actor) =>
    targetService(
      { name: 'alpha', server: 'fake-daemon', dir, actor },
      daemon,
      {
        allowedHosts: new Set(actor === 'dots' ? [HOST] : []),
        post: rx.post,
        now: () => clock.t,
        log: (e) => logs.push(e),
        lostGraceMs,
      }
    );

  let dots = makeService('dots');
  let claude = makeService('claude');

  const callTool = (actor, svc, name, args = {}) =>
    surface(actor, (msg) => svc.run(msg.method, msg.args))
      .tools.find((x) => x.name === name)
      .handler({ target: 'alpha', ...args })
      .then((r) => r.structuredContent);

  const callDots = (name, args = {}) => callTool('dots', dots, name, args);
  const callClaude = (name, args = {}) => callTool('claude', claude, name, args);

  const subscribeDots = (eventName = 'paseo.thread_event.alpha', path = 'cb') =>
    surface('dots', (msg) => dots.run(msg.method, msg.args)).events.subscribe({
      name: eventName,
      arguments: {},
      delivery: { mode: 'webhook', url: `https://${HOST}/${path}`, secret: SECRET },
      cursor: null,
    });

  const restartGateway = async () => {
    await dots.close();
    await claude.close();
    await daemon.close();
    daemon = makeDaemon();
    dots = makeService('dots');
    claude = makeService('claude');
  };

  t.after(async () => {
    await dots.close();
    await claude.close();
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });

  const agent = (id = AGENT) => fake.agents.find((a) => a.id === id);

  const runExternalTurn = async (turnId, { agentId = AGENT, userText = 'external prompt', replyText = `reply for ${turnId}`, endType = 'turn_completed', endExtra = {}, emitStart = true, emitEnd = true } = {}) => {
    const a = agent(agentId);
    const uId = `u_${turnId}`;
    const aId = `a_${turnId}`;
    fake.turnIds[uId] = turnId;
    fake.turnIds[aId] = turnId;
    fake.timelines[agentId].push(userMsg(userText, uId));
    Object.assign(a, { status: 'running', activeTurn: { turnId, startedAt: null } });
    if (emitStart) fake.stream(agentId, { type: 'turn_started', turnId });
    if (replyText !== null) fake.timelines[agentId].push(assistantMsg(replyText, aId));
    if (emitEnd) {
      Object.assign(a, { status: endType === 'turn_failed' ? 'error' : 'idle', activeTurn: null });
      const n = fake.stream(agentId, { type: endType, turnId, ...endExtra });
      await sleep(50);
      return n;
    }
    await sleep(30);
    return 0;
  };

  const persistedThreadWatch = () => {
    const p = join(dir, 'dots', 'alpha', 'thread-watch');
    return readdirSync(p)
      .filter((f) => f.endsWith('.json'))
      .map((f) => readFileSync(join(p, f), 'utf8'))
      .join('\n');
  };

  return {
    fake, dir, clock, rx, logs, lostGraceMs,
    get dots() { return dots; },
    get claude() { return claude; },
    callDots, callClaude, subscribeDots, restartGateway,
    runExternalTurn, agent, persistedThreadWatch,
    tickDots: () => dots.tick(),
  };
}

test('scenario 1: watch idle thread then external/app turn -> exactly 1 event with turnId, observer stays alive', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  const w = await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  assert.equal(w.watching, true);
  assert.equal(w.filter, 'every_turn');
  assert.equal(w.active_turn_id, null);
  assert.equal(Date.parse(w.expires_at) - Date.parse(w.registered_at), THREAD_WATCH.defaultTtlMs);
  assert.equal(liveSubscribers(s.fake, AGENT), 1, 'observer must stay alive with no open watch_turn');

  // Tick while idle: observer stays attached and 0 events fire.
  await s.tickDots();
  assert.equal(liveSubscribers(s.fake, AGENT), 1);
  assert.equal(s.rx.events().length, 0);

  // External turn initiated directly in Paseo app (no gateway send_followup)
  assert.equal(await s.runExternalTurn('turn-ext-1', { replyText: 'External answer 1' }), 1);
  await s.tickDots();
  await s.tickDots(); // repeated ticks must not duplicate

  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0], {
    eventId: `alpha_${threadTurnEventId(AGENT, 'turn-ext-1')}`,
    name: 'paseo.thread_event.alpha',
    timestamp: '2026-12-19T00:00:00.000Z',
    data: { agentId: AGENT, turnId: 'turn-ext-1', status: 'completed', category: 'turn_completed' },
    cursor: null,
  });

  // Under needs_user, completed turns do NOT emit events, yet get_turn still knows status === 'completed'.
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  await s.runExternalTurn('turn-ext-2', { replyText: 'Quiet answer 2' });
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 'needs_user must suppress completed turn events');

  const looked = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-ext-2' });
  assert.equal(looked.status, 'completed');
  assert.equal(looked.status_source, 'gateway_seen');
  assert.deepEqual(looked.assistant_messages.map((m) => m.text), ['Quiet answer 2']);
});

test('scenario 2: watch while a turn is already running -> 1 event when that turn finishes', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  // Start turn BEFORE watch_thread is called
  await s.runExternalTurn('turn-in-flight', { emitStart: false, emitEnd: false, replyText: 'Working...' });

  const w = await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  assert.equal(w.active_turn_id, 'turn-in-flight');
  await s.tickDots();
  assert.equal(s.rx.events().length, 0);

  // Now finish that exact running turn
  Object.assign(s.agent(), { status: 'idle', activeTurn: null });
  assert.equal(s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-in-flight' }), 1);
  await sleep(50);
  await s.tickDots();
  await s.tickDots();

  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0].data, {
    agentId: AGENT,
    turnId: 'turn-in-flight',
    status: 'completed',
    category: 'turn_completed',
  });
});

test('scenario 3: watch thread with only already-finished turns -> 0 retroactive events', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  // Turn 1 finished completely before any watch existed
  await s.runExternalTurn('turn-past-1', { replyText: 'Old reply 1' });

  // Turn 2 happened during an earlier watch that was then unwatched (so it IS in s.seen!)
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  await s.runExternalTurn('turn-past-2', { replyText: 'Old reply 2' });
  await s.tickDots();
  await s.callDots('unwatch_thread', { agent_id: AGENT });
  assert.equal(s.rx.events().length, 0);

  // Now subscribe with every_turn on this idle thread (at the exact same fake-clock timestamp!)
  const w = await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  assert.equal(w.active_turn_id, null);
  await s.tickDots();
  await s.tickDots();
  assert.equal(s.rx.events().length, 0, 'already-finished turns must never be emitted retroactively');
});

test('scenario 4: two queued consecutive turns -> 2 events and get_turn isolates first turn + unattributed + compacted', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });

  // Two turns execute back-to-back BEFORE a single tick runs
  await s.runExternalTurn('turn-q1', { userText: 'q1', replyText: 'Answer ONE with token sk-1234567890abcdef1234' });
  await s.runExternalTurn('turn-q2', { userText: 'q2', replyText: 'Answer TWO should not leak into turn-q1' });
  // Plus a trailing assistant message lacking turnId (mirrors Alpha daemon 0.21.3 tail edge case)
  s.fake.timelines[AGENT].push(assistantMsg('Trailing unattributed note', 'a_noturn'));

  await s.tickDots();

  const evts = s.rx.events();
  assert.equal(evts.length, 2);
  assert.deepEqual(evts.map((e) => e.data), [
    { agentId: AGENT, turnId: 'turn-q1', status: 'completed', category: 'turn_completed' },
    { agentId: AGENT, turnId: 'turn-q2', status: 'completed', category: 'turn_completed' },
  ]);

  // get_turn on first turn returns ONLY turn-q1's assistant answer (redacted), and separates unattributed item
  const frameCountBefore = s.fake.frames.length;
  const t1 = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-q1' });
  const newFrameTypes = s.fake.frames.slice(frameCountBefore).map((f) => f.type);
  assert.ok(
    newFrameTypes.every((ft) => ['hosts.list.request', 'fetch_agent_request', 'fetch_agent_timeline_request'].includes(ft)),
    `get_turn must be strictly read-only, saw: ${newFrameTypes.join(',')}`
  );
  assert.equal(t1.status, 'completed');
  assert.equal(t1.status_source, 'gateway_seen');
  assert.equal(t1.watched, true);
  assert.equal(t1.turn_found_in_timeline, true);
  assert.equal(t1.content_available, true);
  assert.equal(t1.timeline_truncated, false);
  assert.deepEqual(t1.assistant_messages.map((m) => m.text), ['Answer ONE with token [redacted-key]']);
  assert.equal(t1.assistant_messages[0].turn_id, 'turn-q1');
  assert.equal(t1.unattributed_assistant_messages.length, 1);
  assert.equal(t1.unattributed_assistant_messages[0].turn_id, null);
  assert.equal(t1.unattributed_assistant_messages[0].turn_attribution, 'unknown');
  assert.equal(t1.unattributed_assistant_messages[0].text, 'Trailing unattributed note');

  // get_turn on a missing / compacted turn indicates absence explicitly and never guesses completed
  const compacted = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-compacted-99' });
  assert.equal(compacted.status, 'unknown');
  assert.equal(compacted.status_source, 'not_seen');
  assert.equal(compacted.turn_found_in_timeline, false);
  assert.equal(compacted.content_available, false);
  assert.equal(compacted.assistant_messages.length, 0);
  assert.ok(compacted.content_note);
});

test('scenario 5: questions trigger needs_user once, tool permissions excluded, answered-before-delivery suppressed', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });

  // Tool permission request MUST be ignored in v1
  Object.assign(s.agent(), {
    status: 'running',
    activeTurn: { turnId: 'turn-q', startedAt: null },
    pendingPermissions: [
      { id: 'perm_bash_1', provider: 'claude', kind: 'tool', name: 'Bash', title: 'SECRET_CMD' },
      { id: 'q_claude_1', provider: 'claude', kind: 'question', name: 'AskUserQuestion', title: 'SECRET_QUESTION_TEXT' },
    ],
  });

  await s.tickDots();
  await s.tickDots(); // repeated ticks while still pending must NOT duplicate
  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0], {
    eventId: `alpha_${threadQuestionEventId(AGENT, 'q_claude_1')}`,
    name: 'paseo.thread_event.alpha',
    timestamp: '2026-12-19T00:00:00.000Z',
    data: { agentId: AGENT, turnId: 'turn-q', status: 'question', category: 'needs_user' },
    cursor: null,
  });
  const dumped = JSON.stringify([s.rx.posts, s.logs]) + s.persistedThreadWatch();
  assert.ok(!dumped.includes('SECRET_QUESTION_TEXT'));
  assert.ok(!dumped.includes('SECRET_CMD'));

  // Answered before tick => 0 events
  s.agent().pendingPermissions = [
    { id: 'q_fast_1', provider: 'codex', kind: 'question', name: 'request_user_input' },
  ];
  // User answers before next tick
  s.agent().pendingPermissions = [];
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 'question answered before tick must not emit');

  // Delivery temporarily fails (500), then question is answered before retry => no retry sent
  s.rx.status = 500;
  s.agent().pendingPermissions = [
    { id: 'q_retry_1', provider: 'codex', kind: 'question', name: 'request_user_input' },
  ];
  await s.tickDots();
  const attemptsAfterFail = s.rx.events().length;
  assert.equal(attemptsAfterFail, 2);

  // Answer q_retry_1, recover webhook, advance clock past backoff, tick -> must NOT retry
  s.agent().pendingPermissions = [];
  s.rx.status = 200;
  s.clock.t += 60_000;
  await s.tickDots();
  assert.equal(s.rx.events().length, attemptsAfterFail, 'answered question must not be retried');
});

test('scenario 6: failed and canceled turns both emit under needs_user with no provider error text leaked', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });

  await s.runExternalTurn('turn-fail-1', {
    replyText: null,
    endType: 'turn_failed',
    endExtra: { error: 'PRIVATE_ERR_MSG', code: 'secret_code', diagnostic: 'PRIVATE_DIAG' },
  });
  await s.runExternalTurn('turn-cancel-1', {
    replyText: null,
    endType: 'turn_canceled',
    endExtra: { reason: 'PRIVATE_CANCEL_REASON' },
  });
  await s.tickDots();

  assert.deepEqual(
    s.rx.events().map((e) => e.data),
    [
      { agentId: AGENT, turnId: 'turn-fail-1', status: 'failed', category: 'needs_user' },
      { agentId: AGENT, turnId: 'turn-cancel-1', status: 'canceled', category: 'needs_user' },
    ]
  );

  const dumped = JSON.stringify([s.rx.posts, s.logs]) + s.persistedThreadWatch();
  for (const leaked of ['PRIVATE_ERR_MSG', 'secret_code', 'PRIVATE_DIAG', 'PRIVATE_CANCEL_REASON']) {
    assert.ok(!dumped.includes(leaked), `must not leak ${leaked}`);
  }

  assert.equal((await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-fail-1' })).status, 'failed');
  assert.equal((await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-cancel-1' })).status, 'canceled');
});

test('scenario 7a: daemon disconnect while turn runs -> unknown after grace, never completed', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });

  await s.runExternalTurn('turn-drop-1', { emitEnd: false, replyText: null });
  await s.tickDots(); // records activeTurnId durably

  // Drop WebSocket connection; turn finishes while disconnected with misleading text & idle status
  s.fake.dropConnections();
  s.fake.timelines[AGENT].push(assistantMsg('Done. Completed successfully!', 'a_mislead'));
  s.fake.turnIds['a_mislead'] = 'turn-drop-1';
  Object.assign(s.agent(), { status: 'idle', activeTurn: null });
  assert.equal(s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-drop-1' }), 0);

  await untilTrue(() => liveSubscribers(s.fake, AGENT) > 0);
  await s.tickDots(); // starts missingSince grace period
  assert.equal(s.rx.events().length, 0);

  s.clock.t += s.lostGraceMs;
  await s.tickDots();

  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0].data, {
    agentId: AGENT,
    turnId: 'turn-drop-1',
    status: 'unknown',
    category: 'needs_user',
  });

  // get_turn must report unknown (never completed), even though assistant text exists in timeline
  const gt = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-drop-1' });
  assert.equal(gt.status, 'unknown');
  assert.equal(gt.status_source, 'gateway_seen');
  assert.deepEqual(gt.assistant_messages.map((m) => m.text), ['Done. Completed successfully!']);
});

test('scenario 7b: Gateway restart while turn runs -> unknown after grace, never completed', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });

  await s.runExternalTurn('turn-restart-1', { emitEnd: false, replyText: null });
  await s.tickDots();

  // Simulate Gateway process stop; turn finishes while Gateway is down; Gateway starts again
  await s.dots.close();
  Object.assign(s.agent(), { status: 'idle', activeTurn: null });
  assert.equal(s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-restart-1' }), 0);

  await s.restartGateway();
  await s.tickDots(); // re-attaches observer and detects activeTurnId gone -> starts grace
  assert.equal(s.rx.events().length, 0);

  s.clock.t += s.lostGraceMs;
  await s.tickDots();

  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0].data, {
    agentId: AGENT,
    turnId: 'turn-restart-1',
    status: 'unknown',
    category: 'needs_user',
  });
});

test('scenario 8: turn initiated by Claude actor is caught by Dots thread watch', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });

  // Claude actor sends a followup on the shared daemon
  const sent = await s.callClaude('send_followup', {
    agent_id: AGENT,
    request_id: 'claude-req-0001',
    text: 'Instruction from Claude actor',
  });
  assert.equal(sent.delivery.delivery_state, 'accepted_queued');

  // Daemon delivers Claude's queued message and runs a turn
  const [queued] = s.fake.queues[AGENT];
  assert.ok(queued);
  s.fake.turnIds[queued.id] = 'turn-from-claude';
  s.fake.deliver(AGENT, queued.id);
  Object.assign(s.agent(), { status: 'running', activeTurn: { turnId: 'turn-from-claude', startedAt: null } });
  s.fake.stream(AGENT, { type: 'turn_started', turnId: 'turn-from-claude' });
  s.fake.turnIds['a_claude_1'] = 'turn-from-claude';
  s.fake.timelines[AGENT].push(assistantMsg('Result for Claude instruction', 'a_claude_1'));
  Object.assign(s.agent(), { status: 'idle', activeTurn: null });
  s.fake.stream(AGENT, { type: 'turn_completed', turnId: 'turn-from-claude' });
  await sleep(50);

  await s.tickDots();

  assert.equal(s.rx.events().length, 1);
  assert.deepEqual(s.rx.events()[0].data, {
    agentId: AGENT,
    turnId: 'turn-from-claude',
    status: 'completed',
    category: 'turn_completed',
  });

  // Dots can look up that exact turn
  const gt = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-from-claude' });
  assert.equal(gt.status, 'completed');
  assert.deepEqual(gt.assistant_messages.map((m) => m.text), ['Result for Claude instruction']);
});

test('scenario 9: unwatch_thread releases observer, blocks future events, suppresses undelivered events, and handles deleted agents', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  // Watch OTHER as well so targetService.tick() continues driving threadWatch.tick() after AGENT is unwatched.
  await s.callDots('watch_thread', { agent_id: OTHER, filter: 'needs_user' });
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  assert.equal(liveSubscribers(s.fake, AGENT), 1);

  // Trigger a turn whose webhook delivery fails initially (stays pending in outbox)
  s.rx.status = 500;
  await s.runExternalTurn('turn-pending-unwatch');
  await s.tickDots();
  assert.equal(s.rx.events().length, 1); // 1 failed attempt

  // Unwatch AGENT BEFORE retry succeeds
  const uw = await s.callDots('unwatch_thread', { agent_id: AGENT });
  assert.equal(uw.watching, false);
  assert.equal(uw.was_watching, true);
  assert.equal(liveSubscribers(s.fake, AGENT), 0, 'observer must be released on unwatch');
  assert.equal(liveSubscribers(s.fake, OTHER), 1, 'unwatching AGENT must not disturb OTHER');

  // Webhook recovers to 200 and backoff passes -> undelivered event MUST stay suppressed
  s.rx.status = 200;
  s.clock.t += 60_000;
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 'undelivered event must be suppressed after unwatch');

  // Subsequent new turns and questions on AGENT produce 0 events
  await s.runExternalTurn('turn-after-unwatch');
  s.agent().pendingPermissions = [{ id: 'q_after', provider: 'claude', kind: 'question', name: 'AskUserQuestion' }];
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 'no events after unwatch');

  // Re-watching later MUST NOT revive the suppressed pre-unwatch event
  s.agent().pendingPermissions = [];
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 're-watching must not revive suppressed old turn');

  // Deleting agent on daemon still lets unwatch_thread succeed cleanly
  s.fake.agents = s.fake.agents.filter((a) => a.id !== AGENT);
  const uwDeleted = await s.callDots('unwatch_thread', { agent_id: AGENT });
  assert.equal(uwDeleted.watching, false);
  assert.equal(uwDeleted.was_watching, true);
  assert.equal(liveSubscribers(s.fake, AGENT), 0);
});

test('seen retention (>50 turns), long TTL beyond 7d monitor TTL, expiry, and schema validation', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  // Invalid inputs fail closed
  assert.equal((await s.callDots('watch_thread', { agent_id: AGENT, filter: 'all' })).error.code, 'invalid_argument');
  assert.equal(
    (await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user', ttl_ms: THREAD_WATCH.maxTtlMs + 1 })).error.code,
    'invalid_argument'
  );
  assert.equal((await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'bad\x00id' })).error.code, 'invalid_argument');
  assert.equal((await s.callDots('watch_thread', { agent_id: 'nonexistent-0001', filter: 'needs_user' })).error.code, 'not_found');

  // Default 90-day TTL stays active well past the 7-day per-turn MONITOR_TTL_MS
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  s.clock.t += MONITOR_TTL_MS * 2; // +14 days
  await s.tickDots();
  assert.equal(liveSubscribers(s.fake, AGENT), 1, 'thread watch must survive past 7-day per-turn TTL');

  // Record 65 turns (> old 50 cap): earliest turn #1 must still be in Gateway seen for get_turn
  for (let i = 1; i <= 65; i++) {
    s.fake.stream(AGENT, { type: 'turn_completed', turnId: `turn-bulk-${i}` });
  }
  await sleep(120);
  const oldest = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-bulk-1' });
  assert.equal(oldest.status, 'completed');
  assert.equal(oldest.status_source, 'gateway_seen');

  // Explicit short TTL expires cleanly and releases observer
  await s.callDots('watch_thread', { agent_id: OTHER, filter: 'every_turn', ttl_ms: THREAD_WATCH.minTtlMs });
  assert.equal(liveSubscribers(s.fake, OTHER), 1);
  s.clock.t += THREAD_WATCH.minTtlMs;
  await s.tickDots();
  assert.equal(liveSubscribers(s.fake, OTHER), 0, 'expired watch must release observer');

  // Claude actor is blocked from watch_thread / unwatch_thread but can call read-only get_turn
  assert.equal((await s.dots.run('get_turn', { agent_id: AGENT, turn_id: 'turn-bulk-1' })).status, 'completed');
  assert.equal((await s.callClaude('get_turn', { agent_id: AGENT, turn_id: 'turn-bulk-1' })).status, 'unknown');
  await assert.rejects(
    s.claude.run('watch_thread', { agent_id: AGENT, filter: 'needs_user' }),
    (e) => e.code === 'disabled'
  );
  await assert.rejects(
    s.claude.run('unwatch_thread', { agent_id: AGENT }),
    (e) => e.code === 'disabled'
  );
});

test('outbox pruning keeps long-lived every_turn watches delivering past maxEntries and logs outbox_full', async (t) => {
  const fake = await new FakeDaemon().start();
  fake.agents = [agentSnapshot(AGENT, 'wks_aaaaaaaa', 'idle')];
  const dir = mkdtempSync(join(tmpdir(), 'tw-outbox-'));
  const clock = { t: Date.parse('2026-12-19T00:00:00Z') };
  const logs = [];
  const delivered = [];
  const post = async (req) => {
    const body = JSON.parse(req.body);
    if (body.type === 'verification') return { status: 200, body: JSON.stringify({ challenge: body.challenge }) };
    delivered.push(body.data.turnId);
    return { status: 200, body: '' };
  };
  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '2000' }));
  const tw = new ThreadWatch(
    {
      enabled: true,
      allowedHosts: new Set([HOST]),
      lostGraceMs: 10_000,
      stateDir: join(dir, 'tw'),
      outboxMaxEntries: 3,
      outboxFinalRetainMs: THREAD_WATCH.outboxFinalRetainMs,
    },
    { daemon, post, now: () => clock.t, log: (e) => logs.push(e) }
  );
  t.after(async () => {
    await tw.close();
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });

  await tw.subscribe({
    name: 'paseo.thread_event',
    arguments: {},
    delivery: { mode: 'webhook', url: `https://${HOST}/cb`, secret: SECRET },
    cursor: null,
    ttlMs: 3600_000,
  });
  await tw.watchThread({ agent_id: AGENT, filter: 'every_turn' });

  // Fill all 3 outbox slots with finalized deliveries
  for (let i = 1; i <= 3; i++) fake.stream(AGENT, { type: 'turn_completed', turnId: `t-${i}` });
  await sleep(60);
  await tw.tick();
  assert.deepEqual(delivered, ['t-1', 't-2', 't-3']);

  // 4th turn within finalRetainMs hits cap and logs explicit outbox_full (never silent)
  fake.stream(AGENT, { type: 'turn_completed', turnId: 't-4' });
  await sleep(50);
  await tw.tick();
  assert.equal(delivered.length, 3);
  assert.ok(logs.some((l) => l.kind === 'deliver' && l.outcome === 'outbox_full'), 'outbox_full must be logged');

  // Advance past outboxFinalRetainMs (48h) and refresh subscription -> finalized entries prune, new turns deliver!
  clock.t += THREAD_WATCH.outboxFinalRetainMs + 1000;
  await tw.subscribe({
    name: 'paseo.thread_event',
    arguments: {},
    delivery: { mode: 'webhook', url: `https://${HOST}/cb`, secret: SECRET },
    cursor: null,
    ttlMs: 3600_000,
  });
  for (let i = 5; i <= 7; i++) fake.stream(AGENT, { type: 'turn_completed', turnId: `t-${i}` });
  await sleep(60);
  await tw.tick();
  assert.deepEqual(delivered, ['t-1', 't-2', 't-3', 't-5', 't-6', 't-7']);
});

test('filter upgrade/downgrade and direct stillWanted guard during concurrent unwatch', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  // Upgrade needs_user -> every_turn does not retroactively emit prior completed turn
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  await s.runExternalTurn('turn-quiet-1');
  await s.tickDots();
  assert.equal(s.rx.events().length, 0);

  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  await s.tickDots();
  assert.equal(s.rx.events().length, 0, 'upgrading filter must not retroactively emit earlier completed turn');

  // Downgrade every_turn -> needs_user suppresses pending retrying completed event
  s.rx.status = 500;
  await s.runExternalTurn('turn-downgrade-1');
  await s.tickDots();
  assert.equal(s.rx.events().length, 1);

  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  s.rx.status = 200;
  s.clock.t += 60_000;
  await s.tickDots();
  assert.equal(s.rx.events().length, 1, 'downgrading to needs_user must suppress undelivered completed retry');

  // Direct stillWanted test: two due turns selected into dueTurns; unwatch runs during post of #1 -> #2 blocked!
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  const baseCount = s.rx.events().length;
  await s.runExternalTurn('turn-race-1');
  await s.runExternalTurn('turn-race-2');
  const origPost = s.dots.threadWatch.post;
  let unwatchedMidDelivery = false;
  s.dots.threadWatch.post = async (req) => {
    const res = await origPost(req);
    if (!unwatchedMidDelivery) {
      unwatchedMidDelivery = true;
      await s.callDots('unwatch_thread', { agent_id: AGENT });
    }
    return res;
  };
  await s.tickDots();
  s.dots.threadWatch.post = origPost;
  assert.equal(
    s.rx.events().length,
    baseCount + 1,
    'stillWanted must block turn-race-2 after concurrent unwatch during turn-race-1 delivery'
  );
  assert.equal(s.rx.events().at(-1).data.turnId, 'turn-race-1');
});

test('get_turn: multi-page scan, timeline_truncated, epoch retry, zero disk writes, and exact status preference', async (t) => {
  const s = await setup(t);

  // Storage-level read-only check: get_turn on fresh state dir creates NO canary.json files
  const twFile = join(s.dir, 'dots', 'alpha', 'thread-watch', 'canary.json');
  const compFile = join(s.dir, 'dots', 'alpha', 'turns', 'canary.json');
  assert.equal(existsSync(twFile), false);
  assert.equal(existsSync(compFile), false);
  const freshRead = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-never-seen' });
  assert.equal(freshRead.status, 'unknown');
  assert.equal(existsSync(twFile), false, 'get_turn must not create thread-watch state file');
  assert.equal(existsSync(compFile), false, 'get_turn must not create completion state file');

  // Build >250 timeline entries so target turn straddles a 200-entry page boundary
  const tl = s.fake.timelines[AGENT];
  for (let i = 1; i <= 40; i++) {
    const id = `old_${i}`;
    s.fake.turnIds[id] = 'turn-older';
    tl.push(assistantMsg(`older ${i}`, id));
  }
  s.fake.turnIds['tgt_u'] = 'turn-target';
  s.fake.turnIds['tgt_a1'] = 'turn-target';
  s.fake.turnIds['tgt_a2'] = 'turn-target';
  tl.push(userMsg('prompt target', 'tgt_u'));
  tl.push(assistantMsg('target part 1', 'tgt_a1'));
  tl.push(assistantMsg('target part 2', 'tgt_a2'));
  for (let i = 1; i <= 210; i++) {
    const id = `new_${i}`;
    s.fake.turnIds[id] = 'turn-newer';
    tl.push(assistantMsg(`newer ${i}`, id));
  }

  // Flip epoch once on the second timeline page to exercise epoch-consistency retry
  const origTimeline = s.dots.completion.daemon.readTimelinePage.bind(s.dots.completion.daemon);
  let calls = 0;
  s.dots.completion.daemon.readTimelinePage = async (...args) => {
    calls += 1;
    if (calls === 2) s.fake.epoch = 'epoch-2';
    return origTimeline(...args);
  };
  const multi = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-target' });
  s.dots.completion.daemon.readTimelinePage = origTimeline;
  assert.equal(multi.turn_found_in_timeline, true);
  assert.equal(multi.timeline_truncated, false);
  assert.deepEqual(multi.assistant_messages.map((m) => m.text), ['target part 1', 'target part 2']);
  assert.ok(calls >= 3, 'expected retry after epoch reset mid-scan');

  // Bounded scan limit sets timeline_truncated: true when turn is beyond maxTurnLookupPages
  const boundedTools = new Tools(
    { ...s.dots.completion.daemon.config, allowAll: true, timelinePageSize: 50, maxTurnLookupPages: 2 },
    null,
    s.dots.completion.daemon
  );
  const trunc = await boundedTools.get_turn({ agent_id: AGENT, turn_id: 'turn-older' });
  assert.equal(trunc.timeline_truncated, true);
  assert.equal(trunc.content_available, false);
  assert.match(trunc.content_note, /scan limit/);

  // Exact Completion status is preferred over ThreadWatch unknown (m4)
  await s.dots.threadWatch.state.update((st) => {
    (st.seen ??= {})[AGENT] = [{ turnId: 'turn-pref', status: 'unknown', at: s.clock.t, seq: null }];
  });
  await s.dots.completion.state.update((st) => {
    (st.seen ??= {})[AGENT] = [{ turnId: 'turn-pref', status: 'completed', at: s.clock.t }];
  });
  const pref = await s.callDots('get_turn', { agent_id: AGENT, turn_id: 'turn-pref' });
  assert.equal(pref.status, 'completed');
  assert.equal(pref.status_source, 'gateway_seen');
});

test('maxThreads limit leaks no observer, confirmed deletion ends watch, and Completion survives seenLimitFor failure', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();

  // Fill threadWatches state with maxThreads active entries -> next watch fails with limit_reached and leaves 0 observers
  await s.dots.threadWatch.state.update((st) => {
    st.threadWatches = {};
    for (let i = 0; i < THREAD_WATCH.maxThreads; i++) {
      const id = `agent-cap-${String(i).padStart(8, '0')}`;
      s.fake.agents.push(agentSnapshot(id, 'wks_aaaaaaaa', 'idle'));
      st.threadWatches[id] = {
        agentId: id, watchId: `w-${i}`, filter: 'needs_user', active: true,
        createdAt: s.clock.t, updatedAt: s.clock.t, expiresAt: s.clock.t + 3600_000,
        unwatchedAt: null, cursorSeq: 0, activeTurns: {}, resolvedTurns: {}, resolvedOrder: [],
      };
    }
  });
  const limited = await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  assert.equal(limited.error.code, 'limit_reached');
  assert.equal(liveSubscribers(s.fake, AGENT), 0, 'failed watch_thread must not leak an observer');

  // Reset watches and verify deleted agent where observeTurns throws ends the watch without a synthetic turn event
  await s.dots.threadWatch.state.update((st) => { st.threadWatches = {}; });
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'needs_user' });
  await s.runExternalTurn('turn-del-1', { emitEnd: false, replyText: null });
  await s.tickDots();
  // Drop observer and delete agent on daemon; make observeTurns throw as a real daemon might for a missing agent
  await s.dots.threadWatch.close();
  s.fake.agents = s.fake.agents.filter((a) => a.id !== AGENT);
  const origObs = s.dots.threadWatch.daemon.observeTurns.bind(s.dots.threadWatch.daemon);
  s.dots.threadWatch.daemon.observeTurns = async (aid, ...rest) => {
    if (aid === AGENT) throw new Error('Agent not found');
    return origObs(aid, ...rest);
  };
  await s.tickDots();
  s.clock.t += s.lostGraceMs;
  await s.tickDots();
  s.dots.threadWatch.daemon.observeTurns = origObs;
  assert.equal(s.rx.events().length, 0);
  assert.equal(await s.dots.threadWatch.isWatched(AGENT), false);
  assert.equal(s.dots.threadWatch.observers.has(AGENT), false);
  assert.equal(s.dots.threadWatch.state.read().threadWatches[AGENT].endedReason, 'deleted');

  // Completion.seenLimitFor throwing must not break Completion seen write (m6)
  const dir2 = mkdtempSync(join(tmpdir(), 'comp-limit-err-'));
  t.after(() => rmSync(dir2, { recursive: true, force: true }));
  const comp = new Completion(
    {
      enabled: true,
      allowSend: true,
      allowAgents: new Set([OTHER]),
      allowedHosts: new Set([HOST]),
      lostGraceMs: 10_000,
      stateDir: join(dir2, 'turns'),
      daemon: { ...s.dots.completion.daemon.config, allowAll: true, allowAgents: new Set([OTHER]), stateFile: join(dir2, 'del.json') },
    },
    {
      daemon: s.dots.completion.daemon,
      now: () => s.clock.t,
      seenLimitFor: async () => { throw new Error('lock timeout'); },
    }
  );
  t.after(() => comp.close());
  Object.assign(s.agent(OTHER), { status: 'running', activeTurn: { turnId: 'turn-comp-safe', startedAt: null } });
  await comp.watchTurn({ agent_id: OTHER, request_id: 'req-safe-001' });
  Object.assign(s.agent(OTHER), { status: 'idle', activeTurn: null });
  s.fake.stream(OTHER, { type: 'turn_completed', turnId: 'turn-comp-safe' });
  await sleep(60);
  await comp.tick();
  assert.equal((await comp.getWatch({ agent_id: OTHER, request_id: 'req-safe-001' })).state, 'completed');
});

test('pending questions are not pruned or re-sent past 48h outboxFinalRetainMs, and prune cleanly once answered', async (t) => {
  const s = await setup(t);
  await s.subscribeDots();
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn' });
  await s.callDots('watch_thread', { agent_id: OTHER, filter: 'every_turn' });

  // Deliver two pending questions on AGENT and one completed turn on OTHER at t = 0
  Object.assign(s.agent(AGENT), {
    status: 'running',
    activeTurn: { turnId: 'turn-long-q', startedAt: null },
    pendingPermissions: [
      { id: 'q_long_1', provider: 'claude', kind: 'question', name: 'AskUserQuestion' },
      { id: 'q_long_2', provider: 'codex', kind: 'question', name: 'request_user_input' },
    ],
  });
  await s.runExternalTurn('turn-old-prune', { agentId: OTHER, replyText: 'old turn' });
  await s.tickDots();
  assert.deepEqual(
    s.rx.events().map((e) => [e.data.status, e.data.turnId]),
    [
      ['completed', 'turn-old-prune'],
      ['question', 'turn-long-q'],
      ['question', 'turn-long-q'],
    ]
  );

  // Within refresh interval (<12h), repeated ticks do 0 outbox writes and 0 re-deliveries
  let stateUpdates = 0;
  const origUpdate = s.dots.threadWatch.state.update.bind(s.dots.threadWatch.state);
  s.dots.threadWatch.state.update = async (fn) => {
    stateUpdates += 1;
    return origUpdate(fn);
  };
  s.clock.t += 60_000;
  await s.dots.threadWatch.keepOutboxAlive([
    threadQuestionEventId(AGENT, 'q_long_1'),
    threadQuestionEventId(AGENT, 'q_long_2'),
  ]);
  assert.equal(stateUpdates, 0, 'keepOutboxAlive must skip fsync when entries are fresh');
  s.dots.threadWatch.state.update = origUpdate;

  // Jump >48h in a single step (simulates sleep / long unanswered wait) AND fire another turn to trigger outbox pruning
  s.clock.t += THREAD_WATCH.outboxFinalRetainMs + 3600_000;
  await s.subscribeDots(); // keep webhook subscription active across 49h jump
  await s.runExternalTurn('turn-prune-trigger-1', { agentId: OTHER, replyText: 'trigger 1' });
  await s.tickDots();
  await s.tickDots();

  // Only the new turn fires; NEITHER pending question is re-sent, while turn-old-prune was pruned
  const questionEventsAfter49h = s.rx.events().filter((e) => e.data.status === 'question');
  assert.equal(questionEventsAfter49h.length, 2, 'still-pending questions must not re-alert past 48h');
  const outboxKeys1 = Object.keys(s.dots.threadWatch.state.read().outbox ?? {});
  assert.ok(!outboxKeys1.some((k) => k.includes(threadTurnEventId(OTHER, 'turn-old-prune'))), 'old turn entry should prune');
  assert.ok(outboxKeys1.some((k) => k.includes(threadQuestionEventId(AGENT, 'q_long_1'))), 'q_long_1 entry must stay');
  assert.ok(outboxKeys1.some((k) => k.includes(threadQuestionEventId(AGENT, 'q_long_2'))), 'q_long_2 entry must stay');

  // Now answer both questions -> they drop out of pendingQuestions, age out after 48h, get pruned, and never re-send
  s.agent(AGENT).pendingPermissions = [];
  await s.tickDots();
  s.clock.t += THREAD_WATCH.outboxFinalRetainMs + 3600_000;
  await s.subscribeDots();
  await s.runExternalTurn('turn-prune-trigger-2', { agentId: OTHER, replyText: 'trigger 2' });
  await s.tickDots();
  await s.tickDots();

  const outboxKeys2 = Object.keys(s.dots.threadWatch.state.read().outbox ?? {});
  assert.ok(!outboxKeys2.some((k) => k.includes(threadQuestionEventId(AGENT, 'q_long_1'))), 'answered q_long_1 must prune after 48h');
  assert.ok(!outboxKeys2.some((k) => k.includes(threadQuestionEventId(AGENT, 'q_long_2'))), 'answered q_long_2 must prune after 48h');
  const questionEventsFinal = s.rx.events().filter((e) => e.data.status === 'question');
  assert.equal(questionEventsFinal.length, 2, 'answered questions must never re-send after pruning');
});

const createArgs = { project_id: 'prj_12345678', request_id: 'auto_create_01', model: 'codex/test', text: 'start' };
const day = 86400000;
async function creationSetup(t) {
  const s = await setup(t);
  const daemon = s.dots.threadWatch.daemon;
  const client = await daemon.ensure();
  client.projects = { list: async () => ({ projects: [{ projectId: createArgs.project_id, projectRootPath: '/repo', projectKind: 'git' }] }) };
  client.providers = {
    listAvailable: async () => ({ providers: [{ available: true, provider: 'codex' }] }),
    listModels: async () => ({ models: [{ id: 'test' }] }),
  };
  const send = daemon.sendQueued.bind(daemon);
  s.beforeAck = [];
  daemon.sendQueued = async (id, text, messageId) => {
    const turnId = 'fast-' + messageId;
    s.beforeAck.push(await s.dots.threadWatch.isWatched(id));
    s.fake.turnIds[messageId] = turnId;
    (s.fake.timelines[id] ??= []).push(userMsg(text, messageId));
    s.fake.stream(id, { type: 'turn_started', turnId });
    s.fake.stream(id, { type: 'turn_completed', turnId });
    return send(id, text, messageId);
  };
  s.watch = (id) => s.dots.threadWatch.state.read().threadWatches[id];
  return s;
}

test('auto: before first send, same receiver once per turn/question, independent legacy consumer, external turn', async (t) => {
  const s = await creationSetup(t);
  await s.subscribeDots();
  await s.subscribeDots('paseo.turn_finished.alpha');
  await s.subscribeDots('paseo.attention_required.alpha');
  await s.subscribeDots('paseo.turn_finished.alpha', 'legacy');
  const [r, duplicate] = await Promise.all([s.callDots('create_task', createArgs), s.callDots('create_task', createArgs)]);
  assert.equal(r.creation_state, 'created', JSON.stringify(r));
  assert.deepEqual(duplicate, r);
  assert.equal(r.delivery_state, 'accepted_queued');
  assert.equal(r.thread_watch.registration, 'registered');
  assert.equal(r.thread_watch.filter, 'every_turn');
  assert.equal(r.event_subscribers.thread_event, true);
  const id = r.agent_id;
  assert.deepEqual(s.beforeAck, [true]);
  assert.equal(s.watch(AGENT), undefined);
  await s.tickDots();
  const names = () => s.rx.events().map((e) => e.name);
  assert.deepEqual(names(), ['paseo.thread_event.alpha', 'paseo.turn_finished.alpha']);
  assert.ok(s.rx.posts.at(-1).url.endsWith('/legacy'));
  const f = { agent_id: id, request_id: 'auto_followup', text: 'next' };
  await s.callDots('send_followup', f);
  await s.callDots('send_followup', f);
  await s.tickDots();
  assert.equal(s.fake.sends.length, 2);
  assert.deepEqual(names().slice(2), ['paseo.thread_event.alpha', 'paseo.turn_finished.alpha']);
  s.agent(id).pendingPermissions = [{ id: 'q1', provider: 'claude', kind: 'question', name: 'AskUserQuestion', title: 'question' }];
  s.clock.t += 1000;
  await s.tickDots();
  assert.equal(s.watch(id).expiresAt, s.clock.t + 7 * day);
  const expiry = s.watch(id).expiresAt;
  s.clock.t += 2000;
  await s.restartGateway();
  await s.tickDots();
  assert.equal(s.watch(id).expiresAt, expiry);
  assert.equal(names().length, 5);
  assert.equal(s.rx.events().at(-1).data.status, 'question');
  s.agent(id).pendingPermissions = [];
  await s.runExternalTurn('external-next', { agentId: id });
  await s.tickDots();
  assert.equal(names().length, 6);
  assert.equal(s.rx.events().at(-1).data.turnId, 'external-next');
  assert.equal(s.watch(id).expiresAt, s.clock.t + 7 * day);
  await s.callDots('unwatch_thread', { agent_id: id });
  assert.equal((await s.callDots('create_task', createArgs)).thread_watch.watching, false);
  assert.equal((await s.callDots('create_task', { ...createArgs, thread_watch: { enabled: false } })).error.code, 'request_id_conflict');
  assert.equal(s.fake.sends.length, 2);
});

test('auto: idle expiry, fixed TTL, off, manual replacement and no subscribers', async (t) => {
  const s = await creationSetup(t);
  const create = (request_id, thread_watch) => s.callDots('create_task', { ...createArgs, request_id, thread_watch });
  const idle = await create('idle_0001', { filter: 'needs_user' });
  assert.equal(idle.event_subscribers.thread_event, false);
  const fixed = await create('fixed_0001', { ttl_ms: day });
  const off = await create('off_00001', { enabled: false });
  assert.deepEqual(s.beforeAck, [true, true, false]);
  assert.equal(off.thread_watch.registration, 'disabled');
  assert.equal((await create('invalid_01', { ttl_ms: 100 })).error.code, 'invalid_argument');
  const initial = s.clock.t;
  await s.tickDots();
  s.clock.t += day / 2;
  await s.subscribeDots();
  await s.runExternalTurn('later', { agentId: idle.agent_id, emitEnd: false });
  assert.equal(s.watch(idle.agent_id).expiresAt, s.clock.t + 7 * day);
  s.clock.t += 500;
  await s.runExternalTurn('later', { agentId: idle.agent_id, emitStart: false });
  await s.runExternalTurn('fixed-later', { agentId: fixed.agent_id });
  await s.tickDots();
  assert.equal(s.watch(fixed.agent_id).expiresAt, initial + day);
  const until = s.clock.t + 7 * day;
  assert.equal(s.watch(idle.agent_id).expiresAt, until);
  assert.ok(s.rx.events().every((e) => e.data.agentId !== idle.agent_id));
  s.clock.t += day;
  await s.tickDots();
  assert.equal(s.watch(fixed.agent_id).active, false);
  await create('idle_0001', { filter: 'needs_user' });
  assert.equal(s.watch(idle.agent_id).expiresAt, until);
  await s.callDots('watch_thread', { agent_id: idle.agent_id, filter: 'every_turn' });
  const manualUntil = s.clock.t + 90 * day;
  s.clock.t += 8 * day;
  await s.runExternalTurn('manual', { agentId: idle.agent_id });
  await s.tickDots();
  assert.equal(s.watch(idle.agent_id).expiresAt, manualUntil);
});

test('auto: full thread slots allow send, confirmed stale slots reclaimed, turn limit prevents send', async (t) => {
  const s = await creationSetup(t);
  const tw = s.dots.threadWatch;
  const original = tw.daemon.threadSnapshot.bind(tw.daemon);
  const ids = Array.from({ length: THREAD_WATCH.maxThreads }, (_, n) => 'occupied-' + String(n).padStart(8, '0'));
  await tw.state.update((st) => {
    st.threadWatches = Object.fromEntries(ids.map((agentId) => [agentId, {
      agentId, watchId: agentId, active: true, expiresAt: s.clock.t + day, createdAt: s.clock.t,
    }]));
  });
  let archived = false;
  tw.daemon.threadSnapshot = async (id) => ids.includes(id) ? { archived: archived && id === ids[0] } : original(id);
  const limited = await s.callDots('create_task', createArgs);
  assert.equal(limited.creation_state, 'created');
  assert.equal(limited.delivery_state, 'accepted_queued');
  assert.equal(limited.turn_watch, 'watching');
  assert.deepEqual(limited.thread_watch, { registration: 'limit_reached', watching: false });
  assert.equal(tw.observers.has(limited.agent_id), false);
  archived = true;
  const r = await s.callDots('create_task', { ...createArgs, request_id: 'room_after_archive' });
  assert.equal(r.thread_watch.watching, true);
  assert.equal(s.watch(ids[0]).endedReason, 'archived');
  assert.equal(s.watch(ids[1]).active, true);
  await tw.state.update((st) => { st.threadWatches[ids[1]].expiresAt = s.clock.t; });
  await s.dots.completion.state.update((st) => {
    for (let n = 0; n < 200; n++) st.watches['taken-' + n] = { state: 'watching', agentId: OTHER };
  });
  const blocked = await s.callDots('create_task', { ...createArgs, request_id: 'turn_slots_full' });
  assert.equal(blocked.creation_state, 'created');
  assert.equal(blocked.delivery_state, 'not_sent');
  assert.equal(blocked.delivery_error, 'limit_reached');
  assert.equal(blocked.turn_watch, 'not_registered');
  assert.equal(blocked.thread_watch.watching, false);
  assert.equal(s.fake.sends.length, 2);
});

test('auto: transport, misleading error and invalid ID never count as deletion, external archive ends watch', async (t) => {
  const s = await creationSetup(t);
  const { agent_id: id } = await s.callDots('create_task', createArgs);
  const tw = s.dots.threadWatch;
  const client = await tw.daemon.ensure();
  const ref = client.agents.ref;
  for (const refresh of [
    async () => { throw Error('endpoint not found'); },
    async () => ({ agent: s.agent(OTHER) }),
    async () => ({}),
  ]) {
    client.agents.ref = () => ({ refresh });
    await tw.tick();
    assert.equal(s.watch(id).active, true);
    assert.equal(tw.daemonOk, false);
  }
  client.agents.ref = ref;
  s.agent(id).archivedAt = new Date(s.clock.t).toISOString();
  await s.tickDots();
  assert.equal(s.watch(id).endedReason, 'archived');
  assert.equal(tw.observers.has(id), false);
  assert.equal((await s.callDots('watch_thread', { agent_id: id, filter: 'needs_user' })).error.code, 'archived');
});

test('auto: only a verified running turn survives idle expiry, repeated observations do not count as activity', async (t) => {
  const s = await creationSetup(t);
  const { agent_id: id } = await s.callDots('create_task', createArgs);
  await s.tickDots();
  await s.runExternalTurn('long-running', { agentId: id, emitEnd: false });
  await s.tickDots();
  const start = s.clock.t;
  s.clock.t += 7 * day;
  await s.tickDots();
  assert.equal(s.watch(id).active, true);
  assert.equal(s.watch(id).lastActivityAt, start);
  s.clock.t += 30000;
  await s.subscribeDots();
  await s.runExternalTurn('long-running', { agentId: id, emitStart: false });
  await s.tickDots();
  assert.equal(s.rx.events().at(-1).data.turnId, 'long-running');
  assert.equal(s.watch(id).expiresAt, s.clock.t + 7 * day);
  s.clock.t += 7 * day;
  await s.tickDots();
  assert.equal(s.watch(id).endedReason, 'expired');
});

test('auto: thread-only subscriber, retry on same route after restart, no renewal by replay', async (t) => {
  const s = await creationSetup(t);
  await s.subscribeDots();
  s.rx.status = 503;
  const r = await s.callDots('create_task', createArgs);
  await s.tickDots();
  assert.equal(s.rx.events().length, 1);
  const until = s.watch(r.agent_id).expiresAt;
  await s.restartGateway();
  await s.subscribeDots('paseo.turn_finished.alpha');
  s.clock.t += 6000;
  s.rx.status = 200;
  await s.tickDots();
  await s.tickDots();
  assert.equal(s.rx.events().length, 2);
  assert.equal(s.rx.events()[1].eventId, s.rx.events()[0].eventId);
  assert.equal(s.watch(r.agent_id).expiresAt, until);
});

test('auto: restart at created checkpoint resumes only the exact unsent agent, delivery reservation blocks replay', async (t) => {
  const s = await creationSetup(t);
  const ledger = new Store(join(s.dir, 'dots', 'alpha', 'create.json'));
  const args = { request_id: 'recover_01', workspace_id: s.agent().workspaceId, text: 'resume', model: 'codex/test' };
  const payloadHash = digest(JSON.stringify(['dots/alpha', null, args.workspace_id, null, args.model, null, args.text]));
  await ledger.reserve(args.request_id, { agentId: AGENT, payloadHash, watchIntent: 'pending' });
  await ledger.update(args.request_id, { workspaceId: args.workspace_id, state: 'created' });
  await s.restartGateway();
  const r = await s.callDots('create_task', args);
  assert.equal(r.agent_id, AGENT);
  assert.equal(r.thread_watch.watching, true);
  assert.equal(s.fake.sends.length, 1);
  assert.equal(s.fake.agents.length, 2);
  const after = new Store(join(s.dir, 'dots', 'alpha', 'create.json'));
  await after.update(args.request_id, { state: 'created' });
  await s.restartGateway();
  assert.equal((await s.callDots('create_task', args)).delivery_state, 'accepted_queued');
  assert.equal(s.fake.sends.length, 1);
});

test('auto: existing workspace and legacy-only consumers, explicit archive and delete clean up immediately', async (t) => {
  const s = await creationSetup(t);
  await s.subscribeDots('paseo.turn_finished.alpha');
  await s.subscribeDots('paseo.attention_required.alpha');
  const root = await s.callDots('create_task', createArgs);
  const another = await s.callDots('create_task', {
    workspace_id: root.workspace_id, request_id: 'another_01', model: createArgs.model, text: 'second',
  });
  assert.equal(another.thread_watch?.watching, true, JSON.stringify(another));
  assert.notEqual(root.agent_id, another.agent_id);
  s.agent(root.agent_id).pendingPermissions = [{ id: 'legacy-q', provider: 'claude', kind: 'question', name: 'AskUserQuestion', title: 'question' }];
  await s.tickDots();
  assert.deepEqual(s.rx.events().map((e) => e.name).sort(), ['paseo.attention_required.alpha', 'paseo.turn_finished.alpha', 'paseo.turn_finished.alpha']);
  for (const legacy of [s.dots.completion, s.dots.attention]) {
    await legacy.state.update((st) => { for (const e of Object.values(st.outbox)) delete e.route; });
  }
  await s.subscribeDots();
  await s.tickDots();
  assert.equal(s.rx.events().length, 3);
  await s.callDots('archive_agent', { agent_id: root.agent_id });
  assert.equal(s.watch(root.agent_id).endedReason, 'archived');
  assert.equal(s.watch(another.agent_id).active, true);
  await s.callDots('kill_agent', { agent_id: another.agent_id });
  assert.equal(s.watch(another.agent_id).endedReason, 'deleted');
  assert.equal(s.dots.threadWatch.observers.size, 0);
  assert.deepEqual(s.dots.completion.state.read().monitor, {});
});

test('auto: existing manual record without policy stays fixed, unreserved follow-up does not subscribe', async (t) => {
  const s = await creationSetup(t);
  await s.callDots('watch_thread', { agent_id: AGENT, filter: 'every_turn', ttl_ms: 15 * day });
  await s.dots.threadWatch.state.update((st) => {
    delete st.threadWatches[AGENT].sliding;
    delete st.threadWatches[AGENT].automatic;
  });
  const until = s.watch(AGENT).expiresAt;
  await s.restartGateway();
  s.clock.t += 8 * day;
  await s.tickDots();
  await s.runExternalTurn('manual-old');
  await s.tickDots();
  assert.equal(s.watch(AGENT).expiresAt, until);
  await s.callDots('send_followup', { agent_id: OTHER, request_id: 'external_01', text: 'existing' });
  assert.equal(s.watch(OTHER), undefined);
  assert.equal((await s.callClaude('create_task', { ...createArgs, thread_watch: { enabled: true } })).error.code, 'invalid_argument');
});

test('auto: repeated pending question cannot pin a running turn or refresh the idle deadline', async (t) => {
  const s = await creationSetup(t);
  const { agent_id: id } = await s.callDots('create_task', createArgs);
  await s.tickDots();
  await s.runExternalTurn('question-turn', { agentId: id, emitEnd: false });
  s.clock.t += day;
  s.agent(id).pendingPermissions = [{ id: 'waiting-q', provider: 'claude', kind: 'question', name: 'AskUserQuestion', title: 'question' }];
  await s.tickDots();
  const deadline = s.clock.t + 7 * day;
  s.clock.t += 6 * day;
  await s.tickDots();
  assert.equal(s.watch(id).expiresAt, deadline);
  s.clock.t = deadline;
  await s.tickDots();
  assert.equal(s.watch(id).endedReason, 'expired');
  assert.equal(s.dots.threadWatch.observers.has(id), false);
});
