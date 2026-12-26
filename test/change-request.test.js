// get/watch/unwatch_change_request and paseo.change_request, against the wire-level FakeDaemon
// with synthetic pull requests. No real daemon, forge, webhook receiver or agent is involved.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { sign } from '../src/events/net.js';
import { gatewayDispatch, surface } from '../src/gateway/server.js';
import { targetService, configureTargets } from '../src/gateway/target.js';
import { CHANGE_REQUEST_WATCH } from '../src/change-request/core.js';
import { ToolError } from '../src/tools.js';
import { agentSnapshot, FakeDaemon } from './fake-daemon.mjs';

configureTargets({ alpha: 6767 });

const HOST = 'callbacks.example.com';
const SECRET = `whsec_${Buffer.alloc(32, 7).toString('base64')}`;
const AGENT = 'aaaaaaaa-1111-2222-3333-444444444444';
const WS = 'wks_aaaaaaaa';
const HEAD_A = 'a'.repeat(40);
const HEAD_B = 'b'.repeat(40);
const PR_URL = 'https://github.com/acme/widget/pull/7';

const check = (name, status, run = 1) => ({ name, status, url: `https://github.com/acme/widget/actions/runs/${run}/job/${name}`, workflow: 'CI' });
const aggregate = (checks) => !checks.length ? 'none' : checks.some((c) => c.status === 'failure') ? 'failure'
  : checks.some((c) => c.status === 'pending') ? 'pending' : 'success';
const pullRequest = ({ head = HEAD_A, checks = [check('unit', 'pending')], ...over } = {}) => ({
  number: 7, url: PR_URL, title: 'SECRET TITLE', state: 'open', baseRefName: 'main', headRefName: 'secret-branch',
  ...(head === null ? {} : { headSha: head }), isMerged: false, repoOwner: 'acme', repoName: 'widget',
  checks, checksStatus: aggregate(checks), ...over,
});
const runtime = (pr, over = {}) => ({ featuresEnabled: true, pullRequest: pr, error: null, ...over });
const workspace = (id = WS, githubRuntime = runtime(pullRequest())) => ({
  id, projectId: 'prj_1', projectDisplayName: 'p', projectRootPath: '/Users/secret/proj', workspaceDirectory: '/Users/secret/proj',
  projectKind: 'git', workspaceKind: 'worktree', name: 'w', status: 'done', activityAt: null, githubRuntime,
});

async function setup(t) {
  const fake = await new FakeDaemon().start();
  fake.features.agentBackgroundWork = true;
  fake.agents = [agentSnapshot(AGENT, WS, 'idle')];
  fake.workspaces = [workspace(), workspace('wks_other', runtime(pullRequest({ number: 8, url: 'https://github.com/acme/private/pull/8', repoName: 'private' })))];
  const dir = mkdtempSync(join(tmpdir(), 'change-request-'));
  const clock = { t: Date.parse('2026-12-26T00:00:00Z') };
  const rx = { posts: [], status: 200 };
  rx.post = async (req) => {
    const body = JSON.parse(req.body);
    rx.posts.push({ ...req, json: body });
    assert.equal(req.headers['webhook-signature'], sign(SECRET, req.headers['webhook-id'], req.headers['webhook-timestamp'], req.body));
    return body.type === 'verification' ? { status: 200, body: JSON.stringify({ challenge: body.challenge }) } : { status: rx.status, body: '' };
  };
  const makeDaemon = () => {
    const d = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '2000' }));
    const ensure = d.ensure.bind(d);
    d.ensure = async () => {
      const c = await ensure();
      if (!c._hostsPatched) {
        c.hosts = { list: async () => ({ self: { serverId: 'fake-daemon' } }) };
        c._hostsPatched = true;
      }
      return c;
    };
    return d;
  };
  let daemon = makeDaemon();
  const makeService = () => targetService({ name: 'alpha', server: 'fake-daemon', dir, actor: 'dots' }, daemon,
    { allowedHosts: new Set([HOST]), post: rx.post, now: () => clock.t });
  let service = makeService();
  t.after(async () => {
    await service.close();
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });
  const dispatch = (msg) => service.run(msg.method, msg.args);
  const call = async (name, args = {}) => (await surface('dots', dispatch).tools.find((x) => x.name === name)
    .handler({ target: 'alpha', ...args })).structuredContent;
  return {
    fake, rx, clock, call,
    get service() { return service; },
    events: () => rx.posts.filter((p) => !p.json.type).map((p) => p.json),
    subscribe: () => surface('dots', dispatch).events.subscribe({
      name: 'paseo.change_request.alpha', arguments: {},
      delivery: { mode: 'webhook', url: `https://${HOST}/cb`, secret: SECRET }, cursor: null,
    }),
    watch: (args) => call('watch_change_request', { workspace_id: WS, repo: 'acme/widget', number: 7, ...args }),
    set: (pr, over) => { fake.workspaces[0].githubRuntime = runtime(pr, over); },
    tick: async () => {
      clock.t += 5000;
      await service.tick();
    },
    async restart() {
      await service.close();
      await daemon.close();
      daemon = makeDaemon();
      service = makeService();
    },
  };
}

const subscriptions = (fake) => fake.workspaceSubscriptions.size;

test('get_change_request returns only the minimal cached view of the named workspace', async (t) => {
  const s = await setup(t);
  const out = await s.call('get_change_request', { workspace_id: WS });
  assert.equal(out.observation, 'cached');
  assert.deepEqual(out.pull_request, {
    repo: 'acme/widget', number: 7, url: PR_URL, state: 'open', draft: false, head_sha: HEAD_A,
    checks_status: 'pending', checks_settled: false, checks: [{ name: 'unit', workflow: 'CI', status: 'pending' }], checks_truncated: false,
  });
  assert.deepEqual(out.native_watch, { state: 'none', agent_ids: [] });
  assert.doesNotMatch(JSON.stringify(out), /SECRET TITLE|secret-branch|\/Users\/secret|actions\/runs|acme\/private/);
  assert.equal(subscriptions(s.fake), 0, 'a read creates no daemon subscription');
  assert.equal(s.fake.frames.filter((f) => /checkout|pull_request/.test(f.type)).length, 0, 'no request that could reach a forge');
  assert.equal((await s.call('get_change_request', { workspace_id: 'wks_missing' })).error.code, 'not_found');
});

test('absent, failed and incomplete daemon data is stale or unknown, never "no pull request" by default', async (t) => {
  const s = await setup(t);
  const get = () => s.call('get_change_request', { workspace_id: WS });
  delete s.fake.workspaces[0].githubRuntime;
  assert.deepEqual([(await get()).observation, (await get()).reason], ['unknown', 'no_daemon_data']);
  s.set(null, { error: { message: 'boom /Users/secret' } });
  assert.equal((await get()).reason, 'forge_error');
  assert.doesNotMatch(JSON.stringify(await get()), /boom/);
  s.set(null, { featuresEnabled: false });
  assert.equal((await get()).reason, 'forge_unavailable');
  s.set(pullRequest(), { error: { message: 'timeout' } });
  assert.equal((await get()).observation, 'stale');
  assert.equal((await s.watch()).error.code, 'not_tracked');
  s.set(pullRequest({ head: null }));
  assert.equal((await get()).pull_request.head_sha, null);
  // The wire schema bounds the status values, so only an omitted aggregate or a bad head is possible.
  s.set(pullRequest({ head: 'abc123', checksStatus: undefined }));
  const odd = (await get()).pull_request;
  assert.deepEqual([odd.head_sha, odd.checks_status, odd.checks_settled], [null, 'unknown', false]);
});

test('opt-in must name the exact tracked pull request; other actors and read scope cannot watch', async (t) => {
  const s = await setup(t);
  for (const args of [{ number: 8 }, { repo: 'acme/private', number: 8 }, { workspace_id: 'wks_other' }]) {
    const out = await s.watch(args);
    assert.equal(out.error.code, 'not_tracked');
    assert.doesNotMatch(out.error.message, /private|widget|\d/);
  }
  s.set(pullRequest({ state: 'merged', isMerged: true }));
  assert.equal((await s.watch()).error.code, 'not_open');
  assert.equal(subscriptions(s.fake), 0);

  const names = (actor, opts) => surface(actor, () => {}, opts).tools.map((x) => x.name).filter((n) => n.includes('change_request'));
  assert.deepEqual(names('claude'), ['get_change_request']);
  assert.deepEqual(names('dots', { scopes: ['a1:read'] }), ['get_change_request']);
  assert.deepEqual(names('dots'), ['get_change_request', 'watch_change_request', 'unwatch_change_request']);
  const tools = surface('dots', () => {}).tools.filter((x) => x.name.includes('change_request'));
  assert.deepEqual(tools.map((x) => [x.annotations.readOnlyHint, x.annotations.destructiveHint]), [[true, false], [false, false], [false, false]]);
});

test('events: no replay or pending noise, one per result, rerun repeats, stale replay does not', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  s.set(pullRequest({ checks: [check('unit', 'success'), check('lint', 'success')] }));
  const w = await s.watch();
  assert.equal(w.watching, true);
  assert.equal(w.event_subscribers, true);
  assert.equal(subscriptions(s.fake), 1);
  await s.tick();
  assert.equal(s.events().length, 0, 'the state at registration is not replayed');

  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'pending', 2), check('lint', 'pending', 2)] }));
  await s.tick();
  assert.equal(s.events().length, 0, 'pending is not delivered');

  const failing = pullRequest({ head: HEAD_B, checks: [check('unit', 'failure', 2), check('lint', 'pending', 2)] });
  s.set(failing);
  await s.tick();
  await s.tick();
  assert.equal(s.events().length, 1);
  assert.equal(s.events()[0].name, 'paseo.change_request.alpha');
  assert.match(s.events()[0].eventId, /^alpha_evt_cr_[0-9a-f]{32}$/);
  assert.deepEqual(s.events()[0].data, {
    workspaceId: WS, repo: 'acme/widget', number: 7, kind: 'checks', reason: null, state: 'open', headSha: HEAD_B,
    headReappeared: false, checksStatus: 'failure', checksSettled: false, nativeWatch: 'none',
  });

  // The same checks in another order, then a stale or unknown read: nothing new.
  s.set({ ...failing, checks: [...failing.checks].reverse() });
  await s.tick();
  s.set(pullRequest(), { error: { message: 'timeout' } });
  await s.tick();
  delete s.fake.workspaces[0].githubRuntime;
  await s.tick();
  s.set(failing);
  await s.tick();
  assert.equal(s.events().length, 1);

  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'failure', 2), check('lint', 'success', 2)] }));
  await s.tick();
  assert.equal(s.events().length, 2, 'the failed run settled');
  assert.equal(s.events()[1].data.checksSettled, true);

  // A rerun has new run URLs, so the same outcome is a new event.
  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'pending', 3), check('lint', 'success', 2)] }));
  await s.tick();
  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'failure', 3), check('lint', 'success', 2)] }));
  await s.tick();
  assert.equal(s.events().length, 3);
  assert.equal(new Set(s.events().map((e) => e.eventId)).size, 3);

  // An earlier cached value coming back is neither the baseline replayed nor a second send.
  s.set(failing);
  await s.tick();
  s.set(pullRequest({ checks: [check('unit', 'success'), check('lint', 'success')] }));
  await s.tick();
  assert.equal(s.events().length, 3);
});

test('a newer head drops an undelivered older result, and a returning head is flagged', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.watch();
  s.rx.status = 500;
  s.set(pullRequest({ checks: [check('unit', 'failure')] }));
  await s.tick();
  assert.equal(s.events().length, 1);
  s.rx.status = 200;
  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'pending', 2)] }));
  for (let i = 0; i < 20; i++) await s.tick();
  assert.equal(s.events().length, 1, 'no retry of the superseded head');

  s.set(pullRequest({ head: HEAD_A, checks: [check('unit', 'success', 9)] }));
  await s.tick();
  assert.equal(s.events().length, 2);
  assert.deepEqual([s.events()[1].data.headSha, s.events()[1].data.headReappeared], [HEAD_A, true]);
});

test('merge ends the watch and releases the daemon subscription', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.watch();
  s.set(pullRequest({ state: 'merged', isMerged: true }));
  await s.tick();
  await s.tick();
  assert.equal(s.events().length, 1);
  assert.deepEqual([s.events()[0].data.kind, s.events()[0].data.state], ['state', 'merged']);
  assert.equal(subscriptions(s.fake), 0);
  assert.equal((await s.call('get_change_request', { workspace_id: WS })).watching, false);
});

test('tracking loss says nothing about the replacement; a brief absence is tolerated', async (t) => {
  for (const [reason, lose] of [
    ['pull_request_changed', (s) => s.set(pullRequest({ number: 99, url: 'https://github.com/acme/private/pull/99', repoName: 'private' }))],
    ['workspace_unavailable', (s) => { s.fake.workspaces = []; }],
    ['pull_request_not_tracked', (s) => s.set(null)],
  ]) {
    await t.test(reason, async (t) => {
      const s = await setup(t);
      await s.subscribe();
      await s.watch();
      lose(s);
      await s.tick();
      if (reason === 'pull_request_not_tracked') {
        assert.equal(s.events().length, 0);
        s.clock.t += CHANGE_REQUEST_WATCH.untrackedGraceMs;
        await s.tick();
      }
      await s.tick();
      assert.equal(s.events().length, 1);
      assert.deepEqual([s.events()[0].data.kind, s.events()[0].data.reason, s.events()[0].data.number], ['tracking_lost', reason, 7]);
      assert.doesNotMatch(JSON.stringify(s.events()), /99|private/);
      assert.equal(subscriptions(s.fake), 0);
    });
  }
});

test('a native agent watch is reported, and no agent is messaged or subscribed', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  s.fake.backgroundWork[AGENT] = [{ id: `daemon:change-request-watch:${PR_URL}`, kind: 'monitor', description: 'x', startedAt: '2026-12-26T00:00:00Z' }];
  const w = await s.watch();
  assert.deepEqual(w.native_watch, { state: 'present', agent_ids: [AGENT] });
  s.set(pullRequest({ checks: [check('unit', 'success')] }));
  await s.tick();
  assert.equal(s.events()[0].data.nativeWatch, 'present');
  s.fake.backgroundWork[AGENT] = [];
  s.set(pullRequest({ state: 'closed' }));
  await s.tick();
  assert.equal(s.events()[1].data.nativeWatch, 'seen_earlier');
  assert.equal(s.fake.frames.filter((f) => /send_agent|agent\.create|subscribe_change|background_work\.stop/.test(f.type)).length, 0);
});

test('unwatch suppresses retries and releases; a restart keeps the watch without repeating events', async (t) => {
  const s = await setup(t);
  await s.subscribe();
  await s.watch();
  await s.watch();
  assert.equal(subscriptions(s.fake), 1, 're-registering is idempotent');
  s.set(pullRequest({ checks: [check('unit', 'success')] }));
  await s.tick();
  await s.restart();
  await s.tick();
  assert.equal(s.events().length, 1);
  assert.equal(subscriptions(s.fake), 1, 'subscription is re-established');

  s.fake.dropConnections();
  await new Promise((r) => setTimeout(r, 600));
  s.set(pullRequest({ head: HEAD_B, checks: [check('unit', 'failure', 2)] }));
  s.rx.status = 500;
  await s.tick();
  assert.equal(s.events().length, 2);
  assert.equal(subscriptions(s.fake), 1, 'subscription survives a reconnect exactly once');

  assert.deepEqual(await s.call('unwatch_change_request', { workspace_id: WS }), { workspace_id: WS, watching: false, was_watching: true, target: 'alpha' });
  s.rx.status = 200;
  for (let i = 0; i < 20; i++) await s.tick();
  assert.equal(s.events().length, 2);
  assert.equal(subscriptions(s.fake), 0);
});

test('an older worker is reported as unsupported', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'change-request-worker-'));
  try {
    const dispatch = gatewayDispatch({
      stateDir: dir, local: async () => ({}), workerTarget: 'beta',
      worker: async () => { throw Object.assign(new ToolError('unavailable', 'x'), { workerStatus: 400 }); },
    });
    await assert.rejects(dispatch({ actor: 'dots', target: 'beta', method: 'get_change_request', args: {} }), { code: 'unsupported' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
