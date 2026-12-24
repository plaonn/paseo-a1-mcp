import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, mkdirSync, rmdirSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import https from 'node:https';
import { spawnSync } from 'node:child_process';
import { surface, gatewayDispatch, handleWorkerCall, workerForward } from '../src/gateway/server.js';
import { targetService, configureTargets } from '../src/gateway/target.js';
import { loadSettings } from '../src/gateway/settings.js';
import { DEFAULT_LABELS, LabelDefaults } from '../src/gateway/labels.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { ToolError } from '../src/tools.js';
import { FakeDaemon } from './fake-daemon.mjs';

configureTargets({ alpha: 6767 });

const PROJECT = 'prj_alpha00001';
const EXISTING = 'wks_existing000000001';
const NEW_LABEL_WRITES = 'workspace.label.assignment.set.request';
const FORBIDDEN_WRITES = ['workspace.label.update.request', 'workspace.label.delete.request'];

const workspace = (id, extra = {}) => ({
  id,
  projectId: PROJECT,
  projectDisplayName: 'Project',
  projectRootPath: '/repo/alpha',
  projectKind: 'git',
  workspaceKind: 'worktree',
  name: id,
  workspaceDirectory: '/repo/alpha/' + id,
  status: 'done',
  activityAt: '2026-12-18T00:00:00.000Z',
  ...extra,
});

async function setup(t, { actor = 'claude', workspaceLabel, supported = true, timeoutMs = 2000 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'paseo-labels-'));
  const fake = await new FakeDaemon().start();
  fake.serverId = 'srv-alpha';
  fake.handleCreates = true;
  fake.features.connectedHosts = true;
  fake.features.creationLifecycle = true;
  fake.features.entityMetadata = true;
  if (supported) fake.features.workspaceLabels = true;
  fake.projects = [{ projectId: PROJECT, projectDisplayName: 'Project', projectRootPath: '/repo/alpha', projectKind: 'git' }];
  fake.workspaces = [workspace(EXISTING, { labels: ['Mine'] })];
  fake.labelCatalog = [{ name: 'Mine', color: 'red' }];
  fake.availableProviders = [{ provider: 'claude', available: true }];
  fake.providerModels = { claude: [{ provider: 'claude', id: 'claude-opus-4', label: 'Opus 4' }] };
  const daemon = new Daemon(
    loadConfig({
      PASEO_BRIDGE_DAEMON_URL: fake.url,
      PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '3000',
      PASEO_BRIDGE_READ_TIMEOUT_MS: String(timeoutMs),
    })
  );
  const service = targetService({ name: 'alpha', server: 'srv-alpha', dir, actor, workspaceLabel }, daemon);
  t.after(async () => {
    await service.close();
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });
  const dispatch = gatewayDispatch({ stateDir: dir, workspaceLabels: workspaceLabel ? { [actor]: workspaceLabel } : {}, local: m => service.run(m.method, m.args, m.labelContext) });
  const { tools } = surface(actor, dispatch);
  const run = async (name, args) =>
    (await tools.find((x) => x.name === name).handler({ target: 'alpha', ...args })).structuredContent;
  const create = (request_id, extra = { project_id: PROJECT }) =>
    run('create_task', { request_id, model: 'claude/claude-opus-4', text: 'do it', ...extra });
  const writes = () => fake.frames.filter((f) => f.type === NEW_LABEL_WRITES);
  return { fake, run, create, writes, dir, daemon, service };
}

for (const actor of ['dots', 'claude']) {
  test(`new root workspace gets the default ${actor} label once, and retries never re-apply it`, async (t) => {
    const { fake, create, run, writes } = await setup(t, { actor });
    const first = await create('label_new_0001');
    assert.deepEqual(first.workspace_label, { state: 'applied', ...DEFAULT_LABELS[actor] });
    assert.equal(first.delivery_state, 'accepted_queued');
    assert.equal(writes().length, 1);
    assert.equal(writes()[0].workspaceId, first.workspace_id);
    assert.equal(writes()[0].assigned, true);

    // The user removes the label; a retry reports the original outcome and leaves it removed.
    fake.workspaces.find((w) => w.id === first.workspace_id).labels = [];
    const again = await create('label_new_0001');
    assert.deepEqual(again.workspace_label, first.workspace_label);
    assert.equal(writes().length, 1);
    assert.equal(fake.sends.length, 1);
    const listed = await run('list_workspaces', {});
    assert.deepEqual(listed.workspaces.find((w) => w.id === first.workspace_id).labels, []);
    assert.deepEqual(listed.workspaces.find((w) => w.id === EXISTING).labels, ['Mine']);
    assert.equal(fake.frames.some((f) => FORBIDDEN_WRITES.includes(f.type)), false);
  });
}

test('a task in an existing workspace never touches labels', async (t) => {
  const { fake, create, writes } = await setup(t);
  const r = await create('label_exist_001', { workspace_id: EXISTING });
  assert.equal(r.delivery_state, 'accepted_queued');
  assert.equal(r.workspace_label, undefined);
  assert.equal(writes().length, 0);
  assert.deepEqual(fake.workspaces[0].labels, ['Mine']);
});

test('a workspace the daemon hands back instead of creating is not labeled', async (t) => {
  const { fake, create, writes } = await setup(t);
  fake.workspaceReuse = EXISTING;
  const r = await create('label_reuse_001');
  assert.equal(r.workspace_id, EXISTING);
  assert.equal(r.workspace_label.state, 'skipped');
  assert.equal(r.delivery_state, 'accepted_queued');
  assert.equal(writes().length, 0);
  assert.deepEqual(fake.workspaces[0].labels, ['Mine']);
});

test('an existing catalog label with the same name keeps its spelling and color', async (t) => {
  const { fake, create, writes } = await setup(t, { workspaceLabel: { name: 'mine', color: 'blue' } });
  const r = await create('label_catalog_01');
  assert.deepEqual(r.workspace_label, { state: 'applied', name: 'Mine', color: 'red', color_conflict: true, requested_color: 'blue' });
  assert.deepEqual(writes()[0].label, { name: 'Mine', color: 'red' });
  assert.deepEqual(fake.labelCatalog, [{ name: 'Mine', color: 'red' }]);
});

for (const [labelMode, state] of [['reject', 'failed'], ['error', 'unknown'], ['hang', 'unknown']]) {
  test(`label ${labelMode} is reported as ${state} and delivery still happens`, async (t) => {
    const { fake, create, writes } = await setup(t, { timeoutMs: 500 });
    fake.labelMode = labelMode;
    const r = await create('label_broken_01');
    assert.equal(r.workspace_label.state, state);
    assert.equal(r.creation_state, 'created');
    assert.equal(r.delivery_state, 'accepted_queued');
    const again = await create('label_broken_01');
    assert.equal(again.workspace_label.state, state);
    assert.equal(writes().length, 1);
    assert.equal(fake.sends.length, 1);
  });
}

test('a daemon without labels: explicit result, null labels, and no empty-list filter', async (t) => {
  const { fake, create, run } = await setup(t, { supported: false });
  const r = await create('label_oldhost_1');
  assert.equal(r.workspace_label.state, 'unsupported');
  assert.equal(r.delivery_state, 'accepted_queued');
  assert.equal(fake.frames.some((f) => f.type.startsWith('workspace.label.')), false);
  const listed = await run('list_workspaces', {});
  assert.equal(listed.workspaces[0].labels, null);
  assert.equal((await run('list_workspaces', { label: 'Mine' })).error.code, 'unsupported');
});

test('label filter scans every page before applying limit, and keeps the other filters', async (t) => {
  const { fake, run } = await setup(t);
  const tagged = (id, extra) => workspace(id, { labels: ['A1 · Claude'], ...extra });
  fake.workspaces = [
    ...Array.from({ length: 450 }, (_, i) => workspace('wks_plain' + String(i).padStart(12, '0'))),
    tagged('wks_tagged00000000001', { background: true }),
    tagged('wks_tagged00000000002'),
    tagged('wks_tagged00000000003', { archivingAt: null, archivedAt: '2026-12-01T00:00:00.000Z' }),
    tagged('wks_otherproject00001', { projectId: 'prj_other000001' }),
  ];
  const ids = (r) => r.workspaces.map((w) => w.id.slice(-2));
  const all = await run('list_workspaces', { label: ' a1 · claude ', project_id: PROJECT });
  assert.deepEqual(ids(all), ['01', '02']);
  assert.equal(all.truncated, false);
  const one = await run('list_workspaces', { label: 'A1 · Claude', project_id: PROJECT, limit: 1 });
  assert.deepEqual(ids(one), ['01']);
  assert.equal(one.truncated, true);
  const archived = await run('list_workspaces', { label: 'A1 · Claude', project_id: PROJECT, include_archived: true });
  assert.deepEqual(ids(archived), ['01', '02', '03']);
  // Without a label the single-page behavior is unchanged.
  const plain = await run('list_workspaces', { project_id: PROJECT });
  assert.equal(plain.workspaces.length, 200);
  assert.equal(plain.truncated, true);
});

test('gateway.json workspaceLabels: per-actor override, validated', () => {
  const load = (workspaceLabels) => loadSettings({ issuer: 'https://a1.example.com', workspaceLabels }, 'gateway').workspaceLabels;
  assert.deepEqual(load({ claude: { name: '  My   helper ' } }), {
    dots: DEFAULT_LABELS.dots,
    claude: { name: 'My helper', color: DEFAULT_LABELS.claude.color },
  });
  for (const bad of [[], { other: {} }, { claude: 'x' }, { claude: { name: ' ' } }, { claude: { color: 'green' } }, { claude: { id: 'x' } }])
    assert.throws(() => load(bad), /workspaceLabels/);
});


test('actor default tools persist across targets, enforce revision and request identity, and affect only later workspaces', async (t) => {
  const { fake, run, create, dir } = await setup(t);
  const old = await create('label_before_001');
  const initial = await run('get_workspace_label_default', {});
  assert.deepEqual(initial.value, DEFAULT_LABELS.claude);
  assert.equal(initial.scope, 'actor_gateway');
  const args = { name: 'My helper', color: 'sky', request_id: 'setting_req_001', expected_revision: initial.revision };
  const changed = await run('set_workspace_label_default', args);
  assert.deepEqual(changed.value, { name: 'My helper', color: 'sky' });
  assert.equal(changed.replayed, false);
  const replay = await run('set_workspace_label_default', args);
  assert.equal(replay.revision, changed.revision);
  assert.equal(replay.replayed, true);
  assert.equal((await run('set_workspace_label_default', { ...args, color: 'red' })).error.code, 'request_id_conflict');
  assert.equal((await run('set_workspace_label_default', { ...args, request_id: 'setting_req_002' })).error.code, 'revision_conflict');
  assert.equal((await run('set_workspace_label_default', { ...args, name: ' bad ', request_id: 'setting_req_003', expected_revision: changed.revision })).error.code, 'invalid_argument');
  assert.deepEqual(fake.workspaces.find(w => w.id === old.workspace_id).labels, [DEFAULT_LABELS.claude.name]);
  const next = await create('label_after_0001');
  assert.equal(next.workspace_label.name, 'My helper');
  const persisted = new LabelDefaults(join(dir, 'claude', 'workspace-label-default.json'), DEFAULT_LABELS.claude);
  assert.deepEqual(persisted.get(), { value: changed.value, revision: changed.revision });
  const otherActor = new LabelDefaults(join(dir, 'dots', 'workspace-label-default.json'), DEFAULT_LABELS.dots);
  assert.deepEqual(otherActor.get().value, DEFAULT_LABELS.dots);
});

test('same revision permits only one competing update and strict scope metadata is exposed', async (t) => {
  const { run } = await setup(t);
  const { revision } = await run('get_workspace_label_default', {});
  const [a, b] = await Promise.all([
    run('set_workspace_label_default', { name: 'One', color: 'red', request_id: 'parallel_req_1', expected_revision: revision }),
    run('set_workspace_label_default', { name: 'Two', color: 'blue', request_id: 'parallel_req_2', expected_revision: revision }),
  ]);
  assert.equal([a, b].filter(x => x.error?.code === 'revision_conflict').length, 1);
  const { tools } = surface('claude', async () => ({}), { scopes: ['a1:read'] });
  assert.ok(tools.some(x => x.name === 'get_workspace_label_default' && x.annotations.readOnlyHint));
  assert.ok(!tools.some(x => x.name === 'set_workspace_label_default'));
  const write = surface('claude', async () => ({}), { scopes: ['a1:write'] }).tools.find(x => x.name === 'set_workspace_label_default');
  assert.equal(write.annotations.readOnlyHint, false);
  assert.equal(write.annotations.destructiveHint, false);
  assert.throws(() => surface('unknown', async () => ({})), /untrusted actor/);
});

test('directory projects and missing proof skip assignment', async (t) => {
  const { fake, create, writes } = await setup(t);
  fake.projects[0].projectKind = 'directory';
  const result = await create('directory_req_1');
  assert.equal(result.workspace_label.state, 'skipped');
  assert.equal(writes().length, 0);
});

test('missing origin proof or capability skips safely without scanning membership pages', async (t) => {
  const { fake, create, writes } = await setup(t);
  fake.features.entityMetadata = false;
  fake.dropConnections();
  const r = await create('proof_missing_1');
  assert.equal(r.workspace_label.state, 'skipped');
  assert.equal(writes().length, 0);
});

test('interprocess lock and corrupted state fail closed; replay survives new instance', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-label-state-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'default.json');
  const first = new LabelDefaults(file, DEFAULT_LABELS.claude);
  const initial = first.get();
  const args = { name: 'Name', color: 'violet', request_id: 'durable_req_1', expected_revision: initial.revision };
  mkdirSync(file + '.lock');
  assert.throws(() => first.set(args), (e) => e.code === 'busy');
  rmdirSync(file + '.lock');
  const saved = first.set(args);
  const restarted = new LabelDefaults(file, DEFAULT_LABELS.claude);
  assert.equal(restarted.set(args).revision, saved.revision);
  assert.equal(restarted.set(args).replayed, true);
  writeFileSync(file, '{');
  assert.throws(() => restarted.get(), (e) => e.code === 'state_unavailable');
});


test('matching selected id without the origin marker is insufficient', async (t) => {
  const { fake, create, writes } = await setup(t);
  fake.omitWorkspaceMetadata = true;
  const result = await create('marker_missing_1');
  assert.equal(result.workspace_label.state, 'skipped');
  assert.equal(writes().length, 0);
  assert.equal(result.delivery_state, 'accepted_queued');
});

test('default is read by a newly constructed service and caller cannot choose another actor', async (t) => {
  const { dir, daemon, run } = await setup(t);
  const initial = await run('get_workspace_label_default', {});
  const changed = await run('set_workspace_label_default', { name: 'Restarted', color: 'amber', request_id: 'restart_def_1', expected_revision: initial.revision });
  const restarted = targetService({ name: 'alpha', server: 'srv-alpha', dir, actor: 'claude' }, daemon);
  t.after(() => restarted.close());
  const dispatch = gatewayDispatch({ stateDir: dir, local: m => restarted.run(m.method, m.args, m.labelContext) });
  const { tools } = surface('claude', dispatch);
  const get = tools.find(x => x.name === 'get_workspace_label_default');
  assert.deepEqual((await get.handler({ target: 'alpha' })).structuredContent.value, changed.value);
  const forbidden = await get.handler({ target: 'alpha', actor: 'dots' });
  assert.equal(forbidden.structuredContent.error.code, 'invalid_argument');
});

test('bounded label search reports truncation when matches may exist beyond its scan', async (t) => {
  const { fake, run } = await setup(t);
  fake.workspaces = Array.from({ length: 4001 }, (_, i) => workspace('wks_many' + String(i).padStart(12, '0'), { labels: i === 4000 ? ['Later'] : [] }));
  const result = await run('list_workspaces', { label: 'Later' });
  assert.deepEqual(result.workspaces, []);
  assert.equal(result.truncated, true);
});


test('concurrent catalog creation preserves the native winning color and reports it', async (t) => {
  const { fake, create } = await setup(t);
  fake.labelCatalogRace = { name: DEFAULT_LABELS.claude.name, color: 'blue' };
  const result = await create('catalog_race_1');
  assert.deepEqual(result.workspace_label, { state: 'applied', name: DEFAULT_LABELS.claude.name, color: 'blue', color_conflict: true, requested_color: DEFAULT_LABELS.claude.color });
  assert.equal(fake.labelCatalog.find(x => x.name === DEFAULT_LABELS.claude.name).color, 'blue');
});

test('unreadable label default skips labels without blocking creation or retry', async (t) => {
  const { dir, run, create, writes, fake } = await setup(t);
  const state = join(dir, 'claude', 'workspace-label-default.json');
  mkdirSync(join(dir, 'claude'), { recursive: true });
  writeFileSync(state, '{');
  assert.equal((await run('get_workspace_label_default', {})).error.code, 'state_unavailable');
  assert.equal((await run('set_workspace_label_default', { name: 'Test', color: 'blue', request_id: 'bad_state_001', expected_revision: 'bad' })).error.code, 'state_unavailable');
  const result = await create('corrupt_req_001');
  assert.deepEqual(result.workspace_label, { state: 'skipped', reason: 'default_unavailable' });
  assert.equal(result.delivery_state, 'accepted_queued');
  assert.equal((await create('corrupt_req_001')).delivery_state, 'accepted_queued');
  assert.equal(writes().length, 0);
  assert.equal(fake.sends.length, 1);
});

test('gateway actor default is shared across local and mocked authenticated worker targets, including retries', async (t) => {
  const { fake, daemon, service, dir } = await setup(t);
  configureTargets({ alpha: 6767 }, ['beta']);
  t.after(() => configureTargets({ alpha: 6767 }));
  const remoteService = targetService({ name: 'beta', server: 'srv-alpha', dir, actor: 'claude' }, daemon);
  t.after(() => remoteService.close());
  const local = msg => service.run(msg.method, msg.args, msg.labelContext);
  const remoteLocal = msg => remoteService.run(msg.method, msg.args, msg.labelContext);
  const worker = msg => handleWorkerCall(msg, 'beta', remoteLocal);
  const dispatch = gatewayDispatch({ stateDir: dir, local, worker, workerTarget: 'beta' });
  const tools = surface('claude', dispatch).tools;
  const run = async (name, args) => (await tools.find(x => x.name === name).handler(args)).structuredContent;
  const initial = await run('get_workspace_label_default', {});
  const changed = await run('set_workspace_label_default', { name: 'Shared', color: 'blue', request_id: 'shared_set_001', expected_revision: initial.revision });
  assert.equal((await run('get_workspace_label_default', { target: 'beta' })).revision, changed.revision);
  const args = { project_id: PROJECT, model: 'claude/claude-opus-4', text: 'work' };
  const alpha = await run('create_task', { ...args, target: 'alpha', request_id: 'shared_alpha_01' });
  const beta = await run('create_task', { ...args, target: 'beta', request_id: 'shared_beta_001' });
  assert.equal(alpha.workspace_label.name, 'Shared');
  assert.equal(beta.workspace_label.name, 'Shared');
  const updated = await run('set_workspace_label_default', { name: 'Later', color: 'red', request_id: 'shared_set_002', expected_revision: changed.revision });
  assert.equal(updated.value.name, 'Later');
  const again = await run('create_task', { ...args, target: 'beta', request_id: 'shared_beta_001' });
  assert.deepEqual(again.workspace_label, beta.workspace_label);
  assert.equal(fake.sends.length, 2);
  const restored = gatewayDispatch({ stateDir: dir, local, worker, workerTarget: 'beta' });
  assert.equal((await restored({ actor: 'claude', method: 'get_workspace_label_default', args: {} })).value.name, 'Later');
  assert.equal((await restored({ actor: 'dots', method: 'get_workspace_label_default', args: {} })).value.name, DEFAULT_LABELS.dots.name);
  const oldGateway = await handleWorkerCall({ actor: 'claude', target: 'beta', method: 'create_task', args: { ...args, request_id: 'old_gateway_001' } }, 'beta', remoteLocal);
  assert.equal(oldGateway.workspace_label.reason, 'unsupported_protocol');
  assert.equal(oldGateway.delivery_state, 'accepted_queued');
  writeFileSync(join(dir, 'claude', 'workspace-label-default.json'), '{');
  const corrupt = await run('create_task', { ...args, target: 'beta', request_id: 'shared_bad_0001' });
  assert.equal(corrupt.workspace_label.reason, 'default_unavailable');
  assert.equal(corrupt.delivery_state, 'accepted_queued');
  assert.equal(fake.sends.length, 4);
  const rejected = await run('create_task', { ...args, target: 'beta', request_id: 'shared_bad_0002', labelContext: { state: 'ready' } });
  assert.equal(rejected.error.code, 'invalid_argument');
});

test('worker rejects foreign actor or malformed internal snapshots and guards incompatible intermediate/unreachable workers', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-protocol-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let calls = 0;
  const local = () => { calls++; throw Error('unexpected'); };
  const base = { actor: 'claude', target: 'alpha', method: 'create_task', args: { project_id: PROJECT, model: 'claude/claude-opus-4', request_id: 'proto_req_001', text: 'work' } };
  await assert.rejects(handleWorkerCall({ ...base, labelContext: { version: 1, actor: 'dots', state: 'ready', value: { name: 'X', color: 'blue' } } }, 'alpha', local));
  await assert.rejects(handleWorkerCall({ ...base, labelContext: { version: 1, actor: 'claude', state: 'ready', value: { name: 'X', color: 'blue' }, extra: true } }, 'alpha', local));
  await assert.rejects(handleWorkerCall({ actor: 'claude', target: 'alpha', method: 'list_projects', args: {}, labelContext: { version: 1, actor: 'claude', state: 'skipped', reason: 'default_unavailable' } }, 'alpha', local));
  await assert.rejects(handleWorkerCall({ actor: 'claude', target: 'alpha', method: 'get_workspace_label_default', args: {} }, 'alpha', local));
  await assert.rejects(handleWorkerCall({ actor: 'claude', target: 'alpha', method: 'set_workspace_label_default', args: {} }, 'alpha', local));
  assert.equal(calls, 0);

  const rejected400 = () => Object.assign(new ToolError('unavailable', 'Worker unavailable'), { workerStatus: 400 });

  // Unpublished intermediate worker (rejects workspace_label_protocol, responds to get_workspace_label_default): blocked before create_task.
  const intermediateMethods = [];
  const intermediate = async (msg) => {
    intermediateMethods.push(msg.method);
    if (msg.method === 'workspace_label_protocol') throw rejected400();
    if (msg.method === 'get_workspace_label_default') return { value: { name: 'OldTarget', color: 'red' }, revision: 'r1' };
    throw Error('create_task must not be sent');
  };
  await assert.rejects(
    gatewayDispatch({ stateDir: dir, local, worker: intermediate, workerTarget: 'alpha' })(base),
    (e) => e.code === 'unsupported'
  );
  assert.deepEqual(intermediateMethods, ['workspace_label_protocol', 'get_workspace_label_default']);

  // Intermediate worker with corrupt local default (state_unavailable on get_workspace_label_default): also blocked before create_task.
  const corruptIntermediate = async (msg) => {
    if (msg.method === 'workspace_label_protocol') throw rejected400();
    if (msg.method === 'get_workspace_label_default') throw new ToolError('state_unavailable', 'corrupt');
    throw Error('create_task must not be sent');
  };
  await assert.rejects(
    gatewayDispatch({ stateDir: dir, local, worker: corruptIntermediate, workerTarget: 'alpha' })(base),
    (e) => e.code === 'unsupported'
  );

  // Unknown protocol version (>1): blocked before create_task.
  const futureMethods = [];
  const futureWorker = async (msg) => {
    futureMethods.push(msg.method);
    if (msg.method === 'workspace_label_protocol') return { workspace_label_protocol: 2 };
    throw Error('create_task must not be sent');
  };
  await assert.rejects(
    gatewayDispatch({ stateDir: dir, local, worker: futureWorker, workerTarget: 'alpha' })(base),
    (e) => e.code === 'unsupported'
  );
  assert.deepEqual(futureMethods, ['workspace_label_protocol']);

  // Transport error or 403 auth rejection: propagates unavailable immediately without falling through to create_task.
  for (const err of [
    new ToolError('unavailable', 'connection refused'),
    Object.assign(new ToolError('unavailable', 'forbidden'), { workerStatus: 403 }),
  ]) {
    const downMethods = [];
    const downWorker = async (msg) => { downMethods.push(msg.method); throw err; };
    await assert.rejects(
      gatewayDispatch({ stateDir: dir, local, worker: downWorker, workerTarget: 'alpha' })(base),
      (e) => e.code === 'unavailable'
    );
    assert.deepEqual(downMethods, ['workspace_label_protocol']);
  }

  // Unknown worker that passes pre-label probe yet unexpectedly returns workspace_label: never claims applied.
  const sneaky = async (msg) => {
    if (msg.method === 'workspace_label_protocol' || msg.method === 'get_workspace_label_default') throw rejected400();
    return { request_id: msg.args.request_id, agent_id: 'ag1', workspace_id: 'wks_1', state: 'accepted_queued', delivery_state: 'accepted_queued', workspace_label: { state: 'applied', name: 'Wrong', color: 'red' } };
  };
  const sneakyRes = await gatewayDispatch({ stateDir: dir, local, worker: sneaky, workerTarget: 'alpha' })(base);
  assert.deepEqual(sneakyRes.workspace_label, { state: 'unknown', reason: 'worker_protocol_mismatch' });
  assert.equal(sneakyRes.delivery_state, 'accepted_queued');
});

test('pre-label official A1 0.5.0 worker preserves create/send/retry, existing workspace, and list_workspaces compatibility', async (t) => {
  const { fake, daemon, service, dir, writes } = await setup(t, { actor: 'dots' });
  configureTargets({ alpha: 6767 }, ['beta']);
  t.after(() => configureTargets({ alpha: 6767 }));
  const remoteService = targetService({ name: 'beta', server: 'srv-alpha', dir, actor: 'dots' }, daemon);
  t.after(() => remoteService.close());
  const local = (msg) => service.run(msg.method, msg.args, msg.labelContext);

  // Faithful A1 0.5.0 pre-label worker behavior: rejects unknown methods with HTTP 400,
  // rejects list_workspaces.label via strict schema, returns workspaces without labels and creates without workspace_label.
  const methodsSeen = [];
  const rejected400 = () => Object.assign(new ToolError('unavailable', 'Worker unavailable'), { workerStatus: 400 });
  const preLabelWorker = async (msg) => {
    methodsSeen.push(msg.method);
    assert.equal(msg.labelContext, undefined, 'pre-label worker must not receive labelContext');
    if (msg.method === 'workspace_label_protocol' || msg.method === 'get_workspace_label_default' || msg.method === 'set_workspace_label_default') {
      throw rejected400();
    }
    if (msg.method === 'list_workspaces') {
      if (msg.args.label !== undefined) throw new ToolError('invalid_argument', 'Invalid or missing parameter');
      const res = await remoteService.run('list_workspaces', msg.args);
      return { ...res, workspaces: res.workspaces.map(({ labels: _omit, ...rest }) => rest) };
    }
    if (msg.method === 'create_task') {
      const res = await remoteService.run('create_task', msg.args);
      const { workspace_label: _omit, ...preLabelReceipt } = res;
      return preLabelReceipt;
    }
    return remoteService.run(msg.method, msg.args);
  };

  const dispatch = gatewayDispatch({ stateDir: dir, local, worker: preLabelWorker, workerTarget: 'beta' });
  const { tools } = surface('dots', dispatch);
  const run = async (name, args) => (await tools.find((x) => x.name === name).handler(args)).structuredContent;

  // Gateway-wide default without target omits target field.
  const initial = await run('get_workspace_label_default', {});
  assert.equal(Object.hasOwn(initial, 'target'), false);
  assert.equal(initial.scope, 'actor_gateway');

  // New root workspace on pre-label 0.5.0 worker succeeds without blocking on label support.
  const args = { project_id: PROJECT, model: 'claude/claude-opus-4', text: 'run on 0.5.0' };
  const first = await run('create_task', { ...args, target: 'beta', request_id: 'old_worker_001' });
  assert.equal(first.creation_state, 'created');
  assert.equal(first.delivery_state, 'accepted_queued');
  assert.deepEqual(first.workspace_label, { state: 'unsupported', reason: 'worker_unsupported_protocol' });
  assert.equal(first.thread_watch.watching, true);
  assert.equal(writes().length, 0);
  assert.equal(fake.sends.length, 1);

  // Exact retry on pre-label 0.5.0 worker is idempotent: no duplicate create/send/watch.
  const retry = await run('create_task', { ...args, target: 'beta', request_id: 'old_worker_001' });
  assert.equal(retry.agent_id, first.agent_id);
  assert.equal(retry.workspace_id, first.workspace_id);
  assert.deepEqual(retry.workspace_label, first.workspace_label);
  assert.equal(fake.sends.length, 1);
  assert.equal(writes().length, 0);

  // Existing workspace on pre-label 0.5.0 worker succeeds with zero protocol probes and no workspace_label.
  const probesBefore = methodsSeen.length;
  const existing = await run('create_task', {
    target: 'beta',
    workspace_id: EXISTING,
    model: 'claude/claude-opus-4',
    request_id: 'old_worker_exist_1',
    text: 'in existing ws',
  });
  assert.equal(existing.workspace_id, EXISTING);
  assert.equal(existing.delivery_state, 'accepted_queued');
  assert.equal(existing.workspace_label, undefined);
  assert.deepEqual(methodsSeen.slice(probesBefore), ['create_task']);

  // list_workspaces on pre-label 0.5.0 worker normalizes labels to null and reports unsupported for label filter.
  const listed = await run('list_workspaces', { target: 'beta' });
  assert.equal(listed.workspaces.every((w) => w.labels === null), true);
  const filtered = await run('list_workspaces', { target: 'beta', label: 'Mine' });
  assert.equal(filtered.error.code, 'unsupported');

  // Corrupt gateway default still allows pre-label 0.5.0 worker task creation and delivery.
  mkdirSync(join(dir, 'dots'), { recursive: true });
  writeFileSync(join(dir, 'dots', 'workspace-label-default.json'), '{');
  const withCorrupt = await run('create_task', { ...args, target: 'beta', request_id: 'old_worker_bad_1' });
  assert.equal(withCorrupt.delivery_state, 'accepted_queued');
  assert.deepEqual(withCorrupt.workspace_label, { state: 'unsupported', reason: 'worker_unsupported_protocol' });
  assert.equal(fake.sends.length, 3);
});

test('real mTLS workerForward distinguishes HTTP 400 pre-label 0.5.0 worker from v1 worker end-to-end', async (t) => {
  const hasOpenssl = spawnSync('openssl', ['version'], { encoding: 'utf8' });
  if (hasOpenssl.status !== 0) return t.skip('openssl not available');
  const certDir = mkdtempSync(join(tmpdir(), 'a1-mtls-labels-'));
  t.after(() => rmSync(certDir, { recursive: true, force: true }));
  const gwDir = join(certDir, 'gw');
  const wkDir = join(certDir, 'wk');
  mkdirSync(gwDir, { recursive: true, mode: 0o700 });
  mkdirSync(wkDir, { recursive: true, mode: 0o700 });
  const genCert = (outDir, cn) =>
    spawnSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-keyout', join(outDir, 'local.key'),
        '-out', join(outDir, 'local.crt'),
        '-days', '1',
        '-subj', `/CN=${cn}`,
        '-addext', `subjectAltName=DNS:${cn}`,
        '-addext', 'extendedKeyUsage=serverAuth,clientAuth',
      ],
      { encoding: 'utf8' }
    );
  if (genCert(wkDir, 'worker.a1.internal').status !== 0 || genCert(gwDir, 'gateway.a1.internal').status !== 0) {
    return t.skip('openssl req -addext unsupported');
  }
  writeFileSync(join(wkDir, 'peer.crt'), readFileSync(join(gwDir, 'local.crt')));
  writeFileSync(join(gwDir, 'peer.crt'), readFileSync(join(wkDir, 'local.crt')));

  const { fake, daemon, service, dir, writes } = await setup(t, { actor: 'claude' });
  configureTargets({ alpha: 6767 }, ['beta']);
  t.after(() => configureTargets({ alpha: 6767 }));
  const remoteService = targetService({ name: 'beta', server: 'srv-alpha', dir, actor: 'claude' }, daemon);
  t.after(() => remoteService.close());
  const local = (msg) => service.run(msg.method, msg.args, msg.labelContext);
  const remoteLocal = (msg) => remoteService.run(msg.method, msg.args, msg.labelContext);

  let mode = 'v050';
  const workerServer = https.createServer(
    {
      key: readFileSync(join(wkDir, 'local.key')),
      cert: readFileSync(join(wkDir, 'local.crt')),
      ca: readFileSync(join(wkDir, 'peer.crt')),
      minVersion: 'TLSv1.3',
      requestCert: true,
      rejectUnauthorized: true,
    },
    async (req, res) => {
      try {
        if (req.url !== '/call' || req.method !== 'POST' || !req.socket.authorized) return res.writeHead(403).end();
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (mode === 'v1') {
          try {
            const value = await handleWorkerCall(msg, 'beta', remoteLocal);
            res.end(JSON.stringify({ value }));
          } catch (e) {
            if (!(e instanceof ToolError)) throw e;
            res.end(JSON.stringify({ error: e.code, message: e.message }));
          }
          return;
        }
        // Exact A1 0.5.0 pre-label worker handler: unknown methods throw -> HTTP 400.
        if (msg.method === 'create_task') {
          const out = await remoteService.run('create_task', msg.args);
          const { workspace_label: _omit, ...preLabel } = out;
          res.end(JSON.stringify({ value: preLabel }));
          return;
        }
        throw Error('unknown method in 0.5.0');
      } catch {
        res.writeHead(400).end();
      }
    }
  );
  await new Promise((r) => workerServer.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => workerServer.close(r)));

  const forward = workerForward(
    { host: '127.0.0.1', port: workerServer.address().port, servername: 'worker.a1.internal', target: 'beta' },
    gwDir
  );
  const dispatch = gatewayDispatch({ stateDir: dir, local, worker: forward, workerTarget: 'beta' });
  const { tools } = surface('claude', dispatch);
  const run = async (name, args) => (await tools.find((x) => x.name === name).handler(args)).structuredContent;

  const init = await run('get_workspace_label_default', {});
  await run('set_workspace_label_default', { name: 'CrossHost', color: 'teal', request_id: 'mtls_set_001', expected_revision: init.revision });

  // Against A1 0.5.0 mTLS worker: succeeds with explicit unsupported label status.
  const args = { target: 'beta', project_id: PROJECT, model: 'claude/claude-opus-4', text: 'mtls task' };
  const oldRes = await run('create_task', { ...args, request_id: 'mtls_old_001' });
  assert.equal(oldRes.delivery_state, 'accepted_queued');
  assert.deepEqual(oldRes.workspace_label, { state: 'unsupported', reason: 'worker_unsupported_protocol' });
  assert.equal(writes().length, 0);

  // After upgrading worker to v1: same gateway applies the shared default automatically over mTLS.
  mode = 'v1';
  const newRes = await run('create_task', { ...args, request_id: 'mtls_new_001' });
  assert.equal(newRes.delivery_state, 'accepted_queued');
  assert.deepEqual(newRes.workspace_label, { state: 'applied', name: 'CrossHost', color: 'teal' });
  assert.equal(writes().length, 1);
  assert.equal(fake.sends.length, 2);
});


test('corrupt actor default still creates, sends and registers automatic thread watch', async (t) => {
  const { dir, create, fake, service } = await setup(t, { actor: 'dots' });
  const path = join(dir, 'dots', 'workspace-label-default.json');
  mkdirSync(join(dir, 'dots'), { recursive: true });
  writeFileSync(path, '{');
  const result = await create('corrupt_watch_1');
  assert.equal(result.workspace_label.reason, 'default_unavailable');
  assert.equal(result.delivery_state, 'accepted_queued');
  assert.equal(fake.sends.length, 1);
  assert.equal(service.threadWatch.state.read().threadWatches[result.agent_id].active, true);
});
