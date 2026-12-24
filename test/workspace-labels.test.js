import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, mkdirSync, rmdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { surface } from '../src/gateway/server.js';
import { targetService, configureTargets } from '../src/gateway/target.js';
import { loadSettings } from '../src/gateway/settings.js';
import { DEFAULT_LABELS, LabelDefaults } from '../src/gateway/labels.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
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
  const { tools } = surface(actor, (m) => service.run(m.method, m.args));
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


test('actor default tools persist per target, enforce revision and request identity, and affect only later workspaces', async (t) => {
  const { fake, run, create, dir } = await setup(t);
  const old = await create('label_before_001');
  const initial = await run('get_workspace_label_default', {});
  assert.deepEqual(initial.value, DEFAULT_LABELS.claude);
  assert.equal(initial.scope, 'actor_target');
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
  const persisted = new LabelDefaults(join(dir, 'claude', 'alpha', 'workspace-label-default.json'), DEFAULT_LABELS.claude);
  assert.deepEqual(persisted.get(), { value: changed.value, revision: changed.revision });
  const otherActor = new LabelDefaults(join(dir, 'dots', 'alpha', 'workspace-label-default.json'), DEFAULT_LABELS.dots);
  const otherTarget = new LabelDefaults(join(dir, 'claude', 'beta', 'workspace-label-default.json'), DEFAULT_LABELS.claude);
  assert.deepEqual(otherActor.get().value, DEFAULT_LABELS.dots);
  assert.deepEqual(otherTarget.get().value, DEFAULT_LABELS.claude);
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
  const { tools } = surface('claude', m => restarted.run(m.method, m.args));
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
  const state = join(dir, 'claude', 'alpha', 'workspace-label-default.json');
  mkdirSync(join(dir, 'claude', 'alpha'), { recursive: true });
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
