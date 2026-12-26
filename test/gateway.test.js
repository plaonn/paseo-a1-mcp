import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { oauth, digest } from '../src/gateway/oauth.js';
import { surface, gateway } from '../src/gateway/server.js';
import { ports, targetService, configureTargets } from '../src/gateway/target.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { agentSnapshot, assistantMsg, FakeDaemon, userMsg } from './fake-daemon.mjs';

configureTargets({ alpha: 6767, beta: 46767, gamma: 26767 });

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'paseo-gateway-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const origin = 'https://mcp.example.com';

for (const [actor, redirect_uri] of [
  ['dots', 'https://chatgpt.com/connector_platform_oauth_redirect'],
  ['claude', 'https://claude.ai/api/mcp/auth_callback'],
]) {
  test(actor + ' OAuth: consent, callback, PKCE, bearer, refresh grace window and MCP isolation', async (t) => {
    const dir = temp(t);
    const clock = { t: Date.parse('2026-12-17T00:00:00Z') };
    const server = gateway(
      oauth(origin, digest('fixture'), join(dir, 'tokens'), { now: () => clock.t, refreshGraceMs: 60_000 }),
      async (m) => ({ actor: m.actor })
    );
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    t.after(() => server.close());
    const call = (path, opts = {}) =>
      fetch('http://127.0.0.1:' + server.address().port + path, { redirect: 'manual', ...opts });
    const form = (path, p, headers) => call(path, { method: 'POST', headers, body: new URLSearchParams(p) });

    assert.equal((await call('/mcp')).status, 401);
    const reg = (uri) =>
      call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [uri] }) });
    for (const bad of ['http://evil.example/cb', 'http://localhost/cb', 'cursor://cb', 'https://*.example/cb'])
      assert.equal((await reg(bad)).status, 400);
    const { client_id } = await (await reg(redirect_uri)).json();
    const code_verifier = 'a'.repeat(44);
    const auth = () =>
      call(
        '/authorize?' +
          new URLSearchParams({
            response_type: 'code',
            client_id,
            redirect_uri,
            code_challenge: digest(code_verifier),
            code_challenge_method: 'S256',
            state: 'ok',
          })
      );
    const attempt = async (password) => {
      const response = await auth();
      assert.equal(response.headers.get('referrer-policy'), 'strict-origin');
      const cookie = response.headers.get('set-cookie').split(';')[0];
      const ticket = cookie.split('=')[1];
      assert.equal((await form('/approve', { ticket, password }, { origin })).status, 400);
      for (const badOrigin of ['null', 'https://other.example']) {
        const bad = await form('/approve', { ticket, password }, { origin: badOrigin, cookie });
        assert.equal(bad.status, 400);
        assert.match(await bad.text(), /browser/);
      }
      const expired = await form('/approve', { ticket: 'missing', password }, { origin, cookie });
      assert.match(await expired.text(), /expired/);
      return form('/approve', { ticket, password }, { origin, cookie });
    };
    assert.equal((await attempt('wrong')).status, 403);
    const response = await attempt('fixture');
    const loc = new URL(response.headers.get('location'));
    assert.equal(loc.origin + loc.pathname, redirect_uri);
    const p = {
      grant_type: 'authorization_code',
      code: loc.searchParams.get('code'),
      client_id,
      redirect_uri,
      code_verifier,
    };
    assert.equal((await form('/token', { ...p, code_verifier: 'b'.repeat(44) })).status, 400);
    const tokens = await (await form('/token', p)).json();
    assert.equal((await form('/token', p)).status, 400);

    const rpc = async (method, params = {}) =>
      (
        await call('/mcp', {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            accept: 'application/json, text/event-stream',
            authorization: 'Bearer ' + tokens.access_token,
          },
          body: JSON.stringify({ method, params, id: 1, jsonrpc: '2.0' }),
        })
      ).json();
    const listedEvents = (await rpc('events/list')).result.events;
    assert.equal(listedEvents.length, actor === 'dots' ? 12 : 0);
    if (actor === 'dots') {
      const turnFinished = listedEvents.find((e) => e.name === 'paseo.turn_finished.alpha');
      assert.deepEqual(Object.keys(turnFinished.payloadSchema.properties).sort(), ['agentId', 'requestId', 'status']);
      const threadEvt = listedEvents.find((e) => e.name === 'paseo.thread_event.alpha');
      assert.ok(threadEvt, 'paseo.thread_event.alpha');
      assert.deepEqual(Object.keys(threadEvt.payloadSchema.properties).sort(), ['agentId', 'category', 'status', 'turnId']);
    }
    const listedTools = (await rpc('tools/list')).result.tools;
    assert.equal(listedTools.length, actor === 'dots' ? 34 : 30);
    assert.equal(Boolean(listedTools.find((x) => x.name === 'watch_thread')), actor === 'dots');
    assert.equal(Boolean(listedTools.find((x) => x.name === 'unwatch_thread')), actor === 'dots');
    const listProfilesDef = listedTools.find((x) => x.name === 'list_profiles');
    assert.ok(listProfilesDef, 'list_profiles');
    assert.equal(listProfilesDef.annotations.readOnlyHint, true, 'list_profiles must be read-only');
    const getTurnDef = listedTools.find((x) => x.name === 'get_turn');
    assert.ok(getTurnDef, 'get_turn');
    assert.equal(getTurnDef.annotations.readOnlyHint, true, 'get_turn must be read-only');
    const createTaskDef = listedTools.find((x) => x.name === 'create_task');
    assert.equal(createTaskDef.inputSchema.properties.background.type, 'boolean');
    assert.match(createTaskDef.inputSchema.properties.background.description, /foreground \(FG\)/);
    assert.match(createTaskDef.inputSchema.properties.background.description, /background \(BG\)/);
    // Write tools carry readOnlyHint: false so clients prompt unless always-allowed
    const expectedWriteTools = [
      'set_workspace_label_default', 'create_task', 'send_followup', 'cancel_agent', 'archive_agent', 'kill_agent', 'respond_to_permission',
      'create_terminal', 'send_terminal_keys', 'kill_terminal', 'start_workspace_script', 'stop_workspace_script',
      ...(actor === 'dots' ? ['watch_thread', 'unwatch_thread'] : []),
    ];
    for (const writeTool of expectedWriteTools) {
      const def = listedTools.find((x) => x.name === writeTool);
      assert.ok(def, writeTool);
      assert.equal(def.annotations.readOnlyHint, false, writeTool);
    }
    const out = await rpc('tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } });
    assert.equal(out.result.structuredContent.actor, actor);

    // Large MCP request body (>64KB, >8000 chars) succeeds
    const largePrompt = 'A'.repeat(90_000);
    const largeOut = await rpc('tools/call', {
      name: 'send_followup',
      arguments: { target: 'alpha', agent_id: 'agent-aaaa-000000001', request_id: 'req-large001', text: largePrompt },
    });
    assert.equal(largeOut.result.isError, undefined);
    assert.equal(largeOut.result.structuredContent.actor, actor);

    // Refresh token rotation grace period: retry within 60s succeeds, after 60s fails
    const refresh = { client_id, grant_type: 'refresh_token', refresh_token: tokens.refresh_token };
    const r1 = await form('/token', refresh);
    assert.equal(r1.status, 200);
    const t2 = await r1.json();
    clock.t += 30_000;
    const r2 = await form('/token', refresh);
    assert.equal(r2.status, 200, 'retry within grace period recovers from lost response');
    clock.t += 31_000; // total 61s since first rotation; grace never extends
    assert.equal((await form('/token', refresh)).status, 400, 'old refresh token expires after grace window');
    // The newly issued refresh token still works
    assert.equal((await form('/token', { client_id, grant_type: 'refresh_token', refresh_token: t2.refresh_token })).status, 200);
  });
}

for (const name of Object.keys(ports)) {
  test(name + ' task creation (new project + existing workspace), followup, restart and unknown outcome', async (t) => {
    const dir = temp(t);
    const project_id = 'prj_12345678',
      other_project_id = 'prj_other999',
      workspaceId = 'wks_1234567812345678',
      existingWsId = 'wks_existing00000001';
    const requests = [],
      wsAgentCreates = [],
      sends = [];
    let serverId = 'right';
    const agents = new Map();
    const client = {
      hosts: { list: async () => ({ self: { serverId } }) },
      providers: {
        listAvailable: async () => ({ providers: [{ available: true, provider: 'codex' }] }),
        listModels: async () => ({ models: [{ id: 'test' }] }),
      },
      projects: {
        list: async () => ({
          projects: [
            { projectId: project_id, projectDisplayName: 'Main', projectRootPath: '/repo', projectKind: 'git' },
            { projectId: other_project_id, projectDisplayName: 'New Repo', projectRootPath: '/other', projectKind: 'git' },
          ],
        }),
      },
      workspaces: {
        list: async () => ({
          entries: [
            { id: existingWsId, projectId: project_id, name: 'existing', workspaceDirectory: '/repo/wt', status: 'ready', background: false, archivedAt: null },
          ],
          pageInfo: { hasMore: false },
        }),
        ref: (id) => ({
          refresh: async () => ({ id, projectId: project_id, workspaceDirectory: '/repo/wt' }),
          agents: {
            create: async (input) => {
              wsAgentCreates.push({ workspaceId: id, input });
              agents.set(input.agentId, { id: input.agentId, workspaceId: id, status: 'idle', pendingApprovals: 0, pendingPermissions: [] });
              return { id: input.agentId };
            },
          },
        }),
        create: async (input) => {
          requests.push(input);
          assert.equal(input.agent.cwd, '/repo');
          if (input.title === 'timeout') throw Error();
          agents.set(input.agent.agentId, { id: input.agent.agentId, workspaceId, status: 'idle', pendingApprovals: 0, pendingPermissions: [] });
          return { id: workspaceId };
        },
      },
    };
    const daemon = {
      config: loadConfig({}),
      ensure: async () => client,
      getAgent: async (id) => agents.get(id) ?? { id, workspaceId, status: 'idle', pendingApprovals: 0, pendingPermissions: [] },
      observeTurns: async () => ({ client, release: async () => {} }),
      sendQueued: async (...args) => sends.push(args),
    };
    // Legacy `projects` key in targets.json is ignored (no project allowlist)
    const setup = () =>
      targetService({ name, server: 'right', projects: [project_id], dir, actor: 'dots' }, daemon);
    let service = setup();
    const run = (m, a) =>
      surface('dots', (msg) => service.run(msg.method, msg.args))
        .tools.find((x) => x.name === m)
        .handler({ target: name, ...a })
        .then((r) => r.structuredContent);

    // All projects on daemon are returned (no allowlist!)
    const projs = await run('list_projects', {});
    assert.deepEqual(projs.projects.map((p) => p.id), [project_id, other_project_id]);

    // list_workspaces returns existing workspaces
    const wss = await run('list_workspaces', {});
    assert.equal(wss.workspaces[0].id, existingWsId);

    const a = { request_id: 'request001', project_id, model: 'codex/test', text: 'hello', title: 'start' };
    assert.equal((await run('create_task', { ...a, env: {} })).error.code, 'invalid_argument');
    assert.equal((await run('create_task', { ...a, workspace_id: existingWsId })).error.code, 'invalid_argument');
    serverId = 'wrong';
    assert.equal((await run('create_task', a)).error.code, 'wrong_daemon');
    serverId = 'right';

    const [r, s] = await Promise.all([run('create_task', a), run('create_task', a)]);
    assert.equal(r.agent_id, s.agent_id);
    assert.equal(sends.length, 1);
    assert.equal(requests.length, 1);
    assert.equal(requests[0].background, false, 'omitted background defaults to FG on new root workspace');

    // Explicit background: true creates a BG root workspace
    const bgRoot = await run('create_task', {
      ...a,
      request_id: 'request_bg01',
      background: true,
    });
    assert.equal(bgRoot.state, 'accepted_queued');
    assert.equal(requests.length, 2);
    assert.equal(requests[1].background, true);

    // Create task directly in an existing workspace!
    const inExisting = await run('create_task', {
      request_id: 'request_ws01',
      workspace_id: existingWsId,
      model: 'codex/test',
      text: 'reuse existing workspace',
      title: 'A'.repeat(150), // >100 char title allowed!
    });
    assert.equal(inExisting.workspace_id, existingWsId);
    assert.equal(inExisting.state, 'accepted_queued');
    assert.equal(wsAgentCreates.length, 1);
    assert.equal(Object.hasOwn(wsAgentCreates[0].input, 'background'), false, 'omitted background must not alter existing workspace visibility');

    service = setup();
    assert.equal((await run('create_task', a)).state, 'accepted_queued');
    assert.equal((await run('create_task', { ...a, text: 'changed' })).error.code, 'request_id_conflict');
    const f = { agent_id: r.agent_id, request_id: 'request002', text: 'follow up' };
    await run('send_followup', f);
    await run('send_followup', f);
    assert.equal(sends.length, 4);
    const lost = { ...a, request_id: 'request003', title: 'timeout' };
    assert.equal((await run('create_task', lost)).state, 'unknown');
    assert.equal((await run('create_task', lost)).state, 'unknown');
    assert.equal(requests.length, 3);
  });
}

test('remote control tools end-to-end against FakeDaemon: cancel, archive, kill, permissions, terminals, scripts', async (t) => {
  const dir = temp(t);
  const fake = await new FakeDaemon().start();
  const wsId = 'wks_1234567812345678';
  const ag1 = 'agent-ctrl-000000001';
  const ag2 = 'agent-ctrl-000000002';
  fake.workspaces = [
    {
      id: wsId, projectId: 'prj_12345678', projectDisplayName: 'Main', projectRootPath: '/repo',
      projectKind: 'git', workspaceKind: 'worktree', name: 'main-ws', workspaceDirectory: '/repo',
      status: 'running', activityAt: '2026-01-01T00:00:00Z', background: false,
      createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z',
    },
  ];
  fake.agents = [
    agentSnapshot(ag1, wsId, 'running', {
      activeTurn: { turnId: 'turn-1', startedAt: null },
      pendingPermissions: [
        { id: 'perm_cmd_1', provider: 'claude', name: 'Bash', kind: 'tool', title: 'Run tests', input: { command: 'npm test' } },
        { id: 'q_1', provider: 'claude', name: 'AskUserQuestion', kind: 'question', title: 'Pick one', input: { questions: [{ question: 'Deploy?' }] } },
      ],
    }),
    agentSnapshot(ag2, wsId, 'idle'),
  ];
  fake.timelines[ag1] = [userMsg('run tests', 'm1'), assistantMsg('working...', 'm2')];
  fake.scripts[wsId] = [
    { scriptName: 'dev', type: 'service', hostname: 'dev.local', port: 3000, lifecycle: 'stopped', health: 'unhealthy' },
  ];

  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '3000' }));
  t.after(async () => {
    await daemon.close();
    await fake.stop();
  });

  // Patch hosts.list on the real connected client so verified() passes against FakeDaemon
  const realEnsure = daemon.ensure.bind(daemon);
  daemon.ensure = async () => {
    const c = await realEnsure();
    if (!c._hostsPatched) {
      c.hosts = { list: async () => ({ self: { serverId: 'fake-daemon' } }) };
      c._hostsPatched = true;
    }
    return c;
  };

  const service = targetService({ name: 'alpha', server: 'fake-daemon', dir, actor: 'claude' }, daemon);
  const run = (m, a = {}) =>
    surface('claude', (msg) => service.run(msg.method, msg.args))
      .tools.find((x) => x.name === m)
      .handler({ target: 'alpha', ...a })
      .then((r) => r.structuredContent);

  // 1. list_threads without project_id lists all agents on daemon
  const threads = await run('list_threads');
  assert.deepEqual(threads.threads.map((x) => x.id).sort(), [ag1, ag2]);

  // 2. list_pending_permissions & read_thread expose full permission/question details
  const perms = await run('list_pending_permissions');
  assert.equal(perms.permissions.length, 2);
  assert.equal(perms.permissions[0].request.id, 'perm_cmd_1');
  assert.deepEqual(perms.permissions[0].request.input, { command: 'npm test' });

  const read = await run('read_thread', { agent_id: ag1 });
  assert.equal(read.pending_permissions.length, 2);
  assert.deepEqual(read.messages.map((m) => m.text), ['run tests', 'working...']);

  // 3. respond_to_permission (allow tool + answer question)
  const allowRes = await run('respond_to_permission', {
    agent_id: ag1,
    request_id: 'perm_cmd_1',
    response: { behavior: 'allow' },
  });
  assert.equal(allowRes.resolved, true);
  assert.equal(allowRes.resolution.behavior, 'allow');

  const qRes = await run('respond_to_permission', {
    agent_id: ag1,
    request_id: 'q_1',
    response: { behavior: 'allow', updatedInput: { answers: { 'Deploy?': 'Yes' } } },
  });
  assert.equal(qRes.resolved, true);
  assert.equal((await run('list_pending_permissions', { agent_id: ag1 })).permissions.length, 0);

  // 4. cancel_agent, archive_agent, kill_agent
  const canceled = await run('cancel_agent', { agent_id: ag1 });
  assert.equal(canceled.canceled, true);
  assert.equal(fake.agents.find((x) => x.id === ag1).status, 'idle');

  const archived = await run('archive_agent', { agent_id: ag1 });
  assert.equal(archived.archived, true);
  assert.ok(archived.archived_at);
  // Archived agent is still readable!
  assert.equal((await run('read_thread', { agent_id: ag1 })).thread.archived_at, archived.archived_at);

  const killed = await run('kill_agent', { agent_id: ag2 });
  assert.equal(killed.killed, true);
  assert.equal(fake.agents.some((x) => x.id === ag2), false);

  // 5. Terminals: create (cwd + workspace_id), list, send_terminal_keys (tokens + literal), capture, kill
  const createdTerm = await run('create_terminal', { cwd: '/repo', name: 'build' });
  const tid = createdTerm.terminal.id;
  assert.equal(createdTerm.terminal.cwd, '/repo');

  const wsTerm = await run('create_terminal', { workspace_id: wsId, name: 'ws-shell' });
  assert.equal(wsTerm.terminal.workspaceId, wsId);
  assert.equal(wsTerm.terminal.cwd, '/repo');

  const listedTerms = await run('list_terminals', { cwd: '/repo' });
  assert.equal(listedTerms.terminals.length, 2);
  assert.equal((await run('list_terminals', { workspace_id: wsId })).terminals.length, 1);

  const sent1 = await run('send_terminal_keys', { terminal_id: tid, keys: ['echo hi', 'Enter'] });
  assert.ok(sent1.bytes_sent > 0);
  const sent2 = await run('send_terminal_keys', { terminal_id: tid, keys: 'Enter', literal: true });
  assert.equal(sent2.bytes_sent, 5);
  const sent3 = await run('send_terminal_keys', { terminal_id: tid, keys: 'C-c' });
  assert.equal(sent3.bytes_sent, 1);

  const cap = await run('capture_terminal', { terminal_id: tid, scrollback: true });
  assert.deepEqual(fake.terminals[0].inputs, ['echo hi\r', 'Enter', '\x03']);
  assert.ok(cap.lines.some((l) => l.includes('echo hi')));
  assert.equal(cap.total_lines, 4);

  const killedTerm = await run('kill_terminal', { terminal_id: tid });
  assert.equal(killedTerm.killed, true);
  await run('kill_terminal', { terminal_id: wsTerm.terminal.id });
  assert.equal((await run('list_terminals')).terminals.length, 0);

  // 6. Workspace scripts: list, start, stop, unknown script error
  const scList = await run('list_workspace_scripts', { workspace_id: wsId });
  assert.equal(scList.scripts.length, 1);
  assert.equal(scList.scripts[0].scriptName, 'dev');

  const scStart = await run('start_workspace_script', { workspace_id: wsId, script_name: 'dev' });
  assert.equal(scStart.script.lifecycle, 'running');

  const scStop = await run('stop_workspace_script', { workspace_id: wsId, script_name: 'dev' });
  assert.equal(scStop.script.lifecycle, 'stopped');

  const scMissing = await run('start_workspace_script', { workspace_id: wsId, script_name: 'nope' });
  assert.equal(scMissing.error.code, 'not_found');
});

test('known non-duration limits keep exact percentages without exposing raw details', async () => {
  const { normalizeUsageSnapshot } = await import('../src/usage/normalize.js');
  const raw = {
    fetchedAt: new Date().toISOString(),
    providers: [
      {
        providerId: 'codex',
        status: 'available',
        windows: [{ id: 'individual_limit', summary: 'private', remainingPct: 47 }],
      },
    ],
  };
  assert.equal(normalizeUsageSnapshot(raw, { maxAgeMs: 900000 }).status, 'degraded');
  assert.deepEqual(normalizeUsageSnapshot(raw, { maxAgeMs: 900000, named: true }).pools[0].windows, [
    { limit_id: 'individual_limit', window_seconds: null, remaining_pct: 47, resets_at: null },
  ]);
  raw.providers[0].windows[0].id = 'private';
  assert.equal(normalizeUsageSnapshot(raw, { maxAgeMs: 900000, named: true }).pools[0].status, 'invalid');
});

test('pinned SDK sends exactly one valid workspace request with the selected agent id', async (t) => {
  const { WorkspaceCreateRequestSchema } = await import('@getpaseo/protocol/messages');
  const fake = new FakeDaemon();
  fake.features.creationLifecycle = true;
  await fake.start();
  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url }));
  t.after(async () => {
    await daemon.close();
    await fake.stop();
  });
  const c = await daemon.ensure();
  const projectId = 'prj_12345678';
  const stub = {
    ...c,
    hosts: { list: async () => ({ self: { serverId: 'test' } }) },
    projects: {
      list: async () => ({ projects: [{ projectId, projectRootPath: '/repo', projectKind: 'git' }] }),
    },
    providers: {
      listAvailable: async () => ({ providers: [{ available: true, provider: 'codex' }] }),
      listModels: async () => ({ models: [{ id: 'test' }] }),
    },
  };
  daemon.ensure = async () => stub;
  const service = targetService({ name: 'alpha', server: 'test', dir: temp(t), actor: 'dots' }, daemon);
  const result = service.run('create_task', {
    request_id: 'request003',
    project_id: projectId,
    model: 'codex/test',
    text: 'hello',
    title: 'start',
  });
  for (let i = 0; i < 100 && !fake.frames.length; i++) await new Promise((r) => setTimeout(r, 10));
  const req = fake.frames.find((f) => f.type === 'workspace.create.request');
  assert.ok(req, JSON.stringify(fake.frames.map((f) => f.type)));
  const parsed = WorkspaceCreateRequestSchema.parse(req);
  assert.equal(parsed.agent.config.cwd, '/repo');
  assert.equal(parsed.agent.config.model, 'test');
  assert.equal(parsed.background, false);
  assert.equal(fake.sends.length, 0);
  await daemon.close();
  const r = await result;
  assert.equal(r.agent_id, parsed.agent.agentId);
  assert.equal(r.state, 'unknown');
});
