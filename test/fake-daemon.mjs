// Wire-level fake Paseo daemon for tests: a real WebSocket server that speaks the subset of the
// 0.21.1 protocol the bridge's SDK calls use. It records every inbound request so tests can assert
// exactly what crossed the wire. It is a FIXTURE: it never touches a real Paseo daemon.
import { WebSocketServer } from 'ws';

const CAPS = {
  supportsStreaming: true, supportsSessionPersistence: true, supportsDynamicModes: true, supportsMcpServers: true,
  supportsReasoningStream: true, supportsToolInvocations: true,
};

export function agentSnapshot(id, workspaceId, status, extra = {}) {
  return {
    id, provider: 'claude', cwd: '/Users/secret/proj', workspaceId, model: null,
    createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:00Z', lastUserMessageAt: null,
    status, capabilities: CAPS, currentModeId: null, availableModes: [], pendingPermissions: [], persistence: null,
    title: `thread ${id}`, labels: {}, archivedAt: null, ...extra,
  };
}

export const userMsg = (text, messageId) => ({ type: 'user_message', text, messageId });
export const assistantMsg = (text, messageId) => ({ type: 'assistant_message', text, messageId });

export class FakeDaemon {
  constructor() {
    this.port = 0;
    this.serverId = 'fake-daemon';
    this.agents = []; // agent snapshots
    this.workspaces = []; // workspace descriptors
    this.workspaceSubscriptions = new Map(); // subscriptionId -> socket
    this.workspaceQueries = new Map(); // subscriptionId -> filter.query
    this.stalled = new Set(); // message types that are never answered
    this.backgroundWork = {}; // agentId -> background work items
    this.projects = []; // project descriptors
    this.labelCatalog = []; // [{ name, color }]
    this.labelCatalogRace = null;
    this.labelMode = 'ok'; // ok | reject | error | hang
    this.omitWorkspaceMetadata = false;
    this.workspaceReuse = null; // descriptor id that workspace.create hands back instead of a new one
    this.agentProfiles = []; // AgentProfile[]
    this.daemonConfigExtra = {}; // extra config fields to test least-privilege stripping
    this.availableProviders = []; // [{ provider, available }]
    this.providerModels = {}; // provider -> AgentModelDefinition[]
    this.providerModes = {}; // provider -> AgentMode[]
    this.providerControls = {}; // provider or "provider/model" -> AgentOptionControl[]
    this.handleCreates = false; // opt-in so legacy timeout tests keep default hang behavior
    this.nextWsSeq = 1;
    this.terminals = []; // { id, workspaceId, cwd, name, lines, inputs }
    this.scripts = {}; // workspaceId -> [{ scriptName, type, hostname, port, status, health, ... }]
    this.timelines = {}; // agentId -> item[]
    this.queues = {}; // agentId -> [{id,text,state}]
    this.frames = []; // every inbound session message, in order
    this.sendMode = 'ok'; // ok | reject | hang | drop | swallow
    this.epoch = 'epoch-1';
    this.sockets = new Set();
    this.features = {
      agentMessageQueue: true, nonAgentMessageQueue: true, agentActiveTurnBehaviors: true,
      backgroundWorkspaces: true, backgroundAgents: true, selectiveAgentTimeline: true,
      ownedSubscriptions: true, providerUsageList: true, workspaceTerminals: true,
    };
    this.failReads = false;
    this.usage = { fetchedAt: '2026-12-15T04:30:00.000Z', providers: [] };
    this.usageMode = 'ok';
    this.usageDelayMs = 0;
    this.usageGate = null;
    this.turnIds = {};
    this.watchers = new Map();
    this.password = undefined;
    this.hellos = [];
    this.nextTermSeq = 1;
  }

  get sends() { return this.frames.filter((f) => f.type === 'send_agent_message_request'); }
  get url() { return `ws://127.0.0.1:${this.port}/ws`; }

  async start() {
    this.wss = new WebSocketServer({ port: this.port, host: '127.0.0.1', path: '/ws' });
    await new Promise((r, j) => { this.wss.once('listening', r); this.wss.once('error', j); });
    this.port = this.wss.address().port;
    this.wss.on('connection', (ws) => {
      this.sockets.add(ws);
      ws.on('close', () => {
        this.sockets.delete(ws);
        for (const [id, owner] of this.workspaceSubscriptions) if (owner === ws) this.workspaceSubscriptions.delete(id);
      });
      ws.on('message', (d) => this.#onFrame(ws, JSON.parse(String(d))));
    });
    return this;
  }

  async stop() {
    for (const ws of this.sockets) ws.terminate();
    await new Promise((r) => this.wss.close(r));
  }

  dropConnections() { for (const ws of this.sockets) ws.terminate(); }

  /** What the daemon sends subscribers when a descriptor changes or is removed. */
  pushWorkspace(id) {
    const workspace = this.workspaces.find((w) => w.id === id);
    for (const [subscriptionId, ws] of this.workspaceSubscriptions) {
      const query = this.workspaceQueries.get(subscriptionId);
      if (ws.readyState !== 1 || (query && !id.includes(query))) continue;
      this.#send(ws, { type: 'workspace_update', payload: workspace ? { kind: 'upsert', workspace, subscriptionId } : { kind: 'remove', id, subscriptionId } });
    }
  }

  stream(agentId, event) {
    let n = 0;
    for (const [ws, subs] of this.watchers) {
      for (const [subscriptionId, ids] of subs) {
        if (!ids.has(agentId) || ws.readyState !== 1) continue;
        this.#send(ws, { type: 'agent_stream', payload: { agentId, subscriptionId, event: { provider: 'claude', ...event }, timestamp: '2026-01-01T00:00:00Z' } });
        n++;
      }
    }
    return n;
  }

  deliver(agentId, messageId) {
    const q = this.queues[agentId] ?? [];
    const i = q.findIndex((m) => m.id === messageId);
    if (i < 0) throw new Error('not queued');
    const [m] = q.splice(i, 1);
    (this.timelines[agentId] ??= []).push(userMsg(m.text, m.id));
  }

  #send(ws, message) { ws.send(JSON.stringify({ type: 'session', message })); }

  #onFrame(ws, f) {
    if (f.type === 'hello') {
      this.hellos.push(f.auth ?? null);
      if (this.password !== undefined && f.auth?.password !== this.password) return ws.terminate();
      return this.#send(ws, { type: 'status', payload: { status: 'server_info', serverId: this.serverId, features: this.features } });
    }
    const m = f.message;
    if (!m) return;
    this.frames.push(m);
    if (this.stalled.has(m.type)) return;
    const rid = m.requestId;
    const reply = (type, payload) => this.#send(ws, { type, payload: { requestId: rid, ...payload } });
    switch (m.type) {
      case 'hosts.list.request': {
        return reply('hosts.list.response', {
          directory: { self: { serverId: this.serverId, label: this.serverId }, hosts: [] },
        });
      }
      case 'get_daemon_config_request': {
        if (this.failReads) return this.#send(ws, { type: 'rpc_error', payload: { requestId: rid, code: 'internal_error', message: 'config read failure' } });
        return reply('get_daemon_config_response', {
          config: {
            mcp: { enabled: true, injectIntoAgents: false },
            providers: {},
            metadataGeneration: { providers: [] },
            autoArchiveAfterMerge: false,
            enableTerminalAgentHooks: false,
            appendSystemPrompt: '',
            browserTools: { enabled: false },
            agentProfiles: this.agentProfiles,
            ...this.daemonConfigExtra,
          },
        });
      }
      case 'list_available_providers_request': {
        return reply('list_available_providers_response', {
          providers: this.availableProviders,
          error: null,
          fetchedAt: '2026-12-18T00:00:00.000Z',
        });
      }
      case 'list_provider_models_request': {
        return reply('list_provider_models_response', {
          provider: m.provider,
          models: this.providerModels[m.provider] ?? [],
          error: null,
          fetchedAt: '2026-12-18T00:00:00.000Z',
        });
      }
      case 'list_provider_modes_request': {
        return reply('list_provider_modes_response', {
          provider: m.provider,
          modes: this.providerModes[m.provider] ?? [],
          error: null,
          fetchedAt: '2026-12-18T00:00:00.000Z',
        });
      }
      case 'provider.controls.list.request': {
        const key = `${m.draftConfig?.provider}/${m.draftConfig?.model}`;
        const controls = this.providerControls[key] ?? this.providerControls[m.draftConfig?.provider] ?? [];
        return reply('provider.controls.list.response', {
          provider: m.draftConfig?.provider,
          controls,
          options: m.draftConfig?.providerOptions ?? {},
          error: null,
          fetchedAt: '2026-12-18T00:00:00.000Z',
        });
      }
      case 'project.list.request': {
        return reply('project.list.response', {
          projects: this.projects,
        });
      }
      case 'workspace.create.request': {
        if (!this.handleCreates) return undefined;
        const proj = this.projects.find((p) => p.projectId === m.source?.projectId);
        const wsId = m.workspaceId ?? `wks_fake${String(this.nextWsSeq++).padStart(12, '0')}`;
        const wsDir = m.source?.kind === 'directory' ? m.source.path : `${m.source?.cwd ?? '/repo'}/.wt/${wsId}`;
        const wsDesc = {
          id: wsId,
          ...(m.metadata && !this.omitWorkspaceMetadata ? { metadata: m.metadata } : {}),
          projectId: m.source?.projectId ?? 'prj_default001',
          projectDisplayName: proj?.projectDisplayName ?? 'Project',
          projectRootPath: proj?.projectRootPath ?? m.source?.cwd ?? '/repo',
          projectKind: proj?.projectKind ?? 'git',
          workspaceKind: m.source?.kind === 'directory' ? 'directory' : 'worktree',
          name: m.title ?? wsId,
          workspaceDirectory: wsDir,
          status: 'running',
          activityAt: '2026-12-18T00:00:00.000Z',
          background: Boolean(m.background),
          createdAt: '2026-12-18T00:00:00.000Z',
          updatedAt: '2026-12-18T00:00:00.000Z',
        };
        const reused = this.workspaces.find((w) => w.id === this.workspaceReuse);
        if (!reused) this.workspaces.push(wsDesc);
        let ag = null;
        if (m.agent) {
          const cfg = m.agent.config ?? {};
          ag = agentSnapshot(m.agent.agentId, reused?.id ?? wsId, 'idle', {
            provider: cfg.provider,
            cwd: wsDir,
            model: cfg.model ?? null,
            currentModeId: cfg.modeId ?? null,
            thinkingOptionId: cfg.thinkingOptionId ?? null,
            effectiveThinkingOptionId: cfg.thinkingOptionId ?? null,
            ...(cfg.providerOptions ? { options: { ...cfg.providerOptions } } : {}),
            background: Boolean(m.background),
            title: cfg.title ?? m.title ?? `thread ${m.agent.agentId}`,
          });
          this.agents.push(ag);
        }
        return reply('workspace.create.response', {
          workspace: reused ?? wsDesc,
          ...(ag ? { agent: ag } : {}),
          setupTerminalId: null,
          error: null,
        });
      }
      case 'workspace.label.list.request': {
        return reply('workspace.label.list.response', {
          labels: this.labelCatalog,
          sync: { mode: 'snapshot', generation: 'g1', headSeq: 0, removals: [] },
        });
      }
      case 'workspace.label.assignment.set.request': {
        if (this.labelMode === 'hang') return undefined;
        if (this.labelMode === 'reject' || this.labelMode === 'error') {
          return this.#send(ws, { type: 'rpc_error', payload: { requestId: rid, code: this.labelMode === 'reject' ? 'workspace_not_found' : 'internal_error', error: 'label rejected by fixture', requestType: m.type } });
        }
        if (this.labelCatalogRace) this.labelCatalog.push(this.labelCatalogRace);
        const key = (n) => n.toLowerCase();
        let label = this.labelCatalog.find((l) => key(l.name) === key(m.label.name));
        if (!label) this.labelCatalog.push((label = { ...m.label }));
        const w = this.workspaces.find((x) => x.id === m.workspaceId);
        const set = new Set(w.labels ?? []);
        if (m.assigned) set.add(label.name);
        else set.delete(label.name);
        w.labels = [...set];
        return reply('workspace.label.assignment.set.response', { label, workspaceLabels: w.labels });
      }
      case 'agent.create.request': {
        if (!this.handleCreates) return undefined;
        const cfg = m.config ?? {};
        const wsId = m.workspaceId ?? 'wks_default00000001';
        const ag = agentSnapshot(m.agentId, wsId, 'idle', {
          provider: cfg.provider,
          cwd: cfg.cwd ?? '/repo',
          model: cfg.model ?? null,
          currentModeId: cfg.modeId ?? null,
          thinkingOptionId: cfg.thinkingOptionId ?? null,
          effectiveThinkingOptionId: cfg.thinkingOptionId ?? null,
          ...(cfg.providerOptions ? { options: { ...cfg.providerOptions } } : {}),
          ...(typeof m.background === 'boolean' ? { background: m.background } : {}),
          title: cfg.title ?? `thread ${m.agentId}`,
        });
        this.agents.push(ag);
        return reply('agent.create.response', {
          agent: ag,
          error: null,
        });
      }
      case 'fetch_agent_request': {
        if (this.failReads) return reply('fetch_agent_response', { agent: null, error: 'daemon read failure' });
        const a = this.agents.find((x) => x.id === m.agentId) ?? null;
        return reply('fetch_agent_response', { agent: a, project: a ? this.#project() : null, error: null });
      }
      case 'fetch_agents_request': {
        if (this.failReads) return reply('fetch_agents_response', { entries: [], pageInfo: { nextCursor: null, prevCursor: null, hasMore: false }, subscriptionId: null });
        let list = this.agents.filter((a) => (m.filter?.includeArchived || m.filter?.archivedOnly ? true : !a.archivedAt));
        if (m.filter?.workspaceId) list = list.filter((a) => a.workspaceId === m.filter.workspaceId);
        const limit = m.page?.limit ?? 100;
        const start = m.page?.cursor ? Number(m.page.cursor) : 0;
        const slice = list.slice(start, start + limit);
        const hasMore = start + limit < list.length;
        return reply('fetch_agents_response', { entries: slice.map((a) => ({ agent: a, project: this.#project() })), pageInfo: { nextCursor: hasMore ? String(start + limit) : null, prevCursor: null, hasMore }, subscriptionId: null });
      }
      case 'fetch_workspaces_request': {
        let list = [...this.workspaces];
        if (m.filter?.projectId) list = list.filter((w) => w.projectId === m.filter.projectId);
        if (m.filter?.query) list = list.filter((w) => w.id.includes(m.filter.query));
        const limit = m.page?.limit ?? 200;
        const start = m.page?.cursor ? Number(m.page.cursor) : 0;
        const hasMore = start + limit < list.length;
        const subscriptionId = m.subscribe ? `ws-${rid}` : null;
        if (subscriptionId) {
          this.workspaceSubscriptions.set(subscriptionId, ws);
          this.workspaceQueries.set(subscriptionId, m.filter?.query);
        }
        return reply('fetch_workspaces_response', {
          entries: list.slice(start, start + limit),
          emptyProjects: [],
          pageInfo: { nextCursor: hasMore ? String(start + limit) : null, prevCursor: null, hasMore },
          subscriptionId,
        });
      }
      case 'agent.background_work.list.request':
        return reply('agent.background_work.list.response', { agentId: m.agentId, items: this.backgroundWork[m.agentId] ?? [], error: null });
      case 'fetch_agent_timeline_request': return this.#timeline(m, reply);
      case 'agent.timeline.set_subscription.request':
        if (!this.watchers.has(ws)) this.watchers.set(ws, new Map());
        this.watchers.get(ws).set(`tl-${rid}`, new Set(m.agentIds));
        return reply('agent.timeline.set_subscription.response', { agentIds: m.agentIds, subscriptionId: `tl-${rid}` });
      case 'subscription.release.request':
        this.watchers.get(ws)?.delete(m.subscriptionId);
        this.workspaceSubscriptions.delete(m.subscriptionId);
        return reply('subscription.release.response', { subscriptionId: m.subscriptionId });
      case 'agent.queue.sync.request': {
        if (this.failReads) return reply('agent.queue.sync.response', { error: 'daemon read failure' });
        const q = this.queues[m.args.agentId] ?? [];
        return this.#send(ws, { type: 'agent.queue.sync.response', payload: {
          requestId: rid,
          sync: { mode: 'snapshot', epoch: 'q1', headSeq: q.length },
          snapshot: { items: q.map((e, i) => ({ seq: i + 1, value: { id: e.id, seq: i + 1, enqueuedAt: '2026-01-01T00:00:00Z', text: e.text, sender: { kind: 'user' }, held: false, state: e.state ?? 'queued' } })), meta: { held: false } },
          error: null,
        } });
      }
      case 'provider.usage.list.request': {
        if (this.usageMode === 'hang') return undefined;
        if (this.usageMode === 'error' || this.failReads) {
          return this.#send(ws, { type: 'rpc_error', payload: { requestId: rid, code: 'internal_error', message: 'usage read failure' } });
        }
        const sendUsage = () => {
          if (ws.readyState === 1) reply('provider.usage.list.response', this.usage);
        };
        if (this.usageGate) {
          Promise.resolve(this.usageGate()).then(sendUsage, () => {});
          return undefined;
        }
        if (this.usageDelayMs > 0) {
          setTimeout(sendUsage, this.usageDelayMs);
          return undefined;
        }
        return sendUsage();
      }
      case 'send_agent_message_request': {
        const ok = () => reply('send_agent_message_response', { agentId: m.agentId, accepted: true, deliveryStatus: 'queued', messageId: m.messageId, activeTurnBehavior: m.activeTurnBehavior, error: null });
        const enqueue = () => (this.queues[m.agentId] ??= []).push({ id: m.messageId, text: m.text, state: 'queued' });
        switch (this.sendMode) {
          case 'reject': return reply('send_agent_message_response', { agentId: m.agentId, accepted: false, error: 'rejected by fixture' });
          case 'hang': return enqueue();
          case 'swallow': return undefined;
          case 'drop': enqueue(); return ws.terminate();
          default: enqueue(); return ok();
        }
      }
      case 'cancel_agent_request': {
        const a = this.agents.find((x) => x.id === m.agentId);
        if (!a) return reply('cancel_agent_response', { agentId: m.agentId, agent: null, error: 'Agent not found' });
        a.status = 'idle';
        a.activeTurn = null;
        return reply('cancel_agent_response', { agentId: m.agentId, agent: a, error: null });
      }
      case 'archive_agent_request': {
        const a = this.agents.find((x) => x.id === m.agentId);
        const archivedAt = '2026-12-17T00:00:00.000Z';
        if (a) { a.archivedAt = archivedAt; a.status = 'idle'; }
        return reply('agent_archived', { agentId: m.agentId, archivedAt });
      }
      case 'delete_agent_request': {
        this.agents = this.agents.filter((x) => x.id !== m.agentId);
        return reply('agent_deleted', { agentId: m.agentId });
      }
      case 'agent_permission_response': {
        const a = this.agents.find((x) => x.id === m.agentId);
        if (a) a.pendingPermissions = (a.pendingPermissions ?? []).filter((p) => p.id !== m.requestId);
        return this.#send(ws, {
          type: 'agent_permission_resolved',
          payload: { agentId: m.agentId, requestId: m.requestId, resolution: m.response },
        });
      }
      case 'list_terminals_request': {
        let list = [...this.terminals];
        if (m.workspaceId) list = list.filter((t) => t.workspaceId === m.workspaceId);
        else if (m.cwd) list = list.filter((t) => t.cwd === m.cwd);
        return reply('list_terminals_response', {
          cwd: m.cwd,
          terminals: list.map(({ id, workspaceId, cwd, name }) => ({ id, workspaceId, cwd, name })),
        });
      }
      case 'create_terminal_request': {
        const term = {
          id: `term_${String(this.nextTermSeq++).padStart(4, '0')}`,
          workspaceId: m.workspaceId ?? 'wks_default00000001',
          cwd: m.cwd,
          name: m.name ?? 'shell',
          lines: ['$ ready'],
          inputs: [],
        };
        this.terminals.push(term);
        return reply('create_terminal_response', {
          terminal: { id: term.id, workspaceId: term.workspaceId, cwd: term.cwd, name: term.name },
          error: null,
        });
      }
      case 'terminal_input': {
        const term = this.terminals.find((t) => t.id === m.terminalId);
        if (term && m.message?.type === 'input') {
          term.inputs.push(m.message.data);
          term.lines.push(`> ${m.message.data}`);
        }
        return undefined;
      }
      case 'capture_terminal_request': {
        const term = this.terminals.find((t) => t.id === m.terminalId);
        const lines = term ? term.lines.slice(m.start ?? 0, m.end) : [];
        return reply('capture_terminal_response', {
          terminalId: m.terminalId,
          lines,
          totalLines: term ? term.lines.length : 0,
        });
      }
      case 'kill_terminal_request': {
        const before = this.terminals.length;
        this.terminals = this.terminals.filter((t) => t.id !== m.terminalId);
        return reply('kill_terminal_response', { terminalId: m.terminalId, success: this.terminals.length < before });
      }
      case 'workspace.script.list.request': {
        return reply('workspace.script.list.response', {
          workspaceId: m.workspaceId,
          scripts: this.scripts[m.workspaceId] ?? [],
          error: null,
        });
      }
      case 'workspace.script.start.request': {
        const list = this.scripts[m.workspaceId] ?? [];
        const sc = list.find((s) => s.scriptName === m.scriptName);
        if (!sc) return reply('workspace.script.start.response', { workspaceId: m.workspaceId, scriptName: m.scriptName, script: null, error: `Script '${m.scriptName}' not found` });
        sc.lifecycle = 'running';
        return reply('workspace.script.start.response', { workspaceId: m.workspaceId, scriptName: m.scriptName, script: sc, error: null });
      }
      case 'workspace.script.stop.request': {
        const list = this.scripts[m.workspaceId] ?? [];
        const sc = list.find((s) => s.scriptName === m.scriptName);
        if (!sc) return reply('workspace.script.stop.response', { workspaceId: m.workspaceId, scriptName: m.scriptName, script: null, error: `Script '${m.scriptName}' not found` });
        sc.lifecycle = 'stopped';
        return reply('workspace.script.stop.response', { workspaceId: m.workspaceId, scriptName: m.scriptName, script: sc, error: null });
      }
      default: return undefined;
    }
  }

  #project() { return { projectKey: 'p', projectName: 'p', checkout: { cwd: '/x', isGit: false, currentBranch: null, remoteUrl: null, isPaseoOwnedWorktree: false, mainRepoRoot: null } }; }

  #timeline(m, reply) {
    if (this.failReads) return reply('fetch_agent_timeline_response', { agentId: m.agentId, agent: null, direction: 'tail', projection: m.projection ?? 'projected', epoch: this.epoch, reset: false, staleCursor: false, gap: false, window: { minSeq: 0, maxSeq: 0, nextSeq: 0 }, startCursor: null, endCursor: null, hasOlder: false, hasNewer: false, entries: [], error: 'daemon read failure' });
    const items = this.timelines[m.agentId] ?? [];
    const total = items.length; // entry i has seq i+1
    const limit = m.limit ?? 200;
    let lo; let hi; // [lo, hi) indexes
    const dir = m.direction ?? 'tail';
    const staleCursor = Boolean(m.cursor && m.cursor.epoch !== this.epoch);
    if (staleCursor) {
      return reply('fetch_agent_timeline_response', {
        agentId: m.agentId, agent: null, direction: dir, projection: m.projection ?? 'projected', epoch: this.epoch, reset: true, staleCursor: true, gap: false,
        window: { minSeq: total ? 1 : 0, maxSeq: total, nextSeq: total + 1 },
        startCursor: null, endCursor: null, hasOlder: false, hasNewer: false, entries: [], error: null,
      });
    }
    if (dir === 'tail') { hi = total; lo = Math.max(0, hi - limit); }
    else if (dir === 'before') { hi = Math.max(0, (m.cursor?.seq ?? 1) - 1); lo = Math.max(0, hi - limit); }
    else { lo = Math.min(total, m.cursor?.seq ?? 0); hi = Math.min(total, lo + limit); }
    const entries = items.slice(lo, hi).map((item, k) => ({ provider: 'claude', item, ...(this.turnIds[item.messageId] ? { turnId: this.turnIds[item.messageId] } : {}), timestamp: '2026-01-01T00:00:00Z', seqStart: lo + k + 1, seqEnd: lo + k + 1, sourceSeqRanges: [{ startSeq: lo + k + 1, endSeq: lo + k + 1 }], collapsed: [] }));
    reply('fetch_agent_timeline_response', {
      agentId: m.agentId, agent: null, direction: dir, projection: m.projection ?? 'projected', epoch: this.epoch, reset: false, staleCursor: false, gap: false,
      window: { minSeq: total ? 1 : 0, maxSeq: total, nextSeq: total + 1 },
      startCursor: entries.length ? { epoch: this.epoch, seq: entries[0].seqStart } : null,
      endCursor: entries.length ? { epoch: this.epoch, seq: entries.at(-1).seqEnd } : null,
      hasOlder: lo > 0, hasNewer: hi < total, entries, error: null,
    });
  }
}
