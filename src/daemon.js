import { randomUUID } from 'node:crypto';
import { createPaseoApi } from '@getpaseo/client';
import { DaemonClient } from '@getpaseo/client/internal/daemon-client';

/**
 * Backend: the version-matched Paseo SDK (@getpaseo/client, pinned) against the local daemon only.
 * The endpoint is a validated loopback ws URL from config; optional passwords come only from local config.
 * There is NO CLI fallback: if the daemon is unreachable the caller gets a backend error (reads) or
 * an unknown/not_sent delivery state (sends) - never a second write path.
 */
export class DaemonError extends Error {
  constructor(kind, message) {
    super(message);
    this.kind = kind; // 'connect' | 'timeout' | 'rpc' | 'unsupported' | 'protocol' | 'not_found'
  }
}

const SILENT_LOGGER = { debug() {}, info() {}, warn() {}, error() {} };

function defaultCreateClient(config) {
  const raw = new DaemonClient({
    ...config,
    clientId: config.clientId ?? `paseo-mcp-${randomUUID()}`,
    clientType: 'cli',
  });
  const api = createPaseoApi(raw);
  return {
    ...api,
    raw,
    connect: () => raw.connect(),
    close: async () => {
      try {
        await api.dispose();
      } finally {
        await raw.close();
      }
    },
    ensureConnected: () => raw.ensureConnected(),
    getConnectionState: () => raw.getConnectionState(),
  };
}

export function withTimeout(promise, ms, what) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DaemonError('timeout', `${what} timed out`)), ms);
  });
  promise.catch(() => {}); // a late rejection after timeout must not become unhandled
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isNotFoundErr = (e) => /not.?found|unknown agent|no such agent|does not exist/i.test(String(e?.message));

export class Daemon {
  constructor(config, { createClient = defaultCreateClient } = {}) {
    this.config = config;
    this.createClient = createClient;
    this.client = null;
    this.connecting = null;
  }

  async #connect() {
    if (!this.client) {
      this.client = this.createClient({
        url: this.config.daemonUrl,
        ...(this.config.daemonPassword === undefined ? {} : { password: this.config.daemonPassword }),
        connectTimeoutMs: this.config.connectTimeoutMs,
        reconnect: { enabled: true, baseDelayMs: 200, maxDelayMs: 2000 },
        logger: SILENT_LOGGER,
      });
    }
    const client = this.client;
    const deadline = Date.now() + this.config.connectTimeoutMs;
    try {
      const st = client.getConnectionState().status;
      if (st === 'idle') await withTimeout(client.connect(), this.config.connectTimeoutMs, 'daemon connect');
      while (client.getConnectionState().status !== 'connected') {
        const s = client.getConnectionState().status;
        if (s === 'disposed') throw new Error('disposed');
        if (Date.now() > deadline) throw new Error('not connected in time');
        await sleep(50);
      }
    } catch {
      if (this.client === client) this.client = null;
      client.close().catch(() => {});
      throw new DaemonError('connect', 'paseo daemon unreachable');
    }
    return client;
  }

  /** Single-flight; returns a connected client or throws DaemonError('connect'). */
  async ensure() {
    const c = this.client;
    if (c && c.getConnectionState().status === 'connected') return c;
    this.connecting ??= this.#connect().finally(() => { this.connecting = null; });
    return this.connecting;
  }

  async close() {
    const c = this.client;
    this.client = null;
    if (c) await c.close().catch(() => {});
  }

  /** Bounded read RPC with one retry after reconnect (reads are idempotent; sends never use this). */
  async #read(what, fn) {
    let last;
    for (let attempt = 0; attempt < 2; attempt++) {
      const client = await this.ensure();
      try {
        return await withTimeout(fn(client), this.config.readTimeoutMs, what);
      } catch (e) {
        last = e instanceof DaemonError ? e : new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || `${what} failed`);
        if (client.getConnectionState().status === 'connected' && last.kind !== 'timeout') break;
      }
    }
    throw last;
  }

  static #permission(r) {
    return {
      id: r.id,
      provider: r.provider,
      kind: r.kind,
      name: r.name,
      ...(r.title !== undefined ? { title: r.title } : {}),
      ...(r.description !== undefined ? { description: r.description } : {}),
      ...(r.input !== undefined ? { input: r.input } : {}),
      ...(r.detail !== undefined ? { detail: r.detail } : {}),
      ...(r.actions !== undefined ? { actions: r.actions } : {}),
      ...(r.mcp !== undefined ? { mcp: r.mcp } : {}),
      ...(r.metadata !== undefined ? { metadata: r.metadata } : {}),
    };
  }

  static #snapshot(a) {
    const perms = Array.isArray(a.pendingPermissions) ? a.pendingPermissions.map(Daemon.#permission) : [];
    return {
      id: a.id,
      workspaceId: a.workspaceId ?? null,
      status: a.status ?? 'unknown',
      title: a.title ?? null,
      updatedAt: a.updatedAt ?? null,
      archivedAt: a.archivedAt ?? null,
      pendingApprovals: perms.length,
      pendingPermissions: perms,
      provider: a.provider ?? null,
      model: a.model ?? null,
      currentModeId: a.currentModeId ?? null,
      thinkingOptionId: a.thinkingOptionId ?? null,
      effectiveThinkingOptionId: a.effectiveThinkingOptionId ?? null,
      ...(a.options !== undefined ? { options: a.options } : {}),
      ...(typeof a.background === 'boolean' ? { background: a.background } : {}),
    };
  }

  /** Exact-ID lookup (archived/background included). null when the daemon has no such agent. */
  async getAgent(agentId) {
    const res = await this.#read('agent lookup', async (c) => {
      try {
        return await c.agents.ref(agentId).refresh();
      } catch (e) {
        if (isNotFoundErr(e)) return null;
        throw e;
      }
    });
    if (!res?.agent || res.agent.id !== agentId) return null;
    return Daemon.#snapshot(res.agent);
  }

  /**
   * Attention mode: exact-ID read of the outstanding requests, reduced to identifying fields.
   * null when not found.
   */
  async pendingRequests(agentId) {
    const res = await this.#read('pending request lookup', async (c) => {
      try {
        return await c.agents.ref(agentId).refresh();
      } catch (e) {
        if (isNotFoundErr(e)) return null;
        throw e;
      }
    });
    const a = res?.agent;
    if (!a || a.id !== agentId) return null;
    if (!Array.isArray(a.pendingPermissions)) throw new DaemonError('protocol', 'agent snapshot without pending requests');
    return {
      archived: Boolean(a.archivedAt),
      requests: a.pendingPermissions.map((r) => ({ id: r.id, provider: r.provider, kind: r.kind, name: r.name })),
    };
  }

  /** Completion mode: turn identity of one exact agent. null when not found. */
  async turnSnapshot(agentId) {
    const res = await this.#read('turn lookup', async (c) => {
      try {
        return await c.agents.ref(agentId).refresh();
      } catch (e) {
        if (isNotFoundErr(e)) return null;
        throw e;
      }
    });
    const a = res?.agent;
    if (!a || a.id !== agentId) return null;
    return { status: a.status ?? 'unknown', archived: Boolean(a.archivedAt), activeTurnId: a.activeTurn?.turnId ?? null };
  }

  /** Thread watch mode: atomic snapshot of turn identity and minimal pending requests. null when not found. */
  async threadSnapshot(agentId) {
    // SDK fetchAgent returns null only for a successful empty lookup. RPC errors
    // (including "not found" in a transport message) are not deletion evidence.
    const res = await this.#read('thread snapshot', (c) => c.agents.ref(agentId).refresh());
    if (res === null) return null;
    const a = res?.agent;
    if (!a || a.id !== agentId) throw new DaemonError('protocol', 'invalid thread snapshot');
    if (!Array.isArray(a.pendingPermissions)) throw new DaemonError('protocol', 'agent snapshot without pending requests');
    return {
      status: a.status ?? 'unknown',
      archived: Boolean(a.archivedAt),
      activeTurnId: a.activeTurn?.turnId ?? null,
      requests: a.pendingPermissions.map((r) => ({ id: r.id, provider: r.provider, kind: r.kind, name: r.name })),
    };
  }

  /** The timeline turn that the prompt with this exact message ID belongs to (bounded search). */
  async findTurn(agentId, messageId) {
    let cursor;
    for (let n = 0; n < this.config.maxEvidenceTimelinePages; n++) {
      const res = await this.#read('turn evidence read', (c) => c.agents.ref(agentId).timeline.refetch({
        direction: cursor ? 'before' : 'tail', ...(cursor ? { cursor } : {}), limit: 100, projection: 'canonical',
      }));
      if (res.agentId !== agentId || !Array.isArray(res.entries)) throw new DaemonError('protocol', 'unexpected timeline shape');
      const hit = res.entries.find((e) => e?.item?.type === 'user_message' && (e.item.messageId === messageId || e.item.clientMessageId === messageId));
      if (hit) return { found: true, turnId: typeof hit.turnId === 'string' ? hit.turnId : null };
      if (!res.hasOlder || !res.startCursor) break;
      cursor = res.startCursor;
    }
    return { found: false, turnId: null };
  }

  /**
   * Live terminal turn events (and optional turn_started ids) of one agent. No transcript content is passed on.
   */
  async observeTurns(agentId, onTerminal, { onTurnStart } = {}) {
    const client = await this.ensure();
    const TERMINAL = { turn_completed: 'completed', turn_failed: 'failed', turn_canceled: 'canceled' };
    const observation = { client, failed: false };
    const sub = client.agents.ref(agentId).timeline.subscribe((m) => {
      if (m.event?.type === 'error') observation.failed = true;
      else if (m.agentId === agentId && Object.hasOwn(TERMINAL, m.event?.type) && typeof m.event.turnId === 'string' && m.event.turnId.length > 0) {
        onTerminal(m.event.turnId, TERMINAL[m.event.type]);
      } else if (onTurnStart && m.agentId === agentId && m.event?.type === 'turn_started' && typeof m.event.turnId === 'string' && m.event.turnId.length > 0) {
        onTurnStart(m.event.turnId);
      }
    });
    observation.release = () => Promise.resolve(sub.release()).catch(() => {});
    try {
      await withTimeout(sub.ready, this.config.readTimeoutMs, 'turn subscription');
    } catch (e) {
      void observation.release();
      throw e instanceof DaemonError ? e : new DaemonError('rpc', 'turn subscription failed');
    }
    return observation;
  }

  /**
   * The daemon's own descriptor of one exact workspace, including the pull request it
   * already tracks. A cached read: it asks no forge. null when not listed.
   */
  async workspaceSnapshot(workspaceId) {
    const w = await this.#read('workspace lookup', (c) => c.workspaces.ref(workspaceId).refresh());
    return w?.id === workspaceId ? w : null;
  }

  /**
   * Holds the daemon's native workspace-directory subscription for one exact workspace. It is
   * what keeps the daemon refreshing a tracked pull request while no app is connected, and its
   * snapshot (again after every reconnect) and updates carry the workspace descriptor.
   * onAmbiguous: the pushed message does not say what the workspace looks like now.
   */
  async holdWorkspaceTracking(workspaceId, { onWorkspace, onAmbiguous }) {
    const client = await this.ensure();
    // A query equal to the ID also matches a background workspace; other matches are ignored.
    const sub = client.raw.observeWorkspaces({ filter: { query: workspaceId }, page: { limit: 5 } });
    const hold = { client, failed: false, release: () => Promise.resolve(sub.release()).catch(() => {}) };
    sub.subscribe({
      snapshot: ({ entries }) => {
        const found = entries.find((w) => w.id === workspaceId);
        if (found) onWorkspace(found);
        else onAmbiguous();
      },
      update: ({ type, payload }) => {
        if (type !== 'workspace_update') return;
        if (payload.kind === 'upsert') {
          if (payload.workspace.id === workspaceId) onWorkspace(payload.workspace);
        } else if (payload.id === workspaceId) onAmbiguous();
      },
      error: () => { hold.failed = true; },
    });
    try {
      await withTimeout(sub.ready, this.config.readTimeoutMs, 'workspace subscription');
    } catch {
      void hold.release();
      throw new DaemonError('rpc', 'workspace subscription failed');
    }
    return hold;
  }

  /**
   * Which agents of this workspace hold Paseo's own change-request watch on this URL (Paseo
   * wakes those itself). Read-only. A watch held by an agent elsewhere is not seen.
   */
  async nativeChangeRequestWatchers(workspaceId, url) {
    const { agents, truncated } = await this.listWorkspaceAgents(workspaceId);
    const wanted = `daemon:change-request-watch:${url}`.toLowerCase();
    const found = [];
    for (const agent of agents.slice(0, 20)) {
      const items = await this.#read('background work read', (c) => c.raw.listAgentBackgroundWork(agent.id));
      if (items.some((item) => item.id.toLowerCase() === wanted)) found.push(agent.id);
    }
    if (found.length) return { state: 'present', agentIds: found };
    return { state: truncated || agents.length > 20 ? 'unknown' : 'none', agentIds: [] };
  }

  /** Agents on the daemon (optionally filtered by workspaceId and archived state). */
  async listAgents({ workspaceId, includeArchived = false } = {}) {
    const out = [];
    let cursor;
    let truncated = false;
    for (let page = 0; ; page++) {
      if (page >= this.config.maxListPages) {
        truncated = true;
        break;
      }
      const filter = {
        ...(workspaceId ? { workspaceId } : {}),
        ...(includeArchived ? { includeArchived: true } : {}),
      };
      const res = await this.#read('agent list', (c) => c.agents.list({
        ...(Object.keys(filter).length ? { filter } : {}),
        includeBackground: true,
        page: { limit: this.config.listPageSize, ...(cursor ? { cursor } : {}) },
      }));
      for (const e of res.entries ?? []) if (e?.agent?.id) out.push(Daemon.#snapshot(e.agent));
      if (!res.pageInfo?.hasMore || !res.pageInfo.nextCursor) break;
      cursor = res.pageInfo.nextCursor;
    }
    return { agents: out, truncated };
  }

  /** Active (or archived if requested) agents of one workspace. */
  async listWorkspaceAgents(workspaceId, { includeArchived = false } = {}) {
    return this.listAgents({ workspaceId, includeArchived });
  }

  /** Fetch one timeline page in any direction ('tail' | 'before' | 'after'). */
  async readTimelinePage(agentId, { direction = 'tail', cursor, limit = this.config.timelinePageSize, projection = 'projected' } = {}) {
    const res = await this.#read('timeline read', (c) => c.agents.ref(agentId).timeline.refetch({
      direction,
      ...(cursor ? { cursor } : {}),
      limit,
      projection,
    }));
    if (res.agentId !== agentId || !Array.isArray(res.entries)) throw new DaemonError('protocol', 'unexpected timeline shape');
    return res;
  }

  /** Exact-ID evidence in the newest part of the timeline: the user_message carrying messageId. */
  async timelineHasMessage(agentId, messageId) {
    let cursor;
    for (let n = 0; n < this.config.maxEvidenceTimelinePages; n++) {
      const res = await this.#read('timeline evidence read', (c) => c.agents.ref(agentId).timeline.refetch({
        direction: cursor ? 'before' : 'tail',
        ...(cursor ? { cursor } : {}),
        limit: 100,
        projection: 'canonical',
      }));
      if (res.agentId !== agentId || !Array.isArray(res.entries)) throw new DaemonError('protocol', 'unexpected timeline shape');
      for (const e of res.entries) {
        const it = e?.item;
        if (it?.type === 'user_message' && (it.messageId === messageId || it.clientMessageId === messageId)) return true;
      }
      if (!res.hasOlder || !res.startCursor) return false;
      cursor = res.startCursor;
    }
    return false;
  }

  /** Exact queue entry for messageId, or null. */
  async queueEntry(agentId, messageId) {
    const q = await this.#read('queue read', (c) => c.agents.ref(agentId).queue.list({ timeout: this.config.readTimeoutMs }));
    const it = (q.items ?? []).find((i) => i?.id === messageId);
    return it ? { state: it.state } : null;
  }

  /**
   * Read-only cached usage lookup via the pinned SDK's public `providers.listUsage()`.
   * Never triggers a provider refresh; bounded by a single hard deadline.
   */
  async listUsage(timeoutMs = this.config.readTimeoutMs) {
    const deadline = Date.now() + timeoutMs;
    const remaining = () => Math.max(1, deadline - Date.now());
    let last;
    for (let attempt = 0; attempt < 2; attempt++) {
      if (Date.now() >= deadline) throw new DaemonError('timeout', 'usage lookup timed out');
      const client = await withTimeout(this.ensure(), remaining(), 'usage lookup');
      try {
        return await withTimeout(client.providers.listUsage(), remaining(), 'usage lookup');
      } catch (e) {
        if (e instanceof DaemonError) {
          last = e;
        } else if (/^Update the (Paseo )?host/.test(String(e?.message))) {
          throw new DaemonError('unsupported', 'daemon does not support usage lookup');
        } else {
          last = new DaemonError('rpc', 'usage lookup failed');
        }
        if (last.kind === 'timeout' || client.getConnectionState().status === 'connected') break;
      }
    }
    throw last;
  }

  /**
   * Queued send with caller-supplied (pre-persisted) message ID. Never retried here.
   */
  async sendQueued(agentId, text, messageId) {
    const client = await this.ensure();
    try {
      await withTimeout(client.agents.ref(agentId).send(text, { messageId, activeTurnBehavior: 'queue' }), this.config.sendTimeoutMs, 'send');
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      if (/^Update the (Paseo )?host/.test(String(e?.message))) throw new DaemonError('unsupported', 'daemon does not support queued sends');
      throw new DaemonError('rpc', 'send outcome ambiguous');
    }
  }

  /** Abort the currently running turn of an agent. */
  async cancelAgent(agentId) {
    const c = await this.ensure();
    const fn = c.raw ? () => c.raw.cancelAgent(agentId) : () => c.cancelAgent(agentId);
    try {
      await withTimeout(fn(), this.config.sendTimeoutMs, 'cancel agent');
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'cancel agent failed');
    }
  }

  /** Archive (soft-delete) an agent; interrupts if running. */
  async archiveAgent(agentId) {
    const c = await this.ensure();
    try {
      return await withTimeout(c.agents.ref(agentId).archive(), this.config.sendTimeoutMs, 'archive agent');
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'archive agent failed');
    }
  }

  /** Permanently terminate an agent session. */
  async killAgent(agentId) {
    const c = await this.ensure();
    const fn = c.raw ? () => c.raw.deleteAgent(agentId) : () => c.deleteAgent(agentId);
    try {
      await withTimeout(fn(), this.config.sendTimeoutMs, 'kill agent');
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'kill agent failed');
    }
  }

  /** Approve/deny a pending permission request or answer a pending question. */
  async respondToPermission(agentId, requestId, response) {
    const c = await this.ensure();
    try {
      if (c.raw?.respondToPermissionAndWait) {
        return await withTimeout(
          c.raw.respondToPermissionAndWait(agentId, requestId, response, this.config.sendTimeoutMs),
          this.config.sendTimeoutMs,
          'respond to permission'
        );
      }
      await withTimeout(
        c.agents.ref(agentId).respondToPermission({ requestId, response }),
        this.config.sendTimeoutMs,
        'respond to permission'
      );
      return { agentId, requestId, resolution: response };
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'respond to permission failed');
    }
  }

  async listWorkspaceScripts(workspaceId) {
    return this.#read('list workspace scripts', async (c) => {
      const res = await (c.raw ? c.raw.listWorkspaceScripts(workspaceId) : c.listWorkspaceScripts(workspaceId));
      if (res?.error) throw new DaemonError(isNotFoundErr({ message: res.error }) ? 'not_found' : 'rpc', res.error);
      return res?.scripts ?? [];
    });
  }

  async startWorkspaceScript(workspaceId, scriptName) {
    const c = await this.ensure();
    try {
      const fn = c.raw ? () => c.raw.startWorkspaceScriptWithStatus(workspaceId, scriptName) : () => c.startWorkspaceScriptWithStatus(workspaceId, scriptName);
      const res = await withTimeout(fn(), this.config.sendTimeoutMs, 'start workspace script');
      if (res?.error) throw new DaemonError(isNotFoundErr({ message: res.error }) ? 'not_found' : 'rpc', res.error);
      return res?.script ?? null;
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'start workspace script failed');
    }
  }

  async stopWorkspaceScript(workspaceId, scriptName) {
    const c = await this.ensure();
    try {
      const fn = c.raw ? () => c.raw.stopWorkspaceScript(workspaceId, scriptName) : () => c.stopWorkspaceScript(workspaceId, scriptName);
      const res = await withTimeout(fn(), this.config.sendTimeoutMs, 'stop workspace script');
      if (res?.error) throw new DaemonError(isNotFoundErr({ message: res.error }) ? 'not_found' : 'rpc', res.error);
      return res?.script ?? null;
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'stop workspace script failed');
    }
  }

  async listTerminals({ workspaceId, cwd } = {}) {
    return this.#read('list terminals', async (c) => {
      const res = await c.terminals.list({
        ...(workspaceId ? { workspaceId } : {}),
        ...(cwd ? { cwd } : {}),
      });
      return res.entries;
    });
  }

  async createTerminal({ workspaceId, cwd, name, command, args, size } = {}) {
    const c = await this.ensure();
    try {
      if (workspaceId) {
        const handle = await withTimeout(
          c.terminals.create({
            workspaceId,
            ...(cwd !== undefined ? { cwd } : {}),
            ...(name !== undefined ? { name } : {}),
            ...(command !== undefined ? { command } : {}),
            ...(args !== undefined ? { args } : {}),
            ...(size !== undefined ? { size } : {}),
          }),
          this.config.sendTimeoutMs,
          'create terminal'
        );
        return handle.current() ?? { id: handle.id, workspaceId, cwd: cwd ?? null, name: name ?? null };
      }
      if (!cwd) throw new DaemonError('rpc', 'workspace_id or cwd is required');
      const res = await withTimeout(
        c.raw.createTerminal(cwd, name, undefined, {
          ...(command !== undefined ? { command } : {}),
          ...(args !== undefined ? { args } : {}),
          ...(size !== undefined ? { size } : {}),
        }),
        this.config.sendTimeoutMs,
        'create terminal'
      );
      if (res?.error || !res?.terminal) throw new DaemonError('rpc', res?.error || 'daemon did not create terminal');
      return res.terminal;
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'create terminal failed');
    }
  }

  async sendTerminalKeys(terminalId, { keys, literal = false } = {}) {
    const c = await this.ensure();
    try {
      const handle = c.terminals.ref(terminalId);
      const written = literal
        ? handle.write(Array.isArray(keys) ? keys.join('') : keys)
        : handle.sendKeys(Array.isArray(keys) ? keys : [keys]);
      return { terminal_id: terminalId, bytes_sent: written };
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'send terminal keys failed');
    }
  }

  async captureTerminal(terminalId, { start, end, scrollback, stripAnsi = true } = {}) {
    return this.#read('capture terminal', async (c) => {
      const res = await c.terminals.ref(terminalId).capture({
        ...(scrollback ? { start: 0 } : start !== undefined ? { start } : {}),
        ...(end !== undefined ? { end } : {}),
        stripAnsi,
      });
      return { terminal_id: res.terminalId ?? terminalId, lines: res.lines, total_lines: res.totalLines };
    });
  }

  async killTerminal(terminalId) {
    const c = await this.ensure();
    try {
      await withTimeout(c.terminals.ref(terminalId).kill(), this.config.sendTimeoutMs, 'kill terminal');
      return { terminal_id: terminalId, killed: true };
    } catch (e) {
      if (e instanceof DaemonError) throw e;
      throw new DaemonError(isNotFoundErr(e) ? 'not_found' : 'rpc', e?.message || 'kill terminal failed');
    }
  }
}
