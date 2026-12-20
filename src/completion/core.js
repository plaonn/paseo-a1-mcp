import { createHash, timingSafeEqual } from 'node:crypto';
import { LIMITS, OutboxEvents, RpcError } from '../events/base.js';
import { REQUEST_ID_RE } from '../config.js';
import { Store } from '../store.js';
import { Tools, ToolError } from '../tools.js';

export const TURN_FINISHED_EVENT = {
  name: 'paseo.turn_finished',
  description: 'A turn that was explicitly registered for watching is over, or its outcome can no longer be established. Only status "completed" means success. Carries no transcript.',
  delivery: ['webhook'],
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  payloadSchema: {
    type: 'object',
    properties: { agentId: { type: 'string' }, requestId: { type: 'string' }, status: { type: 'string', enum: ['completed', 'failed', 'canceled', 'unknown', 'timed_out'] } },
    required: ['agentId', 'requestId', 'status'],
    additionalProperties: false,
  },
};
export const WATCH = {
  defaultTtlMs: 7 * 24 * 3600_000, maxTtlMs: 30 * 24 * 3600_000, replayMs: 24 * 3600_000,
  maxWatches: 500, maxOpen: 200, maxSeenPerAgent: 50,
};
const EVENTFUL = new Set(TURN_FINISHED_EVENT.payloadSchema.properties.status.enum);
export const turnEventId = (agentId, requestId) => `evt_turn_${createHash('sha256').update(JSON.stringify([agentId, requestId])).digest('hex').slice(0, 32)}`;

/**
 * Explicit watches keyed by (agent, request). Success/failure comes ONLY from the daemon's live
 * terminal event for the exact turn; idle status, timeline text or an earlier turn never count.
 * A lost event is reported as "unknown", never guessed.
 */
export class Completion extends OutboxEvents {
  constructor(config, { daemon, seenLimitFor, ...deps } = {}) {
    super(config, deps);
    this.definition = TURN_FINISHED_EVENT;
    this.daemon = daemon;
    this.seenLimitFor = seenLimitFor ?? (() => WATCH.maxSeenPerAgent);
    this.store = new Store(config.daemon.stateFile);
    this.tools = new Tools(config.daemon, this.store, daemon);
    this.observers = new Map();
    this.writes = Promise.resolve();
    this.ticking = null;
    this.daemonOk = null;
  }

  async reset() {
    const out = await super.reset();
    await this.state.update((s) => { delete s.watches; delete s.seen; });
    return out; // the delivery ledger is kept on purpose: a request ID is never sent twice
  }

  #requireAgent(agentId) {
    if (!this.config.enabled) throw new ToolError('disabled', 'completion watching is off');
    if (!this.config.allowAgents.has(agentId)) throw new ToolError('not_found', 'thread not found or not permitted');
  }

  async #observe(agentId) {
    const have = this.observers.get(agentId);
    const client = await this.daemon.ensure();
    if (have && have.client === client && !have.failed) return;
    void have?.release();
    const observation = await this.daemon.observeTurns(agentId, (turnId, status) => {
      // Stored durably at once: the event may precede the moment the turn is bound to a request.
      this.writes = this.writes.then(async () => {
        let limit = WATCH.maxSeenPerAgent;
        try {
          limit = Math.max(WATCH.maxSeenPerAgent, Number(await this.seenLimitFor(agentId)) || WATCH.maxSeenPerAgent);
        } catch {
          limit = WATCH.maxSeenPerAgent;
        }
        await this.state.update((s) => {
          const list = ((s.seen ??= {})[agentId] ??= []);
          if (!list.some((e) => e.turnId === turnId)) list.push({ turnId, status, at: this.now() });
          if (list.length > limit) list.splice(0, list.length - limit);
        });
      }).catch(() => this.log({ kind: 'watch', outcome: 'state_write_failed' }));
    });
    this.observers.set(agentId, observation);
  }

  /** Read-only lookup of Gateway's observed terminal outcome for one exact turn (no state write). */
  async getSeenTurn(agentId, turnId) {
    await this.writes;
    const s = this.state.read();
    const hit = s.seen?.[agentId]?.find((e) => e.turnId === turnId);
    return hit ? { turnId: hit.turnId, status: hit.status, at: hit.at } : null;
  }

  #view(w) {
    return {
      agent_id: w.agentId, request_id: w.requestId, turn_id: w.turnId, state: w.state, reason: w.reason,
      succeeded: w.state === 'completed', registered_at: new Date(w.createdAt).toISOString(),
      expires_at: new Date(w.expiresAt).toISOString(),
    };
  }

  #key(agentId, requestId) {
    return `${agentId}|${requestId}`;
  }

  /** Durable registration. Same key => the existing watch (never re-opened). */
  async #register(agentId, requestId, { turnId = null, ttlMs }) {
    const ttl = Math.min(WATCH.maxTtlMs, Math.max(LIMITS.minTtlMs, ttlMs ?? WATCH.defaultTtlMs));
    return this.state.update((s) => {
      const now = this.now();
      s.watches ??= {};
      const key = this.#key(agentId, requestId);
      const old = s.watches[key];
      if (old) {
        if (turnId && old.turnId && old.turnId !== turnId) throw new ToolError('request_id_conflict', 'request_id already watches a different turn');
        return { watch: { ...old }, created: false };
      }
      for (const [k, w] of Object.entries(s.watches)) {
        if (w.state === 'watching' && w.expiresAt <= now) this.#finish(s, k, 'timed_out', 'watch expired');
      }
      for (const [k, w] of Object.entries(s.watches)) if (w.state !== 'watching' && w.endedAt < now - WATCH.replayMs) delete s.watches[k];
      const all = Object.values(s.watches);
      if (all.length >= WATCH.maxWatches || all.filter((w) => w.state === 'watching').length >= WATCH.maxOpen) throw new ToolError('limit_reached', 'too many watches');
      const watch = { agentId, requestId, turnId, state: 'watching', reason: null, createdAt: now, expiresAt: now + ttl, endedAt: null, missingSince: null };
      s.watches[key] = watch;
      return { watch: { ...watch }, created: true };
    });
  }

  #finish(s, key, state, reason) {
    const w = s.watches?.[key];
    if (!w || w.state !== 'watching') return;
    Object.assign(w, { state, reason, endedAt: this.now() });
    s.evidence.push({ at: new Date(w.endedAt).toISOString(), kind: 'watch', outcome: state, agent: w.agentId.slice(0, 8) });
    s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
    this.log({ kind: 'watch', outcome: state, agent: w.agentId.slice(0, 8) });
  }

  /** The handoff wrapper: observe first, register durably, then send once through the bridge ledger. */
  async handoff({ agent_id, request_id, text, ttl_ms }) {
    this.#requireAgent(agent_id);
    if (!this.config.allowSend) throw new ToolError('disabled', 'sending is off');
    if (!REQUEST_ID_RE.test(request_id ?? '')) throw new ToolError('invalid_argument', 'request_id must be 8-128 chars [A-Za-z0-9_-]');
    try {
      await this.#observe(agent_id); // if this fails nothing has been sent
    } catch {
      throw new ToolError('backend_error', 'cannot observe the thread; nothing was sent');
    }
    const { created } = await this.#register(agent_id, request_id, { ttlMs: ttl_ms });
    let delivery;
    try {
      delivery = await this.tools.send_followup({ agent_id, request_id, text });
    } catch (e) {
      if (created) await this.state.update((s) => { delete s.watches[this.#key(agent_id, request_id)]; });
      throw e;
    }
    if (delivery.delivery_state === 'not_sent') await this.state.update((s) => this.#finish(s, this.#key(agent_id, request_id), 'not_sent', 'nothing was sent; use a new request_id to try again'));
    const watch = await this.state.update((s) => ({ ...s.watches[this.#key(agent_id, request_id)] }));
    return { delivery, watch: this.#view(watch) };
  }

  /** Explicit enrollment of existing work: a request sent through this service, or the active turn. */
  async watchTurn({ agent_id, request_id, turn_id, ttl_ms }) {
    this.#requireAgent(agent_id);
    if (!REQUEST_ID_RE.test(request_id ?? '')) throw new ToolError('invalid_argument', 'request_id must be 8-128 chars [A-Za-z0-9_-]');
    const sent = this.store.get(request_id);
    if (sent && sent.agentId !== agent_id) throw new ToolError('request_id_conflict', 'request_id belongs to another thread');
    const existing = await this.state.update((s) => s.watches?.[this.#key(agent_id, request_id)] ?? null);
    if (existing) {
      if (turn_id && existing.turnId && existing.turnId !== turn_id) throw new ToolError('request_id_conflict', 'request_id already watches a different turn');
      return this.#view(existing);
    }
    let turnId = null;
    try {
      await this.#observe(agent_id);
      if (!sent) {
        const snap = await this.daemon.turnSnapshot(agent_id);
        if (!snap) throw new ToolError('not_found', 'thread not found or not permitted');
        if (!snap.activeTurnId || (turn_id && turn_id !== snap.activeTurnId)) {
          throw new ToolError('not_watchable', 'only the currently running turn can be enrolled; the outcome of a finished turn cannot be established');
        }
        turnId = snap.activeTurnId;
      }
    } catch (e) {
      if (e instanceof ToolError) throw e;
      throw new ToolError('backend_error', 'paseo backend failure; nothing was registered');
    }
    return this.#view((await this.#register(agent_id, request_id, { turnId, ttlMs: ttl_ms })).watch);
  }

  async endMonitoring(agentId, reason) {
    await this.writes;
    await this.state.update((s) => {
      if (s.monitor) delete s.monitor[agentId];
      for (const [key, w] of Object.entries(s.watches ?? {})) {
        if (w.agentId !== agentId || w.state !== 'watching') continue;
        const exact = s.seen?.[agentId]?.find((e) => e.turnId === w.turnId);
        this.#finish(s, key, exact?.status ?? 'cancelled', reason);
      }
    });
    const observer = this.observers.get(agentId);
    this.observers.delete(agentId);
    await observer?.release();
  }

  async #find(agentId, requestId) {
    this.#requireAgent(agentId);
    const w = await this.state.update((s) => s.watches?.[this.#key(agentId, requestId)] ?? null);
    if (!w) throw new ToolError('not_found', 'no such watch');
    return w;
  }

  async getWatch({ agent_id, request_id }) {
    const w = await this.#find(agent_id, request_id);
    const prefix = this.eventIdPrefix + turnEventId(agent_id, request_id);
    const delivery = await this.state.update((s) => Object.entries(s.outbox ?? {}).filter(([k]) => k.endsWith(`|${prefix}`)).map(([, e]) => ({ attempts: e.attempts, result: e.final ?? 'pending' })));
    return { ...this.#view(w), daemon: this.daemonOk === false ? 'unreachable' : 'ok', notifications: delivery, active_subscriptions: (await this.subscribers()).length };
  }

  async cancelWatch({ agent_id, request_id }) {
    await this.#find(agent_id, request_id);
    return this.state.update((s) => {
      const w = s.watches[this.#key(agent_id, request_id)];
      // Also suppresses a notification not yet delivered. The turn itself is not touched.
      Object.assign(w, { state: 'cancelled', reason: 'watch cancelled by the caller', endedAt: this.now() });
      return this.#view(w);
    });
  }

  tick() {
    this.ticking ??= this.#tick().finally(() => { this.ticking = null; });
    return this.ticking;
  }

  async #tick() {
    if (!this.config.enabled) return;
    const open = await this.state.update((s) => Object.entries(s.watches ?? {}).filter(([, w]) => w.state === 'watching'));
    const agents = new Set(open.map(([, w]) => w.agentId).filter((id) => this.config.allowAgents.has(id)));
    for (const [agentId, o] of this.observers) if (!agents.has(agentId)) { void o.release(); this.observers.delete(agentId); }
    for (const agentId of agents) {
      if (!this.config.allowAgents.has(agentId)) continue;
      let snap = null;
      const turns = new Map();
      try {
        await this.#observe(agentId);
        snap = await this.daemon.turnSnapshot(agentId);
        for (const [key, w] of open.filter(([, w]) => w.agentId === agentId && !w.turnId)) {
          const messageId = this.store.get(w.requestId)?.messageId;
          if (messageId) turns.set(key, await this.daemon.findTurn(agentId, messageId));
        }
        this.daemonOk = true;
      } catch {
        this.daemonOk = false; // unverified: decide nothing from state, only from already stored events
      }
      await this.writes;
      await this.state.update((s) => {
        const now = this.now();
        for (const [key, w] of Object.entries(s.watches ?? {})) {
          if (w.agentId !== agentId || w.state !== 'watching') continue;
          const bound = turns.get(key);
          if (bound?.turnId) w.turnId = bound.turnId;
          const terminal = w.turnId && s.seen?.[agentId]?.find((e) => e.turnId === w.turnId);
          if (terminal) { this.#finish(s, key, terminal.status, 'terminal event for this exact turn'); continue; }
          if (w.expiresAt <= now) { this.#finish(s, key, 'timed_out', 'watch expired without a terminal event; the turn may still be running'); continue; }
          if (!snap || this.daemonOk === false) continue;
          // "Over" = the daemon no longer runs this turn. Status running without a turn ID is not proof.
          const over = w.turnId
            ? snap.activeTurnId !== w.turnId && (snap.activeTurnId !== null || snap.status !== 'running')
            : bound?.found === true && snap.status !== 'running';
          if (!over && !snap.archived) { w.missingSince = null; continue; }
          w.missingSince ??= now;
          if (now - w.missingSince >= this.config.lostGraceMs) this.#finish(s, key, 'unknown', 'the turn is over but its terminal event was not observed; check the thread');
        }
      });
    }
    await this.writes;
    await this.#notify();
  }

  async #notify() {
    const due = await this.state.update((s) => Object.entries(s.watches ?? {}).filter(([, w]) => EVENTFUL.has(w.state) && w.endedAt >= this.now() - WATCH.replayMs));
    for (const [key, w] of due) {
      if (!this.config.allowAgents.has(w.agentId)) continue;
      await this.deliver(turnEventId(w.agentId, w.requestId), { agentId: w.agentId, requestId: w.requestId, status: w.state }, {
        occurrence: w.turnId && w.state !== 'timed_out' ? ['turn', w.turnId] : null,
        timestamp: new Date(w.endedAt).toISOString(),
        stillWanted: (s) => s.watches?.[key]?.state === w.state,
      });
    }
  }

  async status() {
    const base = await super.status();
    const watches = await this.state.update((s) => Object.values(s.watches ?? {}).reduce((n, w) => ((n[w.state] = (n[w.state] ?? 0) + 1), n), {}));
    return { ...base, watches };
  }

  async close() {
    await this.ticking?.catch(() => {});
    for (const o of this.observers.values()) await o.release();
    this.observers.clear();
    await this.writes;
  }

  /** True only for the exact configured Authorization value. */
  authorizes(header) {
    const digest = (v) => createHash('sha256').update(v).digest();
    const want = this.config.sendAuthorization;
    return Boolean(want) && typeof header === 'string' && timingSafeEqual(digest(header), digest(want));
  }

  /** The only tools this service offers: no shell, file, admin, agent-creation or approval surface. */
  mcpTools() {
    const str = { type: 'string', maxLength: 128 };
    const schema = (properties, required) => ({ type: 'object', properties, required, additionalProperties: false });
    const ids = { agent_id: str, request_id: str };
    const ttl = { type: 'integer', minimum: LIMITS.minTtlMs, maximum: WATCH.maxTtlMs };
    // `sends`: starts agent work, so it needs the Authorization value and is marked for confirmation.
    const make = (name, description, inputSchema, fn, readOnlyHint, sends = false) => ({
      name, description, inputSchema, annotations: { readOnlyHint, destructiveHint: sends, openWorldHint: sends },
      handler: async (args, context) => {
        let out;
        try {
          if (sends && !context?.authorized) throw new ToolError('unauthorized', 'this request may not send');
          const bad = Object.entries(args).find(([k, v]) => !Object.hasOwn(inputSchema.properties, k) || typeof v !== (inputSchema.properties[k].type === 'integer' ? 'number' : 'string'));
          if (bad || inputSchema.required.some((k) => args[k] === undefined)) throw new ToolError('invalid_argument', 'arguments do not match the tool schema');
          out = await fn(args);
        } catch (e) {
          if (e instanceof RpcError) throw e;
          const error = e instanceof ToolError ? { code: e.code, message: e.message } : { code: 'internal_error', message: 'internal error' };
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error }) }], structuredContent: { error } };
        }
        return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
      },
    });
    return [
      ...(this.config.allowSend ? [make('handoff_task', 'Queue a task on an allowlisted thread AND watch that exact turn; paseo.turn_finished follows. Idempotent per request_id, never re-sent.',
        schema({ ...ids, text: { type: 'string', maxLength: this.config.daemon.maxSendChars }, ttl_ms: ttl }, ['agent_id', 'request_id', 'text']), (a) => this.handoff(a), false, true)] : []),
      make('watch_turn', 'Watch existing work: a request_id already sent by handoff_task, or else the turn running right now (give turn_id to require a specific one). request_id is your idempotency key.',
        schema({ ...ids, turn_id: str, ttl_ms: ttl }, ['agent_id', 'request_id']), (a) => this.watchTurn(a), false),
      make('get_watch', 'State of one watch and of its notification. Only state "completed" means success.', schema(ids, ['agent_id', 'request_id']), (a) => this.getWatch(a), true),
      make('cancel_watch', 'Stop watching and suppress an undelivered notification. Does not stop the agent.', schema(ids, ['agent_id', 'request_id']), (a) => this.cancelWatch(a), false),
    ];
  }
}
