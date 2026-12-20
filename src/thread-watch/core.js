import { createHash, randomUUID } from 'node:crypto';
import { LIMITS, OutboxEvents } from '../events/base.js';
import { isUserQuestion } from '../attention/core.js';
import { ID_RE } from '../config.js';
import { ToolError } from '../tools.js';

export const THREAD_FILTERS = ['needs_user', 'every_turn'];
const NEEDS_USER_STATUSES = new Set(['question', 'failed', 'canceled', 'unknown']);
const TURN_STATUSES = new Set(['completed', 'failed', 'canceled', 'unknown']);

export const THREAD_EVENT = {
  name: 'paseo.thread_event',
  description:
    'An event on a thread subscribed via watch_thread (interactive question or turn end). Carries turnId and status, no transcript or provider error text.',
  delivery: ['webhook'],
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  payloadSchema: {
    type: 'object',
    properties: {
      agentId: { type: 'string' },
      turnId: { type: ['string', 'null'] },
      status: { type: 'string', enum: ['question', 'completed', 'failed', 'canceled', 'unknown'] },
      category: { type: 'string', enum: ['needs_user', 'turn_completed'] },
    },
    required: ['agentId', 'turnId', 'status', 'category'],
    additionalProperties: false,
  },
};

export const THREAD_WATCH = {
  // Separate from per-turn 7-day WATCH TTL so thread subscriptions stay alive until unwatched,
  // while still bounding forgotten watches and observer lifetimes.
  idleMs: 7 * 24 * 3600_000,
  defaultTtlMs: 90 * 24 * 3600_000, // 90 days
  maxTtlMs: 365 * 24 * 3600_000, // 365 days
  minTtlMs: LIMITS.minTtlMs, // 60 seconds
  replayMs: 24 * 3600_000,
  outboxFinalRetainMs: 48 * 3600_000, // 2x replayMs: final entries prune after replay window so long-lived watches never stall
  outboxMaxEntries: 2000,
  maxThreads: 100,
  maxSeenPerAgent: 500, // increased from 50 for watched threads
  maxSeenAgents: 200,
  maxEventsPerThread: 500,
  maxActiveTurnsPerThread: 100,
};

export const filterAllows = (filter, status) =>
  filter === 'every_turn' ? status === 'completed' || NEEDS_USER_STATUSES.has(status) : NEEDS_USER_STATUSES.has(status);

export const categoryFor = (status) => (NEEDS_USER_STATUSES.has(status) ? 'needs_user' : 'turn_completed');

export const threadTurnEventId = (agentId, turnId) =>
  `evt_tht_${createHash('sha256').update(JSON.stringify([agentId, turnId])).digest('hex').slice(0, 32)}`;

export const threadQuestionEventId = (agentId, questionId) =>
  `evt_thq_${createHash('sha256').update(JSON.stringify([agentId, questionId])).digest('hex').slice(0, 32)}`;

function activity(w, at) {
  if (!w?.active || !w.sliding || at >= w.expiresAt || at < w.createdAt) return;
  w.lastActivityAt = Math.max(w.lastActivityAt ?? w.createdAt, at);
  w.expiresAt = w.lastActivityAt + THREAD_WATCH.idleMs;
}

function deactivate(w, reason, now) {
  w.active = false;
  w.activeTurns = {};
  w.updatedAt = now;
  w.endedReason = reason;
}

function recordSeen(s, agentId, turnId, status, at, { assignSeq = true } = {}) {
  s.seen ??= {};
  const list = (s.seen[agentId] ??= []);
  if (list.some((e) => e.turnId === turnId)) return false;
  const seq = assignSeq ? (s.seenSeq = (s.seenSeq ?? 0) + 1) : null;
  list.push({ turnId, status, at, seq });
  if (list.length > THREAD_WATCH.maxSeenPerAgent) {
    list.splice(0, list.length - THREAD_WATCH.maxSeenPerAgent);
  }
  return true;
}

function pruneSeenAgents(s) {
  if (!s.seen) return;
  const keys = Object.keys(s.seen);
  if (keys.length <= THREAD_WATCH.maxSeenAgents) return;
  const active = new Set(
    Object.values(s.threadWatches ?? {})
      .filter((w) => w.active)
      .map((w) => w.agentId)
  );
  const inactive = keys
    .filter((k) => !active.has(k))
    .map((k) => ({ k, last: s.seen[k]?.at(-1)?.at ?? 0 }))
    .sort((a, b) => a.last - b.last);
  let over = keys.length - THREAD_WATCH.maxSeenAgents;
  for (const { k } of inactive) {
    if (over <= 0) break;
    delete s.seen[k];
    over -= 1;
  }
}

function finalizeTurn(s, w, turnId, status, at) {
  w.resolvedTurns ??= {};
  w.resolvedOrder ??= [];
  if (w.resolvedTurns[turnId]) return false;
  if (w.activeTurns) delete w.activeTurns[turnId];
  const notify = filterAllows(w.filter, status);
  w.resolvedTurns[turnId] = { status, at, notify };
  w.resolvedOrder.push(turnId);
  while (w.resolvedOrder.length > THREAD_WATCH.maxEventsPerThread) {
    const oldest = w.resolvedOrder.shift();
    delete w.resolvedTurns[oldest];
  }
  s.evidence.push({
    at: new Date(at).toISOString(),
    kind: 'thread_watch',
    outcome: status,
    agent: w.agentId.slice(0, 8),
  });
  s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
  return true;
}

/**
 * Thread-level watch service for `paseo.thread_event`.
 *
 * Keeps a live daemon timeline observer for each watched thread regardless of who initiated the turn
 * (other actors, Paseo app, or this gateway). Never retroactively emits turns that finished before
 * watch_thread. Tracks observed activeTurnIds durably so a turn finishing during a disconnect or
 * gateway restart is emitted as "unknown" after lostGraceMs — never guessed as "completed".
 */
export class ThreadWatch extends OutboxEvents {
  constructor(config, { daemon, ...deps } = {}) {
    super(
      {
        outboxFinalRetainMs: THREAD_WATCH.outboxFinalRetainMs,
        outboxMaxEntries: THREAD_WATCH.outboxMaxEntries,
        ...config,
      },
      deps
    );
    this.definition = THREAD_EVENT;
    this.daemon = daemon;
    this.observers = new Map();
    this.observing = new Map();
    this.writes = Promise.resolve();
    this.agentLocks = new Map();
    this.ticking = null;
    this.daemonOk = null;
  }

  #serializeAgent(agentId, fn) {
    const prev = this.agentLocks.get(agentId) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    const cleanup = run
      .then(
        () => {},
        () => {}
      )
      .finally(() => {
        if (this.agentLocks.get(agentId) === cleanup) this.agentLocks.delete(agentId);
      });
    this.agentLocks.set(agentId, cleanup);
    return run;
  }

  async reset() {
    const out = await super.reset();
    for (const o of this.observers.values()) await o.release();
    this.observers.clear();
    await this.state.update((s) => {
      delete s.threadWatches;
      delete s.seen;
      delete s.seenSeq;
    });
    return out;
  }

  async #observe(agentId) {
    const inflight = this.observing.get(agentId);
    if (inflight) return inflight;
    const p = (async () => {
      const have = this.observers.get(agentId);
      const client = await this.daemon.ensure();
      if (have && have.client === client && !have.failed) return have;
      void have?.release();
      const observation = await this.daemon.observeTurns(
        agentId,
        (turnId, status) => {
          const now = this.now();
          this.writes = this.writes
            .then(() =>
              this.state.update((s) => {
                if (recordSeen(s, agentId, turnId, status, now)) activity(s.threadWatches?.[agentId], now);
                pruneSeenAgents(s);
              })
            )
            .catch(() => this.log({ kind: 'thread_watch', outcome: 'state_write_failed' }));
        },
        {
          onTurnStart: (turnId) => {
            const now = this.now();
            this.writes = this.writes
              .then(() =>
                this.state.update((s) => {
                  const w = s.threadWatches?.[agentId];
                  if (!w || !w.active || now < w.createdAt || w.expiresAt <= now) return;
                  if (w.resolvedTurns?.[turnId] || s.seen?.[agentId]?.some((e) => e.turnId === turnId)) return;
                  w.activeTurns ??= {};
                  if (!w.activeTurns[turnId]) {
                    activity(w, now);
                    const keys = Object.keys(w.activeTurns);
                    if (keys.length >= THREAD_WATCH.maxActiveTurnsPerThread) {
                      delete w.activeTurns[keys[0]];
                    }
                    w.activeTurns[turnId] = { firstSeenAt: now, missingSince: null };
                  }
                })
              )
              .catch(() => this.log({ kind: 'thread_watch', outcome: 'state_write_failed' }));
          },
        }
      );
      this.observers.set(agentId, observation);
      return observation;
    })().finally(() => {
      if (this.observing.get(agentId) === p) this.observing.delete(agentId);
    });
    this.observing.set(agentId, p);
    return p;
  }

  async #releaseObserver(agentId) {
    const inflight = this.observing.get(agentId);
    if (inflight) await inflight.catch(() => {});
    const o = this.observers.get(agentId);
    if (!o) return;
    this.observers.delete(agentId);
    await o.release();
  }

  /** Serialized with watch/unwatch so tick() never tears down a concurrently created observer. */
  async #releaseObserverIfInactive(agentId) {
    return this.#serializeAgent(agentId, async () => {
      const s = this.state.read();
      const w = s.threadWatches?.[agentId];
      if (w && w.active && w.expiresAt > this.now()) return;
      await this.#releaseObserver(agentId);
    });
  }

  #view(w, activeTurnId = null) {
    return {
      agent_id: w.agentId,
      filter: w.filter,
      watching: Boolean(w.active),
      active_turn_id: activeTurnId,
      registered_at: new Date(w.createdAt).toISOString(),
      updated_at: new Date(w.updatedAt).toISOString(),
      expires_at: new Date(w.expiresAt).toISOString(),
    };
  }

  // A verified, still running turn may outlive its idle deadline. Recheck
  // periodically without changing the activity timestamp or reviving a stale ID.
  async #protectRunning() {
    const now = this.now();
    const due = Object.values(this.state.read().threadWatches ?? {}).filter((w) =>
      w.active && w.sliding && w.expiresAt <= now && Object.keys(w.activeTurns ?? {}).length);
    for (const old of due) {
      let snap;
      try { snap = await this.daemon.threadSnapshot(old.agentId); } catch { continue; }
      const id = snap?.activeTurnId;
      if (!id || snap.status !== 'running' || snap.archived || !old.activeTurns[id] || snap.requests.some(isUserQuestion)) continue;
      await this.state.update((s) => {
        const w = s.threadWatches?.[old.agentId];
        if (w?.active && w.sliding && w.watchId === old.watchId && w.activeTurns[id] && w.expiresAt <= now) {
          w.expiresAt = now + 60_000;
        }
      });
    }
  }

  // Only probe for stale slots at capacity. A failed lookup never evicts a watch.
  async #makeRoom(agentId) {
    const active = Object.values(this.state.read().threadWatches ?? {}).filter((w) => w.active && w.expiresAt > this.now());
    if (active.length < THREAD_WATCH.maxThreads || active.some((w) => w.agentId === agentId)) return;
    for (const w of active) {
      let snap;
      try {
        snap = await this.daemon.threadSnapshot(w.agentId);
      } catch {
        // Avoid a sequence of timeouts if the daemon went offline during admission.
        return;
      }
      if (snap === null || snap?.archived) {
        await this.end(w.agentId, snap === null ? 'deleted' : 'archived', w.watchId);
        return;
      }
    }
  }

  async watchThread({ agent_id, filter, ttl_ms }, { automatic = false } = {}) {
    if (!this.config.enabled) throw new ToolError('disabled', 'thread watching is off');
    if (!ID_RE.test(agent_id ?? '')) throw new ToolError('invalid_argument', 'agent_id must be an exact full ID');
    if (!THREAD_FILTERS.includes(filter)) {
      throw new ToolError('invalid_argument', 'filter must be needs_user or every_turn');
    }
    await this.#protectRunning();
    await this.#makeRoom(agent_id);
    const sliding = automatic && ttl_ms == null;
    const ttl = sliding ? THREAD_WATCH.idleMs
      : Math.min(THREAD_WATCH.maxTtlMs, Math.max(THREAD_WATCH.minTtlMs, ttl_ms ?? THREAD_WATCH.defaultTtlMs));
    return this.#serializeAgent(agent_id, async () => {
      // Snapshot baseline seenSeq BEFORE attaching observer so already-finished turns are never replayed.
      await this.writes;
      const baselineSeq = await this.state.update((s) => s.seenSeq ?? 0);
      let snap;
      let createdObserver = !this.observers.has(agent_id);
      try {
        await this.#observe(agent_id);
        snap = await this.daemon.threadSnapshot(agent_id);
        if (snap?.archived) throw new ToolError('archived', 'thread is archived');
        if (!snap) throw new ToolError('not_found', 'thread not found or not permitted');
      } catch (e) {
        if (createdObserver) await this.#releaseObserver(agent_id);
        if (e instanceof ToolError) throw e;
        throw new ToolError('backend_error', 'cannot observe thread; watch was not registered');
      }
      await this.writes;
      let watch;
      try {
        watch = await this.state.update((s) => {
          const now = this.now();
          s.threadWatches ??= {};
          // Mark any expired watches inactive and prune stale inactive records before enforcing maxThreads.
          for (const [k, w] of Object.entries(s.threadWatches)) {
            if (w.active && w.expiresAt <= now) {
              deactivate(w, 'expired', now);
            }
            if (!w.active && k !== agent_id && (w.unwatchedAt ?? w.updatedAt ?? 0) < now - THREAD_WATCH.replayMs) {
              delete s.threadWatches[k];
            }
          }
          const existing = s.threadWatches[agent_id];
          if (existing && existing.active) {
            if (automatic) return { ...existing };
            existing.sliding = false;
            existing.automatic = false;
            existing.filter = filter;
            existing.updatedAt = now;
            existing.expiresAt = now + ttl;
            for (const r of Object.values(existing.resolvedTurns ?? {})) {
              if (!filterAllows(filter, r.status)) r.notify = false;
            }
            if (snap.activeTurnId && !existing.resolvedTurns?.[snap.activeTurnId]) {
              existing.activeTurns ??= {};
              existing.activeTurns[snap.activeTurnId] ??= { firstSeenAt: now, missingSince: null };
            }
            return { ...existing };
          }
          const activeCount = Object.values(s.threadWatches).filter((w) => w.active).length;
          if (activeCount >= THREAD_WATCH.maxThreads) {
            throw new ToolError('limit_reached', 'too many watched threads');
          }
          const activeTurns = {};
          if (snap.activeTurnId) {
            activeTurns[snap.activeTurnId] = { firstSeenAt: now, missingSince: null };
          }
          const created = {
            agentId: agent_id,
            watchId: randomUUID(),
            automatic, sliding,
            ...(sliding ? { lastActivityAt: now } : {}),
            filter,
            active: true,
            createdAt: now,
            updatedAt: now,
            expiresAt: now + ttl,
            unwatchedAt: null,
            cursorSeq: baselineSeq,
            activeTurns,
            resolvedTurns: {},
            resolvedOrder: [],
          };
          s.threadWatches[agent_id] = created;
          s.evidence.push({
            at: new Date(now).toISOString(),
            kind: 'thread_watch',
            outcome: 'watched',
            agent: agent_id.slice(0, 8),
          });
          s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
          return { ...created };
        });
      } catch (e) {
        if (createdObserver) await this.#releaseObserver(agent_id);
        throw e;
      }
      this.log({ kind: 'thread_watch', outcome: 'watched', agent: agent_id.slice(0, 8), filter });
      return this.#view(watch, snap.activeTurnId);
    });
  }

  async unwatchThread({ agent_id }) {
    if (!this.config.enabled) throw new ToolError('disabled', 'thread watching is off');
    if (!ID_RE.test(agent_id ?? '')) throw new ToolError('invalid_argument', 'agent_id must be an exact full ID');
    return this.#serializeAgent(agent_id, async () => {
      const { wasWatching, unwatchedAt } = await this.state.update((s) => {
        const now = this.now();
        const w = s.threadWatches?.[agent_id];
        const was = Boolean(w && w.active);
        if (w) {
          deactivate(w, 'unwatched', now);
          w.unwatchedAt = now;
        }
        if (was) {
          s.evidence.push({
            at: new Date(now).toISOString(),
            kind: 'thread_watch',
            outcome: 'unwatched',
            agent: agent_id.slice(0, 8),
          });
          s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
        }
        return { wasWatching: was, unwatchedAt: now };
      });
      await this.#releaseObserver(agent_id);
      this.log({ kind: 'thread_watch', outcome: wasWatching ? 'unwatched' : 'not_watching', agent: agent_id.slice(0, 8) });
      return {
        agent_id,
        watching: false,
        was_watching: wasWatching,
        unwatched_at: new Date(unwatchedAt).toISOString(),
      };
    });
  }

  async end(agentId, reason, watchId) {
    return this.#serializeAgent(agentId, async () => {
      const ended = await this.state.update((s) => {
        const w = s.threadWatches?.[agentId];
        if (!w?.active || (watchId && w.watchId !== watchId)) return false;
        if (reason === 'not_sent' && !w.automatic) return false;
        deactivate(w, reason, this.now());
        return true;
      });
      if (ended) await this.#releaseObserver(agentId);
      if ((ended || !watchId) && (reason === 'archived' || reason === 'deleted')) {
        await this.onClosed?.(agentId, reason);
      }
    });
  }

  async isWatched(agentId) {
    const s = this.state.read();
    const w = s.threadWatches?.[agentId];
    return Boolean(w && w.active && w.expiresAt > this.now());
  }

  async hasActiveWatches() {
    const s = this.state.read();
    const now = this.now();
    return Object.values(s.threadWatches ?? {}).some((w) => w.active && (w.expiresAt > now || (w.sliding && Object.keys(w.activeTurns ?? {}).length)));
  }

  async getSeenTurn(agentId, turnId) {
    await this.writes;
    const s = this.state.read();
    const hit = s.seen?.[agentId]?.find((e) => e.turnId === turnId);
    if (hit) return { turnId: hit.turnId, status: hit.status, at: hit.at };
    const res = s.threadWatches?.[agentId]?.resolvedTurns?.[turnId];
    if (res) return { turnId, status: res.status, at: res.at };
    return null;
  }

  tick() {
    this.ticking ??= this.#tick().finally(() => {
      this.ticking = null;
    });
    return this.ticking;
  }

  async #tick() {
    if (!this.config.enabled) return;
    await this.writes;

    await this.#protectRunning();
    // Expire elapsed watches and snapshot active ones with their generation watchId.
    const activeEntries = await this.state.update((s) => {
      const now = this.now();
      const out = [];
      for (const w of Object.values(s.threadWatches ?? {})) {
        if (!w.active) continue;
        if (w.expiresAt <= now) {
          deactivate(w, 'expired', now);
          s.evidence.push({
            at: new Date(now).toISOString(),
            kind: 'thread_watch',
            outcome: 'expired',
            agent: w.agentId.slice(0, 8),
          });
          s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
          continue;
        }
        out.push({ agentId: w.agentId, watchId: w.watchId, filter: w.filter });
      }
      return out;
    });

    const activeIds = new Set(activeEntries.map((e) => e.agentId));
    for (const [agentId] of [...this.observers]) {
      if (!activeIds.has(agentId)) await this.#releaseObserverIfInactive(agentId);
    }

    const pendingQuestions = []; // { agentId, watchId, turnId, questionId }

    for (const { agentId, watchId } of activeEntries) {
      let snap = null;
      let agentMissing = false;
      try {
        try {
          await this.#observe(agentId);
        } catch (obsErr) {
          // Real daemons may reject timeline subscription for a deleted agent; distinguish missing from unreachable.
          const probe = await this.daemon.threadSnapshot(agentId);
          if (probe === null || probe?.archived) {
            snap = probe;
            agentMissing = probe === null;
            this.daemonOk = true;
          } else {
            throw obsErr;
          }
        }
        if (!agentMissing && !snap?.archived) {
          // Re-verify watch wasn't unwatched while awaiting observeTurns.
          const still = (() => {
            const w = this.state.read().threadWatches?.[agentId];
            return Boolean(w && w.active && w.watchId === watchId && w.expiresAt > this.now());
          })();
          if (!still) {
            await this.#releaseObserverIfInactive(agentId);
            continue;
          }
          snap = await this.daemon.threadSnapshot(agentId);
          agentMissing = snap === null;
          this.daemonOk = true;
        }
      } catch {
        this.daemonOk = false; // unverified: decide nothing from daemon state, only from already stored events
      }

      if (agentMissing || snap?.archived) {
        await this.end(agentId, agentMissing ? 'deleted' : 'archived', watchId);
        continue;
      }
      await this.writes;
      const now = this.now();
      const stillAfter = await this.state.update((s) => {
        const w = s.threadWatches?.[agentId];
        if (!w || !w.active || w.watchId !== watchId || w.expiresAt <= now) return false;

        if (snap && w.sliding) {
          const pending = snap.requests.filter(isUserQuestion).map((q) => q.id);
          const previous = new Set(w.pendingIds ?? []);
          if (pending.some((id) => !previous.has(id))) activity(w, now);
          w.pendingIds = pending;
        }

        // 1. Process all newly seen terminal turns with seq > cursorSeq.
        const seenList = s.seen?.[agentId] ?? [];
        let maxSeq = w.cursorSeq ?? 0;
        for (const e of seenList) {
          if (typeof e.seq !== 'number' || e.seq <= (w.cursorSeq ?? 0)) continue;
          if (e.seq > maxSeq) maxSeq = e.seq;
          if (!TURN_STATUSES.has(e.status)) continue;
          finalizeTurn(s, w, e.turnId, e.status, e.at);
        }
        w.cursorSeq = maxSeq;

        // 2. Record currently observed activeTurnId from snapshot (unless already finalized).
        if (snap && this.daemonOk !== false && snap.activeTurnId) {
          const tid = snap.activeTurnId;
          const alreadySeen = seenList.find((e) => e.turnId === tid && (e.seq === null || e.seq > (w.cursorSeq ?? 0)));
          if (alreadySeen) {
            finalizeTurn(s, w, tid, alreadySeen.status, alreadySeen.at);
          } else if (!w.resolvedTurns?.[tid]) {
            w.activeTurns ??= {};
            if (!w.activeTurns[tid]) {
              activity(w, now);
              const keys = Object.keys(w.activeTurns);
              if (keys.length >= THREAD_WATCH.maxActiveTurnsPerThread) delete w.activeTurns[keys[0]];
              w.activeTurns[tid] = { firstSeenAt: now, missingSince: null };
            } else {
              w.activeTurns[tid].missingSince = null;
            }
          }
        }

        // 3. Reconcile tracked activeTurns that are no longer running without a terminal event.
        if (w.activeTurns) {
          for (const [turnId, info] of Object.entries(w.activeTurns)) {
            if (w.resolvedTurns?.[turnId]) {
              delete w.activeTurns[turnId];
              continue;
            }
            const seenEntry = seenList.find((e) => e.turnId === turnId && (e.seq === null || e.seq > (w.cursorSeq ?? 0)));
            if (seenEntry) {
              finalizeTurn(s, w, turnId, seenEntry.status, seenEntry.at);
              continue;
            }
            if (this.daemonOk === false) continue;
            const over = snap && snap.activeTurnId !== turnId && (snap.activeTurnId !== null || snap.status !== 'running');
            if (!over) {
              info.missingSince = null;
              continue;
            }
            info.missingSince ??= now;
            if (now - info.missingSince >= this.config.lostGraceMs) {
              finalizeTurn(s, w, turnId, 'unknown', now);
              recordSeen(s, agentId, turnId, 'unknown', now, { assignSeq: false });
              pruneSeenAgents(s);
            }
          }
        }
        return true;
      });

      if (!stillAfter) {
        await this.#releaseObserverIfInactive(agentId);
        continue;
      }

      // 4. Collect currently pending user questions (tool permissions excluded in v1).
      if (snap && this.daemonOk !== false && !snap.archived) {
        for (const q of snap.requests.filter(isUserQuestion)) {
          pendingQuestions.push({ agentId, watchId, turnId: snap.activeTurnId ?? null, questionId: q.id });
        }
      }
    }

    await this.writes;
    await this.#notify(pendingQuestions);
  }

  async #notify(pendingQuestions) {
    if (!(await this.subscribers()).length) return;
    // Keep outbox entries for still-pending questions alive BEFORE any turn deliver() can prune them.
    if (pendingQuestions.length) {
      await this.keepOutboxAlive(pendingQuestions.map((q) => threadQuestionEventId(q.agentId, q.questionId)));
    }
    // Deliver turn-end events for active watched threads within bounded replay window.
    const s = this.state.read();
    const now = this.now();
    const dueTurns = [];
    for (const w of Object.values(s.threadWatches ?? {})) {
      if (!w.active || w.expiresAt <= now) continue;
      for (const turnId of w.resolvedOrder ?? []) {
        const r = w.resolvedTurns?.[turnId];
        if (!r || !r.notify) continue;
        if (r.at < now - THREAD_WATCH.replayMs) continue;
        if (!filterAllows(w.filter, r.status)) continue;
        dueTurns.push({ agentId: w.agentId, watchId: w.watchId, turnId, status: r.status, at: r.at });
      }
    }

    for (const item of dueTurns) {
      await this.deliver(
        threadTurnEventId(item.agentId, item.turnId),
        {
          agentId: item.agentId,
          turnId: item.turnId,
          status: item.status,
          category: categoryFor(item.status),
        },
        {
          occurrence: ['turn', item.turnId],
          timestamp: new Date(item.at).toISOString(),
          stillWanted: (s) => {
            const w = s.threadWatches?.[item.agentId];
            return Boolean(w && w.active && w.watchId === item.watchId && w.expiresAt > this.now() && filterAllows(w.filter, item.status));
          },
        }
      );
    }

    // Deliver currently pending questions only; if answered before tick/retry, they are not in pendingQuestions.
    for (const q of pendingQuestions) {
      await this.deliver(
        threadQuestionEventId(q.agentId, q.questionId),
        {
          agentId: q.agentId,
          turnId: q.turnId,
          status: 'question',
          category: 'needs_user',
        },
        {
          occurrence: ['question', q.questionId],
          stillWanted: (s) => {
            const w = s.threadWatches?.[q.agentId];
            return Boolean(w && w.active && w.watchId === q.watchId && w.expiresAt > this.now() && filterAllows(w.filter, 'question'));
          },
        }
      );
    }
  }

  async status() {
    const base = await super.status();
    const watched_threads = await this.state.update((s) => {
      const now = this.now();
      return Object.values(s.threadWatches ?? {}).filter((w) => w.active && w.expiresAt > now).length;
    });
    return { ...base, watched_threads };
  }

  async close() {
    await this.ticking?.catch(() => {});
    for (const o of this.observers.values()) await o.release();
    this.observers.clear();
    await this.writes;
  }
}
