import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { CallbackError, parseCallback, postCallback, signedHeaders } from './net.js';

export const PRINCIPAL = 'local-operator';
export const LIMITS = {
  defaultTtlMs: 15 * 60_000, minTtlMs: 60_000, maxTtlMs: 60 * 60_000,
  maxSubscriptions: 3, verifyCacheMs: 10 * 60_000, verifyWindowMs: 10 * 60_000, maxVerificationsPerWindow: 10,
  rotationMs: 5 * 60_000, maxAttempts: 5, inflightMs: 30_000, maxEvidence: 100,
};
export const RETRY = { maxAttempts: LIMITS.maxAttempts, baseDelayMs: 5000, retainMs: 30 * 24 * 3600_000, maxEntries: 500 };
const FINAL = new Set(['delivered', 'gone', 'too_large']);

export class RpcError extends Error {
  constructor(code, message, data) {
    super(message);
    this.code = code;
    this.data = data;
  }
}
const invalid = (m) => new RpcError(-32602, m);
const callbackFailed = (reason) => new RpcError(-32015, 'CallbackEndpointError', { reason });
const sha = (s) => createHash('sha256').update(s).digest('hex');
const empty = () => ({ version: 1, stopped: false, subscriptions: {}, verified: {}, verifications: [], event: null, deliveries: {}, evidence: [] });

/**
 * Owner-only state (dir 0700, file 0600). Holds callback URLs, signing secrets and watch state;
 * nothing from it is ever printed except sanitized evidence.
 * Preserves `canary.json` filename for compatibility with existing gateway state directories.
 */
export class State {
  constructor(dir) {
    this.dir = dir;
    this.file = join(dir, 'canary.json');
    this.lock = `${this.file}.lock`;
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  }

  #load() {
    try {
      // Windows has no POSIX mode bits (always reported as group/other accessible); its ACLs apply instead.
      if (process.platform !== 'win32' && statSync(this.file).mode & 0o077) throw new Error('event state is not owner-only; refusing to use it');
      return JSON.parse(readFileSync(this.file, 'utf8'));
    } catch (e) {
      if (e.code === 'ENOENT') return empty();
      throw e;
    }
  }

  /** Lock-free read-only snapshot (safe against atomic renameSync writers; never creates or mutates files). */
  read() {
    return this.#load();
  }

  /** Cross-process critical section: fresh read, synchronous mutation, atomic write. */
  async update(fn) {
    const end = Date.now() + 5000;
    let fd;
    for (;;) {
      try {
        fd = openSync(this.lock, 'wx', 0o600);
        break;
      } catch (e) {
        if (e.code !== 'EEXIST') throw e;
        try { if (Date.now() - statSync(this.lock).mtimeMs > 30_000) unlinkSync(this.lock); } catch { /* released meanwhile */ }
        if (Date.now() > end) throw new Error('event state is locked');
        await new Promise((r) => setTimeout(r, 20));
      }
    }
    try {
      const s = this.#load();
      const out = fn(s);
      const tmp = `${this.file}.tmp-${process.pid}`;
      writeFileSync(tmp, JSON.stringify(s), { mode: 0o600 });
      const t = openSync(tmp, 'r+'); // Windows refuses fsync on a read-only handle
      fsyncSync(t);
      closeSync(t);
      renameSync(tmp, this.file);
      return out;
    } finally {
      closeSync(fd);
      unlinkSync(this.lock);
    }
  }
}

const record = (s, now, kind, outcome, extra = {}) => {
  s.evidence.push({ at: new Date(now).toISOString(), kind, outcome, ...extra });
  s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
};
const prune = (s, now) => {
  for (const [id, sub] of Object.entries(s.subscriptions)) if (sub.expiresAt <= now) { delete s.subscriptions[id]; record(s, now, 'subscription', 'expired', { sub: id.slice(0, 12) }); }
  for (const [k, until] of Object.entries(s.verified)) if (until <= now) delete s.verified[k];
  s.verifications = s.verifications.filter((t) => t > now - LIMITS.verifyWindowMs);
};

function validSecret(secret) {
  if (typeof secret !== 'string' || !secret.startsWith('whsec_')) return false;
  const b64 = secret.slice(6);
  const key = Buffer.from(b64, 'base64');
  return key.toString('base64') === b64 && key.length >= 24 && key.length <= 64;
}

const subscriptionId = (url, name) => `sub_${sha(JSON.stringify([PRINCIPAL, url, name, {}])).slice(0, 32)}`;

/** Deterministic identity: principal + callback + event + (canonical, empty) arguments. */
function identify(params, allowedHosts, eventName) {
  if (params?.name !== eventName) throw invalid('unknown event');
  const args = params.arguments ?? {};
  if (typeof args !== 'object' || args === null || Array.isArray(args) || Object.keys(args).length) throw invalid('this event takes no arguments');
  if (params.delivery?.mode !== 'webhook' || typeof params.delivery.url !== 'string') throw invalid('delivery must be a webhook with a url');
  let url = params.delivery.url;
  if (allowedHosts) {
    try { url = parseCallback(url, allowedHosts).href; } catch (e) { throw callbackFailed(e.reason); }
  } else if (URL.canParse(url)) url = new URL(url).href; // unsubscribe: stopping must work even if the host was delisted
  return { url, id: subscriptionId(url, eventName), urlKey: sha(JSON.stringify([PRINCIPAL, url])) };
}

/** Observed MCP Events base with webhook verification, secret rotation and a durable outbox. */
export class OutboxEvents {
  constructor(config, { post = postCallback, now = Date.now, log = () => {} } = {}) {
    this.definition = null;
    this.config = config;
    this.eventIdPrefix = config.eventIdPrefix ?? '';
    this.state = new State(config.stateDir);
    this.post = (req) => post(req, { allowedHosts: config.allowedHosts });
    this.now = now;
    this.log = log;
  }

  async #note(kind, outcome, extra) {
    this.log({ kind, outcome, ...extra });
    await this.state.update((s) => record(s, this.now(), kind, outcome, extra));
  }

  async discovered(method) {
    await this.#note('discovery', method);
  }

  async subscribe(params) {
    const { url, id, urlKey } = identify(params, this.config.allowedHosts, this.definition.name);
    const { secret } = params.delivery;
    if (!validSecret(secret)) throw invalid('delivery.secret must be whsec_ + base64 of 24-64 bytes');
    const { ttlMs } = params;
    if (ttlMs !== undefined && ttlMs !== null && !(Number.isFinite(ttlMs) && ttlMs > 0)) throw invalid('ttlMs must be a positive number or null');
    if (params.cursor !== undefined && params.cursor !== null) throw invalid('this event has no replay; cursor must be null');
    const ttl = ttlMs === null ? LIMITS.maxTtlMs : Math.min(LIMITS.maxTtlMs, Math.max(LIMITS.minTtlMs, ttlMs ?? LIMITS.defaultTtlMs));
    const sub = id.slice(0, 12);
    const admit = (s) => {
      if (s.stopped) throw invalid('events stopped');
      if (!s.subscriptions[id] && Object.keys(s.subscriptions).length >= LIMITS.maxSubscriptions) throw invalid('subscription limit reached');
    };

    const cached = await this.state.update((s) => {
      prune(s, this.now());
      admit(s);
      if (s.verified[urlKey]) return true;
      if (s.verifications.length >= LIMITS.maxVerificationsPerWindow) throw callbackFailed('rate_limited');
      s.verifications.push(this.now());
      return false;
    });
    if (!cached) await this.#verify(url, secret, id);

    const expiresAt = await this.state.update((s) => {
      const now = this.now();
      admit(s);
      const old = s.subscriptions[id];
      const rotated = old && old.secret !== secret;
      s.subscriptions[id] = {
        url, secret, expiresAt: now + ttl,
        previous: rotated ? { secret: old.secret, until: now + LIMITS.rotationMs } : old?.previous ?? null,
      };
      if (!cached) s.verified[urlKey] = now + LIMITS.verifyCacheMs;
      record(s, now, 'subscribe', old ? 'refreshed' : 'created', { sub });
      return now + ttl;
    });
    this.log({ kind: 'subscribe', outcome: 'ok', sub });
    return { id, refreshBefore: new Date(expiresAt).toISOString(), cursor: null, truncated: false };
  }

  async #verify(url, secret, id) {
    const sub = id.slice(0, 12);
    const challenge = randomBytes(32).toString('base64url');
    const body = JSON.stringify({ type: 'verification', challenge });
    const headers = signedHeaders({ id: `msg_verification_${randomBytes(12).toString('hex')}`, secrets: [secret], body, subscriptionId: id, now: this.now() });
    let reason = null;
    try {
      const res = await this.post({ url, headers, body });
      if (res.status < 200 || res.status >= 300) reason = 'http_error';
      else {
        let echoed;
        try { echoed = JSON.parse(res.body).challenge; } catch { /* not JSON */ }
        const a = Buffer.from(String(echoed));
        const b = Buffer.from(challenge);
        if (a.length !== b.length || !timingSafeEqual(a, b)) reason = 'challenge_failed';
      }
    } catch (e) {
      reason = e instanceof CallbackError ? e.reason : 'connection_failed';
    }
    await this.#note('verification', reason ?? 'ok', { sub });
    if (reason) throw callbackFailed(reason);
  }

  async unsubscribe(params) {
    const { id } = identify(params, null, this.definition.name);
    const existed = await this.state.update((s) => {
      const had = Boolean(s.subscriptions[id]);
      delete s.subscriptions[id];
      record(s, this.now(), 'unsubscribe', had ? 'removed' : 'not_found', { sub: id.slice(0, 12) });
      return had;
    });
    this.log({ kind: 'unsubscribe', outcome: existed ? 'removed' : 'not_found' });
    return {};
  }

  async stop() {
    return this.state.update((s) => {
      s.stopped = true;
      s.subscriptions = {};
      s.verified = {};
      record(s, this.now(), 'control', 'stopped');
      return { stopped: true };
    });
  }

  async reset() {
    return this.state.update((s) => {
      Object.assign(s, empty());
      delete s.outbox;
      delete s.observed;
      record(s, this.now(), 'control', 'reset');
      return { reset: true };
    });
  }

  async subscribers() {
    const s = this.state.read();
    const now = this.now();
    return s.stopped ? [] : Object.entries(s.subscriptions).filter(([, v]) => v.expiresAt > now).map(([id]) => id);
  }

  /**
   * Keep existing outbox entries for still-live recurring events (e.g. pending questions) from being
   * pruned while they remain active, using a throttled batched write. Once an event is no longer
   * passed here, its entry ages out and is pruned normally.
   */
  async keepOutboxAlive(eventIds) {
    if (!eventIds.length) return;
    const subs = await this.subscribers();
    if (!subs.length) return;
    const retainMs = this.config.outboxRetainMs ?? RETRY.retainMs;
    const finalRetainMs = this.config.outboxFinalRetainMs ?? retainMs;
    const refreshAfterMs = Math.max(60_000, Math.floor(Math.min(retainMs, finalRetainMs) / 4));
    const fullIds = eventIds.map((id) => this.eventIdPrefix + id);
    const snap = this.state.read();
    const nowSnap = this.now();
    const keysToRefresh = [];
    for (const subId of subs) {
      for (const eid of fullIds) {
        const key = `${subId}|${eid}`;
        const prev = snap.outbox?.[key];
        if (prev && (typeof prev.seenAt !== 'number' || nowSnap - prev.seenAt >= refreshAfterMs)) {
          keysToRefresh.push(key);
        }
      }
    }
    if (!keysToRefresh.length) return;
    await this.state.update((s) => {
      const now = this.now();
      for (const key of keysToRefresh) {
        const entry = s.outbox?.[key];
        if (entry) entry.seenAt = now;
      }
    });
  }

  /**
   * At most one attempt per subscription per call. `timestamp` defaults to when the event was first
   * queued. `stillWanted(state)` is re-checked under the lock immediately before each attempt.
   */
  async deliver(eventId, data, { timestamp, occurrence, stillWanted = () => true } = {}) {
    const fullEventId = this.eventIdPrefix + eventId;
    const retainMs = this.config.outboxRetainMs ?? RETRY.retainMs;
    const finalRetainMs = this.config.outboxFinalRetainMs ?? retainMs;
    const maxEntries = this.config.outboxMaxEntries ?? RETRY.maxEntries;
    for (const id of await this.subscribers()) {
      const key = `${id}|${fullEventId}`;
      // Fast lock-free skip when already final, exhausted, or in retry backoff (avoids fsync churn).
      const snap = this.state.read();
      const prev = snap.outbox?.[key];
      const nowSnap = this.now();
      if (prev && (prev.final || prev.attempts >= RETRY.maxAttempts || prev.nextAt > nowSnap)) continue;

      // One gateway poll per target, thread first. The owning outbox persists
      // the route before POST. A lost HTTP response must retry on that route.
      const url = snap.subscriptions[id]?.url;
      const route = occurrence && url && this.peers
        ? sha(JSON.stringify([url, data.agentId, ...occurrence])) : null;
      if (route && !prev) {
        const claimed = (state) => Object.values(state.outbox ?? {}).some((e) => e.route === route);
        if (claimed(snap) || this.peers.some((peer) => {
          const state = peer.state.read();
          if (claimed(state)) return true;
          // Older outboxes have no route digest. Reconstruct their exact keys.
          const sub = subscriptionId(url, peer.definition.name);
          return peer.eventIdsFor(state, data.agentId, occurrence).some((eid) =>
            state.outbox?.[`${sub}|${peer.eventIdPrefix}${eid}`]?.attempts > 0);
        })) continue;
      }
      let droppedFull = false;
      const job = await this.state.update((s) => {
        const now = this.now();
        const target = s.subscriptions[id];
        if (s.stopped || !target || target.expiresAt <= now || !stillWanted(s)) return null;
        s.outbox ??= {};
        for (const [k, e] of Object.entries(s.outbox)) {
          if (k === key) continue;
          const ttl = e.final ? finalRetainMs : retainMs;
          if (e.seenAt < now - ttl) delete s.outbox[k];
        }
        if (!s.outbox[key] && Object.keys(s.outbox).length >= maxEntries) {
          droppedFull = true;
          record(s, now, 'deliver', 'outbox_full', { sub: id.slice(0, 12), event: fullEventId.slice(0, 20) });
          return null;
        }
        const entry = (s.outbox[key] ??= { at: new Date(now).toISOString(), attempts: 0, nextAt: 0, final: null });
        if (route) entry.route = route;
        entry.seenAt = now;
        if (entry.final || entry.attempts >= RETRY.maxAttempts || entry.nextAt > now) return null;
        entry.attempts += 1;
        entry.nextAt = now + Math.max(LIMITS.inflightMs, RETRY.baseDelayMs * 2 ** (entry.attempts - 1));
        return { target, at: entry.at };
      });
      if (droppedFull) {
        this.log({ kind: 'deliver', outcome: 'outbox_full', sub: id.slice(0, 12), event: fullEventId.slice(0, 20) });
        continue;
      }
      if (!job) continue;
      const { target } = job;
      const body = JSON.stringify({ eventId: fullEventId, name: this.definition.name, timestamp: timestamp ?? job.at, data, cursor: null });
      const secrets = [target.secret, ...(target.previous?.until > this.now() ? [target.previous.secret] : [])];
      let status = null;
      let outcome;
      try {
        ({ status } = await this.post({ url: target.url, headers: signedHeaders({ id: fullEventId, secrets, body, subscriptionId: id, now: this.now() }), body }));
        outcome = status >= 200 && status < 300 ? 'delivered' : status === 410 ? 'gone' : status === 413 ? 'too_large' : 'http_error';
      } catch (e) {
        outcome = e instanceof CallbackError ? e.reason : 'connection_failed';
      }
      const extra = { sub: id.slice(0, 12), event: fullEventId.slice(0, 20), ...(status ? { status } : {}) };
      await this.state.update((s) => {
        const entry = s.outbox?.[key];
        if (entry) {
          if (FINAL.has(outcome)) entry.final = outcome;
          else entry.nextAt = this.now() + RETRY.baseDelayMs * 2 ** (entry.attempts - 1);
          extra.attempt = entry.attempts;
        }
        if (outcome === 'gone') delete s.subscriptions[id];
        s.evidence.push({ at: new Date(this.now()).toISOString(), kind: 'deliver', outcome, ...extra });
        s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
      });
      this.log({ kind: 'deliver', outcome, ...extra });
    }
  }

  /** Sanitized status: no callback URL, secret or request ID. */
  async status() {
    return this.state.update((s) => {
      prune(s, this.now());
      const outbox = Object.values(s.outbox ?? {}).reduce((n, e) => {
        const k = e.final ?? (e.attempts >= RETRY.maxAttempts ? 'exhausted' : 'unsent');
        n[k] = (n[k] ?? 0) + 1;
        return n;
      }, {});
      return { stopped: s.stopped, active_subscriptions: Object.keys(s.subscriptions).length, evidence: s.evidence, outbox };
    });
  }
}
