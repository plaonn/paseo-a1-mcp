// Opt-in events for a pull request that the Paseo daemon already tracks on one workspace.
// This never calls a forge, receives no webhook, never registers an agent-side watch and
// never sends anything to an agent: it compares what the daemon's native workspace
// subscription pushes (and, where nothing is pushed, its cached value) and tells the
// subscribed assistant, which decides what to do. All of its work runs beside the turn and
// attention monitors: nothing here is awaited by them.
import { randomUUID } from 'node:crypto';
import { LIMITS, OutboxEvents } from '../events/base.js';
import { ID_RE } from '../config.js';
import { withTimeout } from '../daemon.js';
import { ToolError } from '../tools.js';
import { changeRequestView, hash, identityOf, publicPullRequest } from './view.js';

export const CHANGE_REQUEST_EVENT = {
  name: 'paseo.change_request',
  description:
    'A pull request watched via watch_change_request: checks reported success or failure, it was closed or merged, or Paseo stopped tracking it. No titles, check names or log text. When nativeWatch is not "none", an agent may already have been woken by Paseo itself: do not start duplicate work.',
  delivery: ['webhook'],
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  payloadSchema: {
    type: 'object',
    properties: {
      workspaceId: { type: 'string' },
      repo: { type: 'string' },
      number: { type: 'integer' },
      kind: { type: 'string', enum: ['checks', 'state', 'tracking_lost'] },
      reason: { type: ['string', 'null'] },
      state: { type: 'string', enum: ['open', 'closed', 'merged', 'unknown'] },
      headSha: { type: ['string', 'null'] },
      headReappeared: { type: 'boolean' },
      checksStatus: { type: 'string', enum: ['none', 'pending', 'success', 'failure', 'unknown'] },
      checksSettled: { type: 'boolean' },
      nativeWatch: { type: 'string', enum: ['present', 'seen_earlier', 'none', 'unknown'] },
    },
    required: ['workspaceId', 'repo', 'number', 'kind', 'reason', 'state', 'headSha', 'headReappeared', 'checksStatus', 'checksSettled', 'nativeWatch'],
    additionalProperties: false,
  },
};

export const CHANGE_REQUEST_WATCH = {
  defaultTtlMs: 7 * 24 * 3600_000,
  maxTtlMs: 30 * 24 * 3600_000,
  minTtlMs: LIMITS.minTtlMs,
  // How long the daemon must keep reporting "no pull request" before tracking counts as lost.
  untrackedGraceMs: 60_000,
  maxWatches: 20,
  maxHeads: 50,
  // Workspaces observed at once; the rest wait with only their newest value.
  maxConcurrency: 4,
  // Cached reads for a workspace the daemon pushes nothing for, or whose subscription failed.
  fallbackReadMs: 60_000,
  // After a cached read or the daemon identity check failed.
  retryReadMs: 5_000,
};

export const changeRequestEventId = (workspaceId, identity) => `evt_cr_${hash([workspaceId, identity])}`;

const removed = (w) => !w || Boolean(w.archivedAt || w.archivingAt);
// The parts of a descriptor an observation depends on. The daemon also pushes on every
// agent status change, which needs no work here.
const relevant = (w) => hash([removed(w), w.background === true, w.workspaceKind, w.githubRuntime ?? null]);
// The daemon refreshes, and therefore pushes, only for foreground git workspaces.
const pushes = (workspace) => workspace.background !== true && workspace.workspaceKind !== 'directory';
const limitations = (workspace) => [
  'daemon_cache_without_refresh_time',
  ...(workspace && !pushes(workspace) ? ['background_or_directory_workspace_may_not_be_refreshed'] : []),
];

export class ChangeRequestWatch extends OutboxEvents {
  constructor(config, { daemon, verify, ...deps } = {}) {
    super(config, deps);
    this.definition = CHANGE_REQUEST_EVENT;
    this.daemon = daemon;
    this.verify = verify ?? (() => daemon.ensure());
    this.holds = new Map(); // workspaceId -> daemon subscription
    this.tokens = new Map(); // workspaceId -> owner of the current subscription's callbacks
    this.locks = new Map();
    this.inbox = new Map(); // workspaceId -> newest unprocessed input (bounded by watches)
    this.running = new Map(); // workspaceId -> observation job
    this.due = new Map(); // workspaceId -> { readAt, holdAt }
    this.judged = new Map(); // workspaceId -> the relevant part last judged
    this.notifying = null;
    this.notifyAgain = false;
    this.closed = false;
  }

  get #timeoutMs() {
    return this.daemon.config.readTimeoutMs;
  }

  #verify() {
    return withTimeout(Promise.resolve().then(() => this.verify()), this.#timeoutMs, 'daemon identity');
  }

  #serialize(workspaceId, fn) {
    const run = (this.locks.get(workspaceId) ?? Promise.resolve()).then(fn, fn);
    const tail = run.then(() => {}, () => {}).finally(() => {
      if (this.locks.get(workspaceId) === tail) this.locks.delete(workspaceId);
    });
    this.locks.set(workspaceId, tail);
    return run;
  }

  async #read(workspaceId) {
    try {
      await this.#verify();
      return await this.daemon.workspaceSnapshot(workspaceId);
    } catch (e) {
      if (e instanceof ToolError) throw e;
      throw new ToolError('backend_error', 'paseo backend failure; pull request state is unknown');
    }
  }

  async #native(workspaceId, url) {
    try {
      return await withTimeout(this.daemon.nativeChangeRequestWatchers(workspaceId, url), this.#timeoutMs, 'native watch lookup');
    } catch {
      return { state: 'unknown', agentIds: [] };
    }
  }

  async #hold(workspaceId) {
    const held = this.holds.get(workspaceId);
    const client = await this.daemon.ensure();
    if (held && held.client === client && !held.failed) return;
    this.holds.delete(workspaceId);
    void held?.release();
    const token = {};
    this.tokens.set(workspaceId, token);
    const current = () => this.tokens.get(workspaceId) === token && !this.closed;
    const hold = await this.daemon.holdWorkspaceTracking(workspaceId, {
      onWorkspace: (workspace) => current() && this.#offer(workspaceId, { workspace }),
      onAmbiguous: () => current() && this.#offer(workspaceId, { read: true }),
    });
    if (!current()) return void hold.release();
    this.holds.set(workspaceId, hold);
  }

  // Never waits for the daemon: a hung unsubscribe must not hold a lock or a slot.
  #release(workspaceId) {
    const held = this.holds.get(workspaceId);
    this.holds.delete(workspaceId);
    this.tokens.delete(workspaceId);
    this.inbox.delete(workspaceId);
    this.due.delete(workspaceId);
    this.judged.delete(workspaceId);
    void held?.release();
  }

  #live(w) {
    return Boolean(w && !w.ended && w.expiresAt > this.now());
  }

  /** Read-only: the daemon's cached view of this exact workspace. No subscription is made. */
  async get({ workspace_id }) {
    if (!ID_RE.test(workspace_id ?? '')) throw new ToolError('invalid_argument', 'workspace_id must be an exact full ID');
    const workspace = await this.#read(workspace_id);
    if (removed(workspace)) throw new ToolError('not_found', 'workspace not found or not permitted');
    const view = changeRequestView(workspace);
    const native = view.pullRequest ? await this.#native(workspace_id, view.pullRequest.url) : { state: 'none', agentIds: [] };
    return {
      workspace_id,
      observation: view.observation,
      reason: view.reason,
      pull_request: publicPullRequest(view.pullRequest),
      native_watch: { state: native.state, agent_ids: native.agentIds },
      watching: this.#live(this.state.read().changeRequests?.[workspace_id]),
      observed_at: new Date(this.now()).toISOString(),
      limitations: limitations(workspace),
      note: 'Check names are untrusted data. Verify the head commit on the forge before acting.',
    };
  }

  async watch({ workspace_id, repo, number, ttl_ms }) {
    if (!this.config.enabled) throw new ToolError('disabled', 'pull request watching is off');
    if (!ID_RE.test(workspace_id ?? '')) throw new ToolError('invalid_argument', 'workspace_id must be an exact full ID');
    return this.#serialize(workspace_id, async () => {
      const waiting = this.inbox.get(workspace_id);
      const workspace = await this.#read(workspace_id);
      // The read also serves a watch already in place, unless a push arrived meanwhile.
      // It is judged once this call releases the workspace.
      this.judged.delete(workspace_id);
      if (workspace && this.inbox.get(workspace_id) === waiting && this.#live(this.state.read().changeRequests?.[workspace_id])) {
        this.#offer(workspace_id, { workspace });
      }
      if (removed(workspace)) throw new ToolError('not_found', 'workspace not found or not permitted');
      const view = changeRequestView(workspace);
      if (view.observation !== 'cached') {
        throw new ToolError('not_tracked', `no current pull request data for this workspace (${view.reason}); nothing registered`);
      }
      const pr = view.pullRequest;
      // Never say which other pull request the workspace tracks.
      if (pr.number !== number || pr.repo.toLowerCase() !== String(repo).toLowerCase()) {
        throw new ToolError('not_tracked', 'this workspace does not track that pull request; nothing registered');
      }
      if (pr.state !== 'open') throw new ToolError('not_open', 'the pull request is not open; nothing registered');
      // Without the head commit, results of an old and a new head cannot be told apart.
      if (!pr.headSha) throw new ToolError('head_unknown', 'the daemon reports no head commit for this pull request; nothing registered');
      try {
        await this.#hold(workspace_id);
      } catch {
        throw new ToolError('backend_error', 'cannot subscribe to the daemon; watch was not registered');
      }
      const native = await this.#native(workspace_id, pr.url);
      const ttl = Math.min(CHANGE_REQUEST_WATCH.maxTtlMs, Math.max(CHANGE_REQUEST_WATCH.minTtlMs, ttl_ms ?? CHANGE_REQUEST_WATCH.defaultTtlMs));
      let watch;
      try {
        watch = await this.state.update((s) => {
          const now = this.now();
          s.changeRequests ??= {};
          for (const [id, w] of Object.entries(s.changeRequests)) {
            if (id !== workspace_id && w.expiresAt <= now) delete s.changeRequests[id];
          }
          const old = s.changeRequests[workspace_id];
          // Re-registering the same live watch keeps its baseline and undelivered event.
          if (this.#live(old) && old.url.toLowerCase() === pr.url.toLowerCase()) {
            old.expiresAt = now + ttl;
            return { ...old };
          }
          if (Object.entries(s.changeRequests).filter(([id, w]) => id !== workspace_id && this.#live(w)).length >= CHANGE_REQUEST_WATCH.maxWatches) {
            throw new ToolError('limit_reached', 'too many watched pull requests');
          }
          return (s.changeRequests[workspace_id] = {
            watchId: randomUUID(),
            url: pr.url,
            repo: pr.repo,
            number: pr.number,
            expiresAt: now + ttl,
            ended: null,
            baseline: identityOf(pr),
            last: identityOf(pr),
            headSha: pr.headSha,
            heads: [pr.headSha],
            missingSince: null,
            nativeSeen: native.state === 'present',
            pending: null,
          });
        });
      } catch (e) {
        if (!this.#live(this.state.read().changeRequests?.[workspace_id])) this.#release(workspace_id);
        throw e;
      }
      return {
        workspace_id,
        watching: true,
        expires_at: new Date(watch.expiresAt).toISOString(),
        pull_request: publicPullRequest(pr),
        native_watch: { state: native.state, agent_ids: native.agentIds },
        event_subscribers: (await this.subscribers()).length > 0,
        limitations: limitations(workspace),
      };
    });
  }

  /** Local state only, so it works while the daemon is unreachable or the workspace is gone. */
  async unwatch({ workspace_id }) {
    if (!this.config.enabled) throw new ToolError('disabled', 'pull request watching is off');
    if (!ID_RE.test(workspace_id ?? '')) throw new ToolError('invalid_argument', 'workspace_id must be an exact full ID');
    return this.#serialize(workspace_id, async () => {
      const was = await this.state.update((s) => {
        const w = s.changeRequests?.[workspace_id];
        if (w) delete s.changeRequests[workspace_id];
        return this.#live(w);
      });
      this.#release(workspace_id);
      return { workspace_id, watching: false, was_watching: was };
    });
  }

  /**
   * Schedules due work and returns at once. Observation itself is driven by the daemon's
   * pushes; this only (re)subscribes, confirms what no push will settle and retries delivery.
   */
  tick() {
    if (!this.config.enabled || this.closed) return;
    const watches = this.state.read().changeRequests ?? {};
    for (const workspaceId of [...this.holds.keys()]) {
      if (!this.#live(watches[workspaceId]) && !this.running.has(workspaceId)) this.#release(workspaceId);
    }
    const now = this.now();
    for (const [workspaceId, watch] of Object.entries(watches)) {
      if (!this.#live(watch) || this.running.has(workspaceId)) continue;
      const held = this.holds.get(workspaceId);
      const due = this.due.get(workspaceId);
      if (due?.readAt != null && due.readAt <= now) this.#offer(workspaceId, { read: true });
      else if (held ? held.failed || held.client !== this.daemon.client : !(due?.holdAt > now)) this.#offer(workspaceId, {});
    }
    this.#notify();
  }

  /** Resolves when no observation or delivery is in progress. */
  async idle() {
    while (this.running.size || this.notifying) await Promise.all([...this.running.values(), this.notifying]);
  }

  // Newest value wins: a slow daemon never builds a backlog. A request that only asks for the
  // subscription must not replace a value that is still waiting.
  #offer(workspaceId, input) {
    if (this.closed) return;
    if (input.workspace && !this.#unjudged(workspaceId) && this.judged.get(workspaceId) === relevant(input.workspace)) return;
    if (input.workspace || input.read || !this.inbox.has(workspaceId)) this.inbox.set(workspaceId, input);
    this.#pump();
  }

  #pump() {
    for (const [workspaceId, input] of this.inbox) {
      if (this.closed || this.running.size >= CHANGE_REQUEST_WATCH.maxConcurrency) return;
      if (this.running.has(workspaceId)) continue;
      this.inbox.delete(workspaceId);
      const job = this.#serialize(workspaceId, () => this.#observe(workspaceId, input))
        .catch(() => {
          this.log({ kind: 'change_request', outcome: 'observe_failed' });
          this.#schedule(workspaceId, { readAt: this.now() + CHANGE_REQUEST_WATCH.retryReadMs }); // the input was not applied
        })
        .finally(() => {
          this.running.delete(workspaceId);
          this.#pump();
          this.#notify();
        });
      this.running.set(workspaceId, job);
    }
  }

  #schedule(workspaceId, changes) {
    this.due.set(workspaceId, { readAt: null, holdAt: null, ...this.due.get(workspaceId), ...changes });
  }

  async #observe(workspaceId, input) {
    const watch = this.state.read().changeRequests?.[workspaceId];
    if (this.closed || !this.#live(watch)) return this.#release(workspaceId);
    let read = input.read === true;
    try {
      await this.#hold(workspaceId);
    } catch {
      this.log({ kind: 'change_request', outcome: 'subscription_failed' });
      this.#schedule(workspaceId, { holdAt: this.now() + CHANGE_REQUEST_WATCH.fallbackReadMs });
      read ||= !input.workspace; // nothing will be pushed, so the cache is all there is
    }
    let workspace = input.workspace;
    if (!read && !workspace) return; // only subscribing: the snapshot follows
    try {
      if (read) workspace = await this.#read(workspaceId);
      else await this.#verify();
    } catch {
      // Unreachable or wrong daemon: decide nothing, and look again.
      this.#schedule(workspaceId, { readAt: this.now() + CHANGE_REQUEST_WATCH.retryReadMs });
      return;
    }
    // A push that arrived during the read is processed instead of the read.
    if (read && this.inbox.get(workspaceId)?.workspace) return;
    await this.#apply(workspaceId, watch, workspace);
  }

  async #apply(workspaceId, watch, workspace) {
    const view = removed(workspace) ? null : changeRequestView(workspace);
    const pr = view?.pullRequest ?? null;
    const same = pr && pr.url.toLowerCase() === watch.url.toLowerCase();

    let lost = null;
    if (!view) lost = 'workspace_unavailable';
    else if (view.observation === 'cached' && !same) lost = 'pull_request_changed';
    // Ended, but for no nameable head: claim no result.
    else if (view.observation === 'cached' && ['closed', 'merged'].includes(pr.state) && !pr.headSha) lost = 'head_unknown';
    else if (view.reason === 'no_tracked_pull_request') {
      if (watch.missingSince !== null && this.now() - watch.missingSince >= CHANGE_REQUEST_WATCH.untrackedGraceMs) lost = 'pull_request_not_tracked';
    }
    // A stale or unknown value, or one without a head, proves nothing about checks or state.
    const fresh = !lost && view.observation === 'cached' && pr.headSha !== null && pr.state !== 'unknown' && (pr.state !== 'open' || pr.checksStatus !== 'unknown');
    const identity = fresh ? identityOf(pr) : null;
    const changed = fresh && identity !== watch.last;
    const native = changed || lost ? await this.#native(workspaceId, watch.url) : null;

    await this.state.update((s) => {
      const w = s.changeRequests?.[workspaceId];
      if (!this.#live(w) || w.watchId !== watch.watchId) return;
      const now = this.now();
      w.missingSince = view?.reason === 'no_tracked_pull_request' ? (w.missingSince ?? now) : null;
      // An undelivered result waits while the daemon cannot confirm it.
      w.unconfirmed = !fresh;
      if (native?.state === 'present') w.nativeSeen = true;
      const nativeWatch = !native ? null : native.state === 'none' && w.nativeSeen ? 'seen_earlier' : native.state;
      const data = (fields) => ({
        workspaceId,
        repo: w.repo,
        number: w.number,
        reason: null,
        headReappeared: false,
        nativeWatch,
        ...fields,
      });
      if (lost) {
        // Says nothing about whatever replaced it.
        w.ended = lost;
        w.unconfirmed = false;
        w.pending = {
          identity: hash([w.watchId, lost]),
          at: now,
          data: data({ kind: 'tracking_lost', reason: lost, state: 'unknown', headSha: null, checksStatus: 'unknown', checksSettled: false }),
        };
        return;
      }
      if (!changed) return;
      const headReappeared = Boolean(pr.headSha !== w.headSha && w.heads.includes(pr.headSha));
      if (!w.heads.includes(pr.headSha)) w.heads = [...w.heads, pr.headSha].slice(-CHANGE_REQUEST_WATCH.maxHeads);
      w.headSha = pr.headSha;
      w.last = identity;
      const kind = pr.state !== 'open' ? 'state' : ['success', 'failure'].includes(pr.checksStatus) && identity !== w.baseline ? 'checks' : null;
      // Only the newest state is ever delivered: a newer head or a rerun drops an older result.
      w.pending = kind
        ? {
            identity,
            at: now,
            data: data({ kind, state: pr.state, headSha: pr.headSha, headReappeared, checksStatus: pr.checksStatus, checksSettled: pr.checksSettled }),
          }
        : null;
      if (pr.state !== 'open') w.ended = pr.state;
    });
    const after = this.state.read().changeRequests?.[workspaceId];
    if (!this.#live(after)) return this.#release(workspaceId);
    let readAt = null;
    if (after.missingSince !== null) readAt = after.missingSince + CHANGE_REQUEST_WATCH.untrackedGraceMs;
    else if (!pushes(workspace) || !this.holds.has(workspaceId)) readAt = this.now() + CHANGE_REQUEST_WATCH.fallbackReadMs;
    this.#schedule(workspaceId, { readAt });
    if (workspace) this.judged.set(workspaceId, relevant(workspace));
  }

  // A newer value for this workspace has arrived and is not yet judged.
  #unjudged(workspaceId) {
    return this.inbox.has(workspaceId) || this.running.has(workspaceId);
  }

  // One delivery pass at a time, beside observation: a slow receiver delays only these events.
  #notify() {
    if (this.closed) return;
    this.notifyAgain = true;
    this.notifying ??= (async () => {
      while (this.notifyAgain && !this.closed) {
        this.notifyAgain = false;
        await this.#deliverPending();
      }
    })()
      .catch(() => this.log({ kind: 'change_request', outcome: 'delivery_failed' }))
      .finally(() => {
        this.notifying = null;
      });
  }

  async #deliverPending() {
    if (!(await this.subscribers()).length) return;
    for (const [workspaceId, w] of Object.entries(this.state.read().changeRequests ?? {})) {
      const { pending, watchId } = w;
      if (!pending || w.unconfirmed || w.expiresAt <= this.now() || this.#unjudged(workspaceId)) continue;
      await this.deliver(changeRequestEventId(workspaceId, pending.identity), pending.data, {
        timestamp: new Date(pending.at).toISOString(),
        stillWanted: (s) => {
          const current = s.changeRequests?.[workspaceId];
          return Boolean(current && current.watchId === watchId && !current.unconfirmed && !this.#unjudged(workspaceId) && current.pending?.identity === pending.identity && current.expiresAt > this.now());
        },
      });
    }
  }

  async reset() {
    const out = await super.reset();
    for (const id of [...this.holds.keys()]) this.#release(id);
    this.inbox.clear();
    await this.state.update((s) => {
      delete s.changeRequests;
    });
    return out;
  }

  async close() {
    this.closed = true;
    this.inbox.clear();
    for (const id of [...this.holds.keys()]) this.#release(id);
    await withTimeout(this.idle(), this.#timeoutMs, 'change request shutdown').catch(() => {});
  }
}
