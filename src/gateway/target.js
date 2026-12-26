import { randomUUID, randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { loadConfig, ID_RE } from '../config.js';
import { Daemon, DaemonError } from '../daemon.js';
import { Store } from '../store.js';
import { Tools, ToolError } from '../tools.js';
import { Completion, TURN_FINISHED_EVENT, WATCH, turnEventId } from '../completion/core.js';
import { Attention, ATTENTION_EVENT, eventIdFor } from '../attention/core.js';
import { ThreadWatch, THREAD_EVENT, THREAD_WATCH, threadTurnEventId, threadQuestionEventId } from '../thread-watch/core.js';
import { UsageLookup } from '../usage/core.js';
import { ChangeRequestWatch, CHANGE_REQUEST_EVENT } from '../change-request/core.js';
import { digest } from './oauth.js';
import { isValidCallerIdentity } from './oauth-policy.js';
import {
  canonicalizeJson,
  listProfiles,
  resolveProfileLaunch,
  summarizeObservedAgent,
  validateProfileInputs,
} from './profiles.js';
import { assignLabel, labelKey, labelsSupported, scanWorkspaces } from './labels.js';

// Target registry, filled once at startup from the operator's configuration.
// `ports` holds daemons this process reaches on loopback; `remotes` holds
// targets served by another process (the mTLS worker) and routed by the gateway.
export const ports = {};
const remotes = new Set();
export const TARGET_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;
export function validateTargets(local, remote = []) {
  if (!local || typeof local !== 'object' || Array.isArray(local)) {
    throw Error('Invalid target configuration');
  }
  const names = [...Object.keys(local), ...remote];
  if (
    !names.length ||
    new Set(names).size !== names.length ||
    !names.every((n) => TARGET_RE.test(n)) ||
    !Object.values(local).every((p) => Number.isInteger(p) && p > 0 && p < 65536)
  )
    throw Error('Invalid target configuration');
  return names;
}
export function configureTargets(local, remote = []) {
  validateTargets(local, remote);
  for (const k of Object.keys(ports)) delete ports[k];
  Object.assign(ports, local);
  remotes.clear();
  for (const n of remote) remotes.add(n);
}
export const targetNames = () => [...Object.keys(ports), ...remotes];
export const actors = ['dots', 'claude'];
export const topics = [TURN_FINISHED_EVENT, ATTENTION_EVENT, THREAD_EVENT, CHANGE_REQUEST_EVENT];
export const MONITOR_TTL_MS = 7 * 24 * 3600_000;

export const event = (target, topic) => ({
  ...topic,
  name: topic.name + '.' + target,
  description: target + ' — ' + topic.description,
});
const fail = (code = 'not_found', message = code) => {
  throw new ToolError(code, message);
};
function mapError(e) {
  if (e instanceof ToolError) throw e;
  if (e instanceof DaemonError) {
    if (e.kind === 'not_found') fail('not_found', e.message);
    fail('backend_error', e.message);
  }
  throw e;
}
export function daemonFor(name, password) {
  if (!Object.hasOwn(ports, name)) fail();
  return new Daemon(
    loadConfig({
      PASEO_BRIDGE_DAEMON_URL: 'ws://127.0.0.1:' + ports[name] + '/ws',
      PASEO_BRIDGE_DAEMON_PASSWORD_FILE: password,
      PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '15000',
    })
  );
}
export async function verified(daemon, server) {
  const c = await daemon.ensure();
  if (!server || (await c.hosts.list()).self?.serverId !== server) fail('wrong_daemon');
  return c;
}
async function models(c, provider) {
  if (!(await c.providers.listAvailable()).providers.some((p) => p.available && p.provider === provider))
    fail('unknown_provider');
  return (await c.providers.listModels(provider)).models.map((m) => provider + '/' + m.id);
}
export function targetService({ name, server, dir, actor, connectionId, hostCacheBinary }, daemon, deps = {}) {
  if (!isValidCallerIdentity({ actor, connectionId })) throw Error('untrusted actor');
  const base = actor === 'client' ? join(dir, 'connections', connectionId, name) : join(dir, actor, name);
  const scope = actor === 'client' ? 'connection/' + connectionId + '/' + name : actor + '/' + name;
  const allowAgents = new Set();
  const allowedHosts = deps.allowedHosts ?? new Set(actor === 'dots' ? ['connectors.api.openai.com'] : []);
  const shared = {
    enabled: true,
    allowAgents,
    allowedHosts,
    eventIdPrefix: name + '_',
  };
  const eventDeps = {
    daemon,
    ...(deps.post ? { post: deps.post } : {}),
    ...(deps.now ? { now: deps.now } : {}),
    ...(deps.log ? { log: deps.log } : {}),
  };
  const lostGraceMs = deps.lostGraceMs ?? 10000;
  const threadWatch = new ThreadWatch(
    {
      ...shared,
      lostGraceMs,
      stateDir: join(base, 'thread-watch'),
    },
    eventDeps
  );
  const completion = new Completion(
    {
      ...shared,
      allowSend: true,
      lostGraceMs,
      stateDir: join(base, 'turns'),
      daemon: { ...daemon.config, allowAll: true, allowAgents, stateFile: join(base, 'deliveries.json') },
    },
    {
      ...eventDeps,
      seenLimitFor: async (agentId) =>
        (await threadWatch.isWatched(agentId)) ? THREAD_WATCH.maxSeenPerAgent : WATCH.maxSeenPerAgent,
    }
  );
  const attention = new Attention({ ...shared, stateDir: join(base, 'questions') }, eventDeps);
  const usage = new UsageLookup(
    { enabled: true, named: true, maxConcurrency: 2, timeoutMs: 10000, maxAgeMs: 900000, hostCacheBinary },
    { daemon }
  );
  const changeRequests = new ChangeRequestWatch(
    { ...shared, stateDir: join(base, 'change-requests') },
    { ...eventDeps, verify: () => verified(daemon, server) }
  );
  const creation = new Store(join(base, 'create.json'));
  const subscriptions = [completion, attention, threadWatch, changeRequests];
  // Its events are about pull requests, never a turn or question another topic could repeat.
  changeRequests.eventIdsFor = () => [];
  threadWatch.eventIdsFor = (_, agent, [kind, id]) => [
    kind === 'turn' ? threadTurnEventId(agent, id) : threadQuestionEventId(agent, id),
  ];
  attention.eventIdsFor = (_, agent, [kind, id]) => kind === 'question' ? [eventIdFor(agent, id)] : [];
  completion.eventIdsFor = (state, agent, [kind, id]) => kind === 'turn'
    ? Object.values(state.watches ?? {})
        .filter((w) => w.agentId === agent && w.turnId === id && w.state !== 'timed_out')
        .map((w) => turnEventId(agent, w.requestId))
    : [];
  for (const topic of subscriptions) {
    topic.peers = subscriptions.filter((other) => other !== topic);
    topic.definition = event(name, topic.definition);
  }
  const client = () => verified(daemon, server);
  const checkAgent = async (id) => {
    const a = await daemon.getAgent(id);
    if (!a) fail();
    return a;
  };
  const getSeenTurn = async (agentId, turnId) => {
    const tw = await threadWatch.getSeenTurn(agentId, turnId);
    if (tw && tw.status !== 'unknown') return tw;
    const comp = await completion.getSeenTurn(agentId, turnId);
    if (comp && comp.status !== 'unknown') return comp;
    return tw ?? comp ?? null;
  };
  async function creationReceipt(r) {
    const result = receipt(r);
    const delivery = completion.store.get(r.requestId);
    if (r.state === 'created' && delivery) result.state = delivery.state;
    result.creation_state = r.workspaceId ? 'created' : 'unknown';
    result.delivery_state = delivery?.state ?? (r.state === 'not_sent' || r.state === 'created' ? 'not_sent' : 'unknown');
    if (r.sendError) result.delivery_error = r.sendError;
    if (actor !== 'dots') return result;
    result.turn_watch = completion.state.read().watches?.[r.agentId + '|' + r.requestId]?.state ?? 'not_registered';
    const w = threadWatch.state.read().threadWatches?.[r.agentId];
    const watching = Boolean(w?.active && w.expiresAt > now());
    result.thread_watch = {
      registration: r.watchIntent === 'pending' ? (w?.automatic ? 'registered' : 'not_confirmed') : r.watchIntent ?? 'legacy',
      watching,
      ...(w ? {
        filter: w.filter,
        expires_at: new Date(w.expiresAt).toISOString(),
        policy: w.sliding ? 'idle' : 'fixed',
        ...(!watching ? { ended_reason: w.endedReason ?? 'expired' } : {}),
      } : {}),
    };
    result.event_subscribers = {
      thread_event: (await threadWatch.subscribers()).length > 0,
      turn_finished: (await completion.subscribers()).length > 0,
      attention_required: (await attention.subscribers()).length > 0,
    };
    return result;
  }
  // Only monitored threads are polled in the background loop. Rebuild on restart.
  let monitored;
  const restore = () =>
    (monitored ??= completion.state.update((s) => new Map(Object.entries(s.monitor ?? {}))));
  const now = deps.now ?? Date.now;
  const monitor = async (id) => {
    const tracked = await restore();
    const expiry = now() + MONITOR_TTL_MS;
    await completion.state.update((s) => {
      s.monitor ??= {};
      for (const key of Object.keys(s.monitor)) if (s.monitor[key] <= now()) delete s.monitor[key];
      s.monitor[id] = expiry;
    });
    tracked.set(id, expiry);
    allowAgents.add(id);
  };
  async function stopMonitoring(id, reason) {
    (await restore()).delete(id);
    allowAgents.delete(id);
    await completion.endMonitoring(id, reason);
  }
  threadWatch.onClosed = stopMonitoring;
  let ticking;
  function tick() {
    return ticking ??= poll().finally(() => { ticking = null; });
  }
  async function poll() {
    // Only schedules: pull request work is never awaited here, and its failure must not
    // stop the turn monitors.
    let changeRequestErr = null;
    try {
      changeRequests.tick();
    } catch (e) {
      changeRequestErr = e;
    }
    await pollThreads();
    if (changeRequestErr) throw changeRequestErr;
  }
  async function pollThreads() {
    const tracked = await restore();
    for (const [id, expiry] of tracked) if (expiry <= now()) tracked.delete(id);
    const ids = [...tracked.keys()];
    const hasThreadWatches = await threadWatch.hasActiveWatches();
    if (!ids.length && !hasThreadWatches) {
      allowAgents.clear();
      if (completion.observers.size) await completion.tick();
      if (threadWatch.observers.size) await threadWatch.tick();
      return;
    }
    await client();
    let firstErr = null;
    try {
      await threadWatch.tick();
    } catch (e) {
      firstErr ??= e;
    }
    if (ids.length) {
      const active = new Set();
      for (const id of ids) {
        try {
          if (!tracked.has(id)) continue;
          const snap = await daemon.threadSnapshot(id);
          if (snap === null || snap.archived) await threadWatch.end(id, snap === null ? 'deleted' : 'archived');
          else active.add(id);
        } catch {
          /* skip while unreachable or deleted */
        }
      }
      for (const id of ids) allowAgents.delete(id);
      for (const id of allowAgents) if (!tracked.has(id)) allowAgents.delete(id);
      for (const id of active) allowAgents.add(id);
      for (const fn of [() => completion.tick(), () => attention.tick()]) {
        try {
          await fn();
        } catch (e) {
          firstErr ??= e;
        }
      }
    } else {
      allowAgents.clear();
      if (completion.observers.size) {
        try {
          await completion.tick();
        } catch (e) {
          firstErr ??= e;
        }
      }
    }
    if (firstErr) throw firstErr;
  }
  // A watch and a write must not race to bind the same request to different turns.
  const inflight = new Map();
  async function run(method, a, labelContext) {
    if (!['send_followup', 'watch_turn', 'create_task'].includes(method)) return execute(method, a, labelContext);
    const key = a.request_id;
    const hash = digest(JSON.stringify([method, canonicalizeJson(a)]));
    const held = inflight.get(key);
    if (held) {
      if (held.hash !== hash) fail('request_id_conflict');
      return held.promise;
    }
    const promise = execute(method, a, labelContext);
    inflight.set(key, { hash, promise });
    try {
      return await promise;
    } finally {
      inflight.delete(key);
    }
  }
  // A durable 'created' checkpoint precedes the first send. Never resume
  // across a delivery reservation, even when its final outcome is unknown.
  async function dispatchCreated(a, recorded) {
    const { agentId } = recorded;
    try {
      if (recorded.watchIntent === 'pending' || recorded.watchIntent === 'registered') {
        let watchIntent;
        try {
          const { filter = 'every_turn', ttl_ms } = a.thread_watch ?? {};
          const previous = threadWatch.state.read().threadWatches?.[agentId];
          if (!previous && recorded.watchIntent === 'registered') {
            watchIntent = 'ended';
          } else if (previous && (!previous.active || previous.expiresAt <= now())) {
            watchIntent = previous.endedReason ?? 'expired';
          } else {
            await threadWatch.watchThread({ agent_id: agentId, filter, ttl_ms }, { automatic: true });
            watchIntent = 'registered';
          }
        } catch (e) {
          watchIntent = e instanceof ToolError ? e.code : 'backend_error';
        }
        await creation.update(a.request_id, { watchIntent });
        if (watchIntent === 'archived' || watchIntent === 'not_found') fail(watchIntent);
      }
      await monitor(agentId);
      const sent = await completion.handoff({ agent_id: agentId, request_id: a.request_id, text: a.text });
      await creation.update(a.request_id, { state: sent.delivery.delivery_state });
    } catch (e) {
      const beforeSend = !completion.store.get(a.request_id);
      await creation.update(a.request_id, beforeSend
        ? { state: 'not_sent', sendError: e instanceof ToolError ? e.code : 'backend_error' }
        : { state: 'unknown' });
    }
    const record = creation.get(a.request_id);
    if (record.state === 'not_sent') {
      await threadWatch.end(agentId, 'not_sent');
      await stopMonitoring(agentId, 'not_sent');
    }
    return creationReceipt(record);
  }

  async function execute(method, a, labelContext) {
    if (method === 'subscribe' || method === 'unsubscribe') {
      const topic = subscriptions.find((t) => t.definition.name === a.name);
      if (!topic || actor !== 'dots') fail();
      return topic[method](a);
    }
    if (method === 'unwatch_thread') {
      if (actor !== 'dots') fail('disabled', 'thread watching is only available for event-enabled actors');
      // Intentionally runs before client(): only mutates local watch state and releases local observer
      // so users can still unwatch threads whose agent was deleted or whose daemon is unreachable.
      return threadWatch.unwatchThread(a);
    }
    if (method === 'unwatch_change_request') {
      if (actor !== 'dots') fail('disabled', 'pull request watching is only available for event-enabled actors');
      return changeRequests.unwatch(a);
    }
    if (method === 'create_task') {
      const hasProject = Boolean(a.project_id);
      const hasWorkspace = Boolean(a.workspace_id);
      if (hasProject === hasWorkspace) {
        fail('invalid_argument', 'Provide exactly one of project_id or workspace_id');
      }
      const hasProfile = a.profile_id !== undefined;
      const hasModel = a.model !== undefined;
      const hasOverrides = a.overrides !== undefined;
      if (hasProfile === hasModel) {
        fail('invalid_argument', 'Provide exactly one of profile_id or model');
      }
      if (hasOverrides && !hasProfile) {
        fail('invalid_argument', 'overrides requires profile_id');
      }
      if (hasProfile) {
        validateProfileInputs({ profileId: a.profile_id, overrides: a.overrides });
      }
      if (a.thread_watch !== undefined && actor !== 'dots') fail('disabled');
      // Keep the legacy model-only hash byte-identical for backwards-compatible idempotency.
      const originalHash = hasProfile
        ? digest(
            JSON.stringify([
              'profile_v1',
              scope,
              a.project_id ?? null,
              a.workspace_id ?? null,
              a.background ?? null,
              a.profile_id,
              canonicalizeJson(a.overrides ?? null),
              a.title ?? null,
              a.text,
            ])
          )
        : digest(
            JSON.stringify([
              scope,
              a.project_id ?? null,
              a.workspace_id ?? null,
              a.background ?? null,
              a.model,
              a.title ?? null,
              a.text,
            ])
          );
      const hash = a.thread_watch === undefined ? originalHash
        : digest(JSON.stringify(['thread_watch_v1', originalHash, canonicalizeJson(a.thread_watch)]));
      const prev = creation.get(a.request_id);
      if (prev) {
        if (prev.payloadHash !== hash) fail('request_id_conflict');
        if (prev.state === 'created' && prev.watchIntent && !completion.store.get(a.request_id)) {
          await client();
          const agent = await checkAgent(prev.agentId);
          if (agent.workspaceId !== prev.workspaceId || agent.archivedAt) return creationReceipt(prev);
          return dispatchCreated(a, prev);
        }
        return creationReceipt(prev);
      }
      if (completion.store.get(a.request_id)) fail('request_id_conflict');
      const c = await client();
      let project = null;
      let targetCwd = null;
      if (hasProject) {
        project = (await c.projects.list()).projects.find((p) => p.projectId === a.project_id);
        if (!project) fail('not_found', 'project not found');
        if (!project.projectRootPath) fail('missing_project_root');
        targetCwd = project.projectRootPath;
      } else {
        const w = await c.workspaces.ref(a.workspace_id).refresh();
        if (!w || w.id !== a.workspace_id) fail('not_found', 'workspace not found');
        targetCwd = w.workspaceDirectory ?? null;
      }
      let resolved = null;
      let agentConfig;
      if (hasProfile) {
        resolved = await resolveProfileLaunch(c, {
          target: name,
          profileId: a.profile_id,
          overrides: a.overrides,
          cwd: targetCwd,
          background: hasWorkspace ? (a.background ?? null) : (a.background ?? false),
        });
        agentConfig = resolved.agentConfig;
      } else {
        if (!(await models(c, a.model.split('/')[0])).includes(a.model)) fail('unknown_model');
        agentConfig = { provider: a.model };
      }
      const agentId = randomUUID();
      // Only a new root workspace is ever labeled. A workspace_id create never touches labels.
      let wantedLabel = null;
      let labelUnavailable = false;
      if (hasProject) {
        if (
          labelContext?.version === 1 &&
          labelContext.actor === actor &&
          (actor !== 'client' || labelContext.connectionId === connectionId) &&
          labelContext.state === 'ready'
        )
          wantedLabel = labelContext.value;
        else labelUnavailable = true;
      }
      const claim = await creation.reserve(a.request_id, {
        agentId,
        payloadHash: hash,
        watchIntent: actor === 'dots' && a.thread_watch?.enabled !== false ? 'pending' : 'disabled',
        ...(wantedLabel ? { workspaceLabel: { state: 'not_attempted', ...wantedLabel } }
          : labelUnavailable ? { workspaceLabel: { state: 'skipped', reason: labelContext?.reason ?? 'unsupported_protocol' } } : {}),
        ...(resolved
          ? {
              profile: resolved.profileSummary,
              effectiveConfig: resolved.effectiveConfig,
              validation: resolved.validation,
            }
          : {}),
      });
      if (claim.kind !== 'new') {
        const r = creation.get(a.request_id);
        if (r.payloadHash !== hash) fail('request_id_conflict');
        return creationReceipt(r);
      }
      const canLabel = wantedLabel !== null && labelsSupported(c);
      const features = c.raw?.getLastServerInfoMessage()?.features;
      const proveNew = canLabel && project?.projectKind === 'git' && features?.creationLifecycle === true && features?.entityMetadata === true;
      const selectedWorkspaceId = proveNew ? 'wks_' + randomBytes(8).toString('hex') : null;
      const origin = proveNew ? randomUUID() : null;
      let proven = false;
      try {
        let workspaceId;
        if (hasWorkspace) {
          await c.workspaces.ref(a.workspace_id).agents.create({
            agentId,
            idempotencyKey: scope + '/' + a.request_id,
            ...(a.title !== undefined ? { title: a.title } : {}),
            ...(a.background !== undefined ? { background: a.background } : {}),
            config: agentConfig,
          });
          workspaceId = a.workspace_id;
        } else {
          const source =
            project.projectKind === 'git'
              ? { kind: 'worktree', projectId: a.project_id, cwd: project.projectRootPath }
              : { kind: 'directory', path: project.projectRootPath, projectId: a.project_id };
          const w = await c.workspaces.create({
            source,
            ...(proveNew ? { workspaceId: selectedWorkspaceId, metadata: { 'a1.creation_origin': origin } } : {}),
            ...(a.title !== undefined ? { title: a.title } : {}),
            background: a.background ?? false,
            idempotencyKey: scope + '/' + a.request_id,
            agent: {
              agentId,
              ...(a.title !== undefined ? { title: a.title } : {}),
              cwd: project.projectRootPath,
              config: agentConfig,
            },
          });
          workspaceId = w.id;
          const descriptor = w.current?.();
          proven = Boolean(proveNew && w.id === selectedWorkspaceId && descriptor?.workspaceKind === 'worktree' && descriptor?.metadata?.['a1.creation_origin'] === origin);
        }
        const agent = await checkAgent(agentId);
        if (workspaceId !== agent.workspaceId) fail();
        const updatedValidation = resolved
          ? { ...resolved.validation, daemon_observed: summarizeObservedAgent(agent, resolved) }
          : undefined;
        await creation.update(a.request_id, {
          workspaceId,
          state: 'created',
          // Saved together with the checkpoint: a retry reports this and never labels again.
          ...(wantedLabel ? { workspaceLabel: { state: 'pending', ...wantedLabel } } : {}),
          ...(updatedValidation ? { validation: updatedValidation } : {}),
        });
      } catch {
        return creationReceipt(await creation.update(a.request_id, { state: 'unknown' }));
      }
      if (wantedLabel) {
        const { workspaceId } = creation.get(a.request_id);
        let outcome;
        if (!canLabel) outcome = { state: 'unsupported', ...wantedLabel };
        else if (!proven) outcome = { state: 'skipped', ...wantedLabel };
        else outcome = await assignLabel(c, workspaceId, wantedLabel, daemon.config.readTimeoutMs);
        await creation.update(a.request_id, { workspaceLabel: outcome });
      }
      return dispatchCreated(a, creation.get(a.request_id));
    }
    const c = await client();
    if (method === 'get_change_request') return changeRequests.get(a);
    if (method === 'watch_change_request') {
      if (actor !== 'dots') fail('disabled', 'pull request watching is only available for event-enabled actors');
      return changeRequests.watch(a);
    }
    if (method === 'get_usage_pools') return usage.lookup();
    if (method === 'list_projects') {
      const projects = (await c.projects.list()).projects;
      return {
        projects: projects.map((p) => ({
          id: p.projectId,
          name: p.projectDisplayName,
          kind: p.projectKind,
          root_path: p.projectRootPath ?? null,
        })),
        providers: (await c.providers.listAvailable()).providers
          .filter((p) => p.available)
          .map((p) => p.provider),
      };
    }
    if (method === 'list_workspaces') {
      const supported = labelsSupported(c);
      const includeArchived = a.include_archived === true;
      const visible = (w) => includeArchived || !w.archivedAt;
      const includeBackground = a.include_background ?? true;
      let entries;
      let truncated;
      if (a.label === undefined) {
        const ws = await c.workspaces.list({
          includeBackground,
          ...(a.project_id ? { filter: { projectId: a.project_id } } : {}),
          page: { limit: a.limit ?? 200 },
        });
        entries = (ws.entries ?? []).filter(visible);
        truncated = !!ws.pageInfo?.hasMore;
      } else {
        // An empty list would read as "no such workspaces", so say that the host cannot tell.
        if (!supported) fail('unsupported', 'daemon does not support workspace labels');
        const scan = await scanWorkspaces(c, {
          projectId: a.project_id,
          includeBackground,
          timeoutMs: daemon.config.readTimeoutMs,
        });
        const key = labelKey(a.label);
        const matches = scan.entries.filter((w) => visible(w) && (w.labels ?? []).some((l) => labelKey(l) === key));
        const limit = a.limit ?? 200;
        entries = matches.slice(0, limit);
        truncated = scan.truncated || matches.length > limit;
      }
      return {
        workspaces: entries.map((w) => ({
          id: w.id,
          project_id: w.projectId ?? null,
          name: w.name ?? w.title ?? null,
          directory: w.workspaceDirectory ?? null,
          status: w.status ?? null,
          background: Boolean(w.background),
          archived_at: w.archivedAt ?? null,
          labels: supported ? (w.labels ?? []) : null,
        })),
        truncated,
      };
    }
    if (method === 'list_models') return { models: await models(c, a.provider) };
    if (method === 'list_profiles') return listProfiles(c);
    if (method === 'list_threads') {
      if (a.project_id) {
        const ws = await c.workspaces.list({
          includeBackground: true,
          filter: { projectId: a.project_id },
          page: { limit: 200 },
        });
        const ids = (ws.entries ?? []).filter((w) => w.projectId === a.project_id).map((w) => w.id);
        const result = await new Tools(
          { ...daemon.config, allowAll: false, allowWorkspaces: new Set(ids), allowAgents: new Set() },
          null,
          daemon
        ).list_threads({ limit: a.limit, include_archived: a.include_archived });
        return { ...result, truncated: result.truncated || !!ws.pageInfo?.hasMore };
      }
      return new Tools({ ...daemon.config, allowAll: true }, null, daemon).list_threads({
        limit: a.limit,
        workspace_id: a.workspace_id,
        include_archived: a.include_archived,
      });
    }
    if (method === 'list_pending_permissions') {
      try {
        if (a.agent_id) {
          const ag = await checkAgent(a.agent_id);
          return {
            permissions: (ag.pendingPermissions ?? []).map((request) => ({
              agent_id: ag.id,
              status: ag.status,
              request,
            })),
          };
        }
        const { agents } = await daemon.listAgents({ includeArchived: false });
        return {
          permissions: agents.flatMap((ag) =>
            (ag.pendingPermissions ?? []).map((request) => ({
              agent_id: ag.id,
              status: ag.status,
              request,
            }))
          ),
        };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'list_terminals') {
      try {
        const terminals = await daemon.listTerminals({ workspaceId: a.workspace_id, cwd: a.cwd });
        return { terminals };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'create_terminal') {
      if (!a.workspace_id && !a.cwd) fail('invalid_argument', 'Provide workspace_id or cwd');
      try {
        const terminal = await daemon.createTerminal({
          workspaceId: a.workspace_id,
          cwd: a.cwd,
          name: a.name,
          command: a.command,
          args: a.args,
          size: a.rows && a.cols ? { rows: a.rows, cols: a.cols } : undefined,
        });
        return { terminal };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'send_terminal_keys') {
      try {
        return await daemon.sendTerminalKeys(a.terminal_id, { keys: a.keys, literal: a.literal });
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'capture_terminal') {
      try {
        return await daemon.captureTerminal(a.terminal_id, {
          start: a.start,
          end: a.end,
          scrollback: a.scrollback,
          stripAnsi: a.strip_ansi ?? true,
        });
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'kill_terminal') {
      try {
        return await daemon.killTerminal(a.terminal_id);
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'list_workspace_scripts') {
      try {
        const scripts = await daemon.listWorkspaceScripts(a.workspace_id);
        return { workspace_id: a.workspace_id, scripts };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'start_workspace_script') {
      try {
        const script = await daemon.startWorkspaceScript(a.workspace_id, a.script_name);
        return { workspace_id: a.workspace_id, script_name: a.script_name, script };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'stop_workspace_script') {
      try {
        const script = await daemon.stopWorkspaceScript(a.workspace_id, a.script_name);
        return { workspace_id: a.workspace_id, script_name: a.script_name, script };
      } catch (e) {
        mapError(e);
      }
    }
    const id = method === 'get_delivery' ? completion.store.get(a.request_id)?.agentId : a.agent_id;
    if (!id || !ID_RE.test(id)) fail();
    await checkAgent(id);
    if (method === 'cancel_agent') {
      try {
        await daemon.cancelAgent(id);
        return { agent_id: id, canceled: true };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'archive_agent') {
      try {
        const r = await daemon.archiveAgent(id);
        await threadWatch.end(id, 'archived');
        return { agent_id: id, archived: true, archived_at: r?.archivedAt ?? null };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'kill_agent') {
      try {
        await daemon.killAgent(id);
        await threadWatch.end(id, 'deleted');
        return { agent_id: id, killed: true };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'respond_to_permission') {
      try {
        const res = await daemon.respondToPermission(id, a.request_id, a.response);
        return { agent_id: id, request_id: a.request_id, resolved: true, resolution: res?.resolution ?? a.response };
      } catch (e) {
        mapError(e);
      }
    }
    if (method === 'read_thread' || method === 'get_delivery') {
      const tools = new Tools(
        { ...daemon.config, allowAll: true },
        completion.store,
        daemon,
        { cursorScope: scope }
      );
      return tools[method](a);
    }
    if (method === 'get_turn') {
      const tools = new Tools({ ...daemon.config, allowAll: true }, completion.store, daemon, { cursorScope: scope });
      return tools.get_turn(a, { getSeenTurn, isWatched: (aid) => threadWatch.isWatched(aid) });
    }
    if (method === 'watch_thread') {
      if (actor !== 'dots') fail('disabled', 'thread watching is only available for event-enabled actors');
      return threadWatch.watchThread(a);
    }
    if (method === 'send_followup') {
      if (creation.get(a.request_id)) fail('request_id_conflict');
      if (
        !completion.store.get(a.request_id) &&
        (await completion.state.update((s) => !!s.watches?.[id + '|' + a.request_id]))
      )
        fail('request_id_conflict');
    }
    if (method === 'send_followup' || method === 'watch_turn') {
      const known = completion.store.get(a.request_id) || completion.state.read().watches?.[id + '|' + a.request_id];
      if (!known) await monitor(id);
      else if (known.agentId === id) allowAgents.add(id);
      else fail('request_id_conflict');
    } else if (!allowAgents.has(id)) {
      if (!(await restore()).has(id) && !completion.state.read().watches?.[id + '|' + a.request_id]) fail();
      allowAgents.add(id);
    }
    if (method === 'send_followup') return completion.handoff(a);
    if (method === 'watch_turn') return completion.watchTurn(a);
    if (method === 'get_watch') return completion.getWatch(a);
    if (method === 'cancel_watch') return completion.cancelWatch(a);
    fail();
  }
  async function close() {
    await ticking?.catch(() => {});
    await completion.close();
    await threadWatch.close();
    await changeRequests.close();
  }
  return { run, tick, close, completion, attention, threadWatch, changeRequests };
}
function receipt(r) {
  return {
    request_id: r.requestId,
    agent_id: r.agentId,
    workspace_id: r.workspaceId ?? null,
    state: r.state,
    ...(r.state === 'unknown'
      ? { warning: 'Check this exact agent and delivery. Do not retry with a new ID.' }
      : {}),
    ...(r.workspaceLabel
      ? { workspace_label: { ...r.workspaceLabel, state: r.workspaceLabel.state === 'pending' ? 'unknown' : r.workspaceLabel.state } }
      : {}),
    ...(r.profile ? { profile: r.profile } : {}),
    ...(r.effectiveConfig ? { effective_config: r.effectiveConfig } : {}),
    ...(r.validation ? { validation: r.validation } : {}),
  };
}
