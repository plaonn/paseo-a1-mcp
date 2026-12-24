import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, openSync, writeFileSync, fsyncSync, closeSync, renameSync, rmdirSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import { ToolError } from '../tools.js';
// Workspace labels that mark which assistant created a task workspace.
//
// Defaults come from operator configuration or the authenticated actor's saved setting.
// The only native write is an assignment to a verified newly created workspace;
// catalog labels are never renamed, recolored, deleted or unassigned.
import { withTimeout } from '../daemon.js';

export const LABEL_COLORS = ['violet', 'sky', 'emerald', 'orange', 'pink', 'indigo', 'teal', 'red', 'amber', 'blue'];
export const DEFAULT_LABELS = Object.freeze({
  dots: Object.freeze({ name: 'A1 · OpenAI', color: 'emerald' }),
  claude: Object.freeze({ name: 'A1 · Claude', color: 'orange' }),
});
const MAX_NAME = 64;
const MAX_PAGES = 20;
const PAGE_SIZE = 200;

export const normalizeLabelName = (name) => name.replace(/\s+/g, ' ').trim();
// The daemon treats label names as case- and whitespace-insensitive.
export const labelKey = (name) => normalizeLabelName(name).toLowerCase();

/** gateway.json "workspaceLabels": optional per-actor override of the default name and color. */
export function loadLabelSettings(raw) {
  const out = { ...DEFAULT_LABELS };
  if (raw === undefined) return out;
  const bad = (what) => Error('Invalid gateway.json: workspaceLabels' + what);
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw bad('');
  for (const [actor, value] of Object.entries(raw)) {
    if (!Object.hasOwn(DEFAULT_LABELS, actor)) throw bad(' keys must be "dots" or "claude"');
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some((k) => k !== 'name' && k !== 'color'))
      throw bad('.' + actor);
    const { name = DEFAULT_LABELS[actor].name, color = DEFAULT_LABELS[actor].color } = value;
    if (typeof name !== 'string' || /[\u0000-\u001f\u007f]/.test(name) || !normalizeLabelName(name) || normalizeLabelName(name).length > MAX_NAME)
      throw bad(`.${actor}.name`);
    if (!LABEL_COLORS.includes(color)) throw bad(`.${actor}.color must be one of ${LABEL_COLORS.join(', ')}`);
    out[actor] = { name: normalizeLabelName(name), color };
  }
  return out;
}

export const labelsSupported = (c) => c.raw?.getLastServerInfoMessage()?.features?.workspaceLabels === true;

/**
 * Every workspace of the daemon (or one project). The daemon has no label
 * filter, so callers that need one must look at all pages before cutting.
 */
export async function scanWorkspaces(c, { projectId, includeBackground, timeoutMs }) {
  const byId = new Map();
  let cursor;
  for (let page = 0; page < MAX_PAGES; page++) {
    const res = await withTimeout(
      c.workspaces.list({
        includeBackground,
        ...(projectId ? { filter: { projectId } } : {}),
        page: { limit: PAGE_SIZE, ...(cursor ? { cursor } : {}) },
      }),
      timeoutMs,
      'workspace list'
    );
    for (const w of res.entries ?? []) byId.set(w.id, w);
    if (!res.pageInfo?.hasMore) return { entries: [...byId.values()], truncated: false };
    cursor = res.pageInfo.nextCursor;
    if (!cursor) break;
  }
  return { entries: [...byId.values()], truncated: true };
}

/**
 * Assign one label to a new workspace. An existing catalog label with the same
 * name is used exactly as it is, so its color and spelling never change.
 * Never throws: the outcome is reported next to, not instead of, task delivery.
 */
export async function assignLabel(c, workspaceId, wanted, timeoutMs) {
  let label = wanted;
  let sent = false;
  try {
    const catalog = await withTimeout(c.raw.listWorkspaceLabels(), timeoutMs, 'label list');
    label = catalog.labels.find((l) => labelKey(l.name) === labelKey(wanted.name)) ?? wanted;
    sent = true;
    const applied = await withTimeout(c.raw.setWorkspaceLabel({ workspaceId, label, assigned: true }), timeoutMs, 'label assignment');
    const actual = applied.label;
    if (!actual || !applied.workspaceLabels?.some((n) => labelKey(n) === labelKey(actual.name))) throw Error('assignment result missing');
    return { state: 'applied', name: actual.name, color: actual.color, ...(actual.color !== wanted.color ? { color_conflict: true, requested_color: wanted.color } : {}) };
  } catch (e) {
    // Only an explicit rejection, or a failure before the write, proves that nothing was assigned.
    const definiteRejection = e?.name === 'DaemonRpcError' && ['workspace_not_found', 'label_name_empty'].includes(e.code);
    const state = !sent || definiteRejection ? 'failed' : 'unknown';
    return { state, name: label.name, color: label.color };
  }
}

// One file per authenticated actor. mkdir is an interprocess mutex;
// a leftover lock fails closed, never stolen from a possibly live owner.
export class LabelDefaults {
  constructor(file, fallback) {
    this.file = file;
    this.fallback = validateDefault(fallback);
  }
  read() {
    let data;
    try { data = JSON.parse(readFileSync(this.file, 'utf8')); }
    catch (e) {
      if (e.code === 'ENOENT') return { version: 1, value: this.fallback, revision: 'initial-' + digestValue(this.fallback), requests: {} };
      throw new ToolError('state_unavailable', 'Label default state is unreadable');
    }
    if (data?.version !== 1 || typeof data.revision !== 'string' || !data.requests || typeof data.requests !== 'object' || Array.isArray(data.requests))
      throw new ToolError('state_unavailable', 'Label default state is invalid');
    try { data.value = validateDefault(data.value); } catch { throw new ToolError('state_unavailable', 'Label default state is invalid'); }
    return data;
  }
  get() { const { value, revision } = this.read(); return { value, revision }; }
  set({ name, color, request_id, expected_revision }) {
    const value = validateDefault({ name, color });
    const fingerprint = digestValue({ value, expected_revision });
    mkdirSync(dirname(this.file), { recursive: true, mode: 0o700 });
    const lock = this.file + '.lock';
    try { mkdirSync(lock, { mode: 0o700 }); }
    catch (e) { if (e.code === 'EEXIST') throw new ToolError('busy', 'Label default is being updated; retry the same request'); throw e; }
    let tmp;
    try {
      const data = this.read();
      const previous = Object.hasOwn(data.requests, request_id) ? data.requests[request_id] : null;
      if (previous) {
        if (previous.fingerprint !== fingerprint) throw new ToolError('request_id_conflict', 'Request ID already used with different input');
        return { ...previous.result, replayed: true, current_revision: data.revision };
      }
      if (data.revision !== expected_revision) throw new ToolError('revision_conflict', 'Read the current default before changing it');
      const result = { value, revision: randomUUID() };
      data.value = value;
      data.revision = result.revision;
      data.requests[request_id] = { fingerprint, result };
      tmp = this.file + '.tmp-' + randomUUID();
      const fd = openSync(tmp, 'wx', 0o600);
      try { writeFileSync(fd, JSON.stringify(data)); fsyncSync(fd); } finally { closeSync(fd); }
      renameSync(tmp, this.file); tmp = null;
      if (process.platform !== 'win32') {
        const directory = openSync(dirname(this.file), 'r');
        try { fsyncSync(directory); } finally { closeSync(directory); }
      }
      return { ...result, replayed: false };
    } finally {
      if (tmp) { try { unlinkSync(tmp); } catch {} }
      rmdirSync(lock);
    }
  }
}

function validateDefault(value) {
  if (!value || typeof value.name !== 'string' || value.name !== normalizeLabelName(value.name) || !value.name || value.name.length > MAX_NAME || /[\u0000-\u001f\u007f]/.test(value.name) || !LABEL_COLORS.includes(value.color))
    throw new ToolError('invalid_argument', 'Invalid label name or color');
  return { name: value.name, color: value.color };
}
const digestValue = (v) => createHash('sha256').update(JSON.stringify(v)).digest('hex');
