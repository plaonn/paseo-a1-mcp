import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// Exact IDs only. Agent IDs are UUIDs, workspace IDs look like "wks_<hex>".
export const ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/;
export const REQUEST_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$/;

function csv(v) {
  return (v ?? '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function intEnv(v, dflt, min, max) {
  if (v === undefined || v === '') return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error(`invalid numeric config value: ${v}`);
  return n;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]']);

/** The daemon endpoint is local-only: ws://<loopback>:<port>/ws, no credentials/query in the URL. */
function daemonUrl(v) {
  const raw = v || 'ws://127.0.0.1:6767/ws';
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('PASEO_BRIDGE_DAEMON_URL is not a valid URL');
  }
  if (u.protocol !== 'ws:' || !LOOPBACK_HOSTS.has(u.hostname) || u.pathname !== '/ws' || u.username || u.password || u.search || u.hash) {
    throw new Error('PASEO_BRIDGE_DAEMON_URL must be ws://<127.0.0.1|localhost|[::1]>[:port]/ws with no credentials or query');
  }
  return u.toString();
}

// Keep secrets off URLs, argv and JSON diagnostics. Fail closed on malformed files.
export function readPrivatePasswordFile(file, label = 'Paseo password file') {
  if (!file) return undefined;
  let fd;
  try {
    // Windows has neither O_NOFOLLOW/O_NONBLOCK nor POSIX mode bits: refuse links explicitly and
    // leave access control to the file's ACL (documented in docs/install.md).
    const windows = process.platform === 'win32';
    if (windows && !lstatSync(file).isFile()) throw Error();
    fd = openSync(file, windows ? constants.O_RDONLY : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size < 1 || stat.size > 4096 ||
        (!windows && (stat.mode & 0o077) !== 0) || (process.getuid && stat.uid !== process.getuid())) throw Error();
    const bytes = Buffer.alloc(4097);
    const n = readSync(fd, bytes, 0, bytes.length, 0);
    if (n !== stat.size) throw Error();
    const value = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, n)).replace(/\r?\n$/, '');
    if (!value || /[\u0000-\u001f\u007f]/.test(value) || !value.trim()) throw Error();
    return value;
  } catch {
    throw new Error(`${label} must be a private, owner-only UTF-8 file with one nonempty line`);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function daemonPassword(file) {
  return readPrivatePasswordFile(file, 'Paseo password file');
}

/**
 * Server-side daemon configuration. Never caller-controlled.
 */
export function loadConfig(env = process.env) {
  const workspaces = csv(env.PASEO_BRIDGE_ALLOW_WORKSPACES);
  const agents = csv(env.PASEO_BRIDGE_ALLOW_AGENTS);
  for (const id of [...workspaces, ...agents]) {
    if (!ID_RE.test(id)) throw new Error(`allowlist entries must be exact full IDs (no wildcards/prefixes): ${JSON.stringify(id)}`);
  }
  const readOnly = env.PASEO_BRIDGE_READ_ONLY ?? '0';
  if (readOnly !== '0' && readOnly !== '1') throw new Error('PASEO_BRIDGE_READ_ONLY must be 0 or 1');
  const config = {
    readOnly: readOnly === '1',
    allowAll: false,
    allowWorkspaces: new Set(workspaces),
    allowAgents: new Set(agents),
    daemonUrl: daemonUrl(env.PASEO_BRIDGE_DAEMON_URL),
    connectTimeoutMs: intEnv(env.PASEO_BRIDGE_CONNECT_TIMEOUT_MS, 5000, 100, 60000),
    stateFile: resolve(env.PASEO_BRIDGE_STATE_FILE || join(ROOT, 'state', 'deliveries.json')),
    readTimeoutMs: intEnv(env.PASEO_BRIDGE_READ_TIMEOUT_MS, 15000, 100, 120000),
    sendTimeoutMs: intEnv(env.PASEO_BRIDGE_SEND_TIMEOUT_MS, 15000, 100, 120000),
    maxListThreads: 500,
    maxListPages: 20,
    listPageSize: 100,
    timelinePageSize: 200,
    maxEvidenceTimelinePages: 10, // exact-ID delivery evidence looks at the newest ~1000 entries
    maxTurnLookupPages: 25, // bounded timeline scan for get_turn (~5000 projected entries)
    maxReadMessages: 200,
    maxMessageChars: Infinity,
    maxSendChars: 1_000_000,
  };
  Object.defineProperty(config, 'daemonPassword', { value: daemonPassword(env.PASEO_BRIDGE_DAEMON_PASSWORD_FILE) });
  return config;
}
