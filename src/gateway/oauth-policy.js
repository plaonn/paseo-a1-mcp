import { createHash, randomBytes } from 'node:crypto';
import { LABEL_COLORS, DEFAULT_LABELS, normalizeLabelName } from './labels.js';

export const CONNECTION_ID_RE = /^conn_[0-9a-f]{32}$/;
export const CLIENT_ID_RE = /^(?:[\w-]{43}|cli_[0-9a-f]{32})$/;
export const CODE_VERIFIER_RE = /^[\w.~-]{43,128}$/;
export const HASH_RE = /^[\w-]{43}$/;

export const MAX_CLIENTS = 256;
export const MAX_PENDING = 512;
export const MAX_TOKENS = 4096;
export const MAX_REDIRECT_URIS_PER_CLIENT = 8;
export const MAX_URI_LENGTH = 2048;
export const MAX_STATE_LENGTH = 2048;
export const MAX_NONCE_LENGTH = 2048;
export const MAX_CLIENT_NAME_LENGTH = 80;
export const MAX_LABEL_NAME_LENGTH = 64;

export const TICKET_TTL_MS = 300_000;
export const CODE_TTL_MS = 300_000;
export const UNAPPROVED_CLIENT_TTL_MS = 60 * 60 * 1000;
export const APPROVED_CLIENT_TTL_MS = 90 * 24 * 60 * 60 * 1000;

export const DEFAULT_CLIENT_LABEL = Object.freeze({ name: 'A1 · MCP', color: 'blue' });

// Explicit IPv4/localhost loopback only. Bracketed IPv6 literals (including [::1])
// are rejected because W3C CSP Level 3 `form-action` host-source grammar rejects
// `[`/`]`/`:` in Chromium, causing a broken consent redirect without weakening CSP.
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);
const UNSPECIFIED_HOSTS = new Set(['0.0.0.0']);
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const ALLOWED_GRANT_TYPES = new Set(['authorization_code', 'refresh_token']);
const UNSAFE_URL_SCHEMES = new Set(['javascript:', 'data:', 'vbscript:']);
const IGNORED_REMOTE_METADATA_FIELDS = [
  'logo_uri',
  'client_uri',
  'tos_uri',
  'policy_uri',
  'jwks_uri',
];

export const randomToken = () => randomBytes(32).toString('base64url');
export const digest = (s) => createHash('sha256').update(s).digest('base64url');
export const newConnectionId = () => 'conn_' + randomBytes(16).toString('hex');
export const newClientId = () => 'cli_' + randomBytes(16).toString('hex');
export const newTokenFamilyId = () => 'fam_' + randomBytes(16).toString('hex');

export const isConnectionId = (v) => typeof v === 'string' && CONNECTION_ID_RE.test(v);
export const isClientId = (v) => typeof v === 'string' && CLIENT_ID_RE.test(v);
export const isRecognizedActor = (actor) => actor === 'dots' || actor === 'claude';
export const isValidActor = (actor) => actor === 'dots' || actor === 'claude' || actor === 'client';

export function isValidCallerIdentity({ actor, connectionId } = {}) {
  if (actor === 'dots' || actor === 'claude') {
    return connectionId === undefined || isConnectionId(connectionId);
  }
  if (actor === 'client') {
    return isConnectionId(connectionId);
  }
  return false;
}

// Verified provider callback families ONLY. Never inferred from client_name or
// other self-asserted metadata. Only verified 'dots' callbacks receive the
// OpenAI webhook event surface.
export function identify(uri) {
  if (uri === 'https://claude.ai/api/mcp/auth_callback') return 'claude';
  if (
    typeof uri === 'string' &&
    /^https:\/\/chatgpt\.com\/(connector_platform_oauth_redirect|connector\/oauth\/[\w-]{1,150})$/.test(uri)
  ) {
    return 'dots';
  }
  return undefined;
}

export function actorForRedirectUri(uri) {
  return identify(uri) ?? 'client';
}

/**
 * Exact absolute redirect URI policy:
 * - Default: exact canonical HTTPS URL with DNS or IPv4 host (no userinfo, no fragment,
 *   no wildcard, no trailing dot).
 * - Narrow RFC 8252 §7.3 loopback native-client exception: http://127.0.0.1:<port>/...
 *   or http://localhost:<port>/... with an explicit port.
 * - Explicitly rejects bracketed IPv6 literals (including http://[::1]:<port>/... and
 *   https://[...]/...) because Chromium CSP Level 3 `form-action` rejects IPv6 host-source
 *   syntax and blocks the consent POST -> 303 redirect unless CSP is weakened.
 * - Rejects non-loopback http://, portless loopback, arbitrary custom URI schemes,
 *   wildcards, backslashes, unnormalized paths (e.g. /../), and control/whitespace characters.
 */
export function validateRedirectUri(raw) {
  if (
    typeof raw !== 'string' ||
    raw.length === 0 ||
    raw.length > MAX_URI_LENGTH ||
    CONTROL_CHAR_RE.test(raw) ||
    /\s/.test(raw) ||
    raw.includes('#') ||
    raw.includes('\\')
  ) {
    return null;
  }
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.username || u.password || u.hash) return null;
  if (u.href !== raw) return null;
  if (!u.hostname || u.hostname.endsWith('.') || UNSPECIFIED_HOSTS.has(u.hostname)) return null;
  if (u.hostname.startsWith('[') || u.hostname.includes(':')) return null;
  if (u.hostname.includes('*') || u.pathname.includes('*')) return null;

  if (u.protocol === 'https:') {
    return u.href;
  }
  if (u.protocol === 'http:') {
    if (!LOOPBACK_HOSTS.has(u.hostname)) return null;
    if (!u.port) return null;
    const portNum = Number(u.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) return null;
    return u.href;
  }
  return null;
}

export function sanitizeClientName(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== 'string') return null;
  if (CONTROL_CHAR_RE.test(raw)) return null;
  const cleaned = normalizeLabelName(raw);
  if (!cleaned) return undefined;
  if (cleaned.length > MAX_CLIENT_NAME_LENGTH) return null;
  return cleaned;
}

export function validateState(raw) {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_STATE_LENGTH || CONTROL_CHAR_RE.test(raw)) {
    return null;
  }
  return raw;
}

export function validateNonce(raw) {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > MAX_NONCE_LENGTH || CONTROL_CHAR_RE.test(raw)) {
    return null;
  }
  return raw;
}

/**
 * Validates RFC 7591 dynamic client registration metadata strictly:
 * - Public PKCE S256 clients only (token_endpoint_auth_method must be 'none' or omitted).
 * - Bounded exact redirect_uris (1..8), no duplicates, no mixing recognized family URIs with other URIs.
 * - Remote URL metadata (logo_uri, client_uri, jwks_uri, tos_uri, policy_uri, jwks, software_statement)
 *   is never fetched, stored, echoed, or rendered; dangerous schemes are explicitly rejected.
 */
export function validateRegistrationMetadata(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Registration body must be a JSON object' };
  }
  if (!Array.isArray(raw.redirect_uris) || raw.redirect_uris.length === 0 || raw.redirect_uris.length > MAX_REDIRECT_URIS_PER_CLIENT) {
    return { ok: false, error: 'redirect_uris must contain 1 to 8 valid redirect URIs' };
  }
  const seen = new Set();
  const redirect_uris = [];
  for (const item of raw.redirect_uris) {
    const validUri = validateRedirectUri(item);
    if (!validUri || seen.has(validUri)) {
      return { ok: false, error: 'redirect_uris must contain distinct exact https or IPv4/localhost loopback http:<port> URIs' };
    }
    seen.add(validUri);
    redirect_uris.push(validUri);
  }

  // Prevent mixing a recognized provider family callback with unrelated redirect URIs.
  const families = new Set(redirect_uris.map((u) => identify(u) ?? 'client'));
  if (families.size !== 1) {
    return { ok: false, error: 'redirect_uris must not mix recognized provider callbacks with other URIs' };
  }
  const actor = [...families][0];

  if (raw.token_endpoint_auth_method !== undefined && raw.token_endpoint_auth_method !== 'none') {
    return { ok: false, error: 'Only public clients (token_endpoint_auth_method=none) are supported' };
  }

  let grant_types = ['authorization_code', 'refresh_token'];
  if (raw.grant_types !== undefined) {
    if (
      !Array.isArray(raw.grant_types) ||
      raw.grant_types.length === 0 ||
      !raw.grant_types.every((g) => typeof g === 'string' && ALLOWED_GRANT_TYPES.has(g)) ||
      !raw.grant_types.includes('authorization_code')
    ) {
      return { ok: false, error: 'Unsupported grant_types' };
    }
    grant_types = [...new Set(raw.grant_types)];
  }

  if (raw.response_types !== undefined) {
    if (!Array.isArray(raw.response_types) || raw.response_types.length !== 1 || raw.response_types[0] !== 'code') {
      return { ok: false, error: 'Unsupported response_types' };
    }
  }

  const client_name = sanitizeClientName(raw.client_name);
  if (client_name === null) {
    return { ok: false, error: 'Invalid client_name' };
  }

  // Reject unsafe schemes in ignored URL metadata fields; never fetch, store, or echo them.
  for (const field of IGNORED_REMOTE_METADATA_FIELDS) {
    const val = raw[field];
    if (val === undefined || val === '') continue;
    if (typeof val !== 'string' || val.length > MAX_URI_LENGTH || CONTROL_CHAR_RE.test(val)) {
      return { ok: false, error: `Invalid ${field}` };
    }
    let parsed;
    try {
      parsed = new URL(val);
    } catch {
      return { ok: false, error: `Invalid ${field}` };
    }
    if (UNSAFE_URL_SCHEMES.has(parsed.protocol)) {
      return { ok: false, error: `Unsafe scheme in ${field}` };
    }
  }

  return {
    ok: true,
    value: {
      redirect_uris,
      ...(client_name ? { client_name } : {}),
      actor,
      token_endpoint_auth_method: 'none',
      grant_types,
      response_types: ['code'],
    },
  };
}

export function clientIpFromReq(req) {
  const remote = req.socket?.remoteAddress || 'unknown';
  // Trust the last hop of X-Forwarded-For ONLY when the direct peer is loopback (local reverse proxy).
  const isLoopbackPeer = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1';
  if (isLoopbackPeer) {
    if (typeof req.ip === 'string' && req.ip && req.ip !== remote) return req.ip;
    const xff = req.headers?.['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
      const last = parts.at(-1);
      if (last && last.length <= 64 && !CONTROL_CHAR_RE.test(last)) return last;
    }
  }
  return remote;
}

/**
 * Bounded per-IP sliding-window rate limiter used ONLY for valid generic client registrations.
 * Invalid requests and recognized provider callbacks never consume this bucket.
 */
export function createIpRateLimiter({ windowMs = 3600_000, max = 20, maxTrackedIps = 1024 } = {}) {
  const buckets = new Map();
  return {
    allow(ip, t) {
      const key = typeof ip === 'string' && ip ? ip : 'unknown';
      const cutoff = t - windowMs;
      let list = buckets.get(key);
      if (list) {
        list = list.filter((ts) => ts > cutoff);
        if (list.length >= max) {
          buckets.set(key, list);
          return false;
        }
        buckets.delete(key);
      } else {
        list = [];
      }
      list.push(t);
      if (buckets.size >= maxTrackedIps) {
        for (const [k, v] of buckets) {
          if (!v.some((ts) => ts > cutoff)) buckets.delete(k);
        }
        if (buckets.size >= maxTrackedIps) {
          const oldest = buckets.keys().next().value;
          buckets.delete(oldest);
        }
      }
      buckets.set(key, list);
      return true;
    },
  };
}

export function sanitizeOwnerLabelInput({ connection_name, connection_color } = {}) {
  let name;
  if (connection_name !== undefined && connection_name !== '') {
    if (typeof connection_name !== 'string' || CONTROL_CHAR_RE.test(connection_name)) {
      return { ok: false, error: 'Connection label name must not contain control characters.' };
    }
    const normalized = normalizeLabelName(connection_name);
    if (normalized.length > MAX_LABEL_NAME_LENGTH) {
      return { ok: false, error: `Connection label name must be at most ${MAX_LABEL_NAME_LENGTH} characters.` };
    }
    if (normalized) name = normalized;
  }

  let color;
  if (connection_color !== undefined && connection_color !== '') {
    if (typeof connection_color !== 'string' || !LABEL_COLORS.includes(connection_color)) {
      return { ok: false, error: `Connection label color must be one of: ${LABEL_COLORS.join(', ')}.` };
    }
    color = connection_color;
  }

  return { ok: true, value: { ...(name ? { name } : {}), ...(color ? { color } : {}) } };
}

export function isValidLabelNameClaim(v) {
  return (
    typeof v === 'string' &&
    v.length >= 1 &&
    v.length <= MAX_LABEL_NAME_LENGTH &&
    !CONTROL_CHAR_RE.test(v) &&
    v === normalizeLabelName(v)
  );
}

export function isValidLabelColorClaim(v) {
  return typeof v === 'string' && LABEL_COLORS.includes(v);
}

export function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

export function appendRedirectParams(redirectUri, params) {
  const redirect = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined) redirect.searchParams.set(k, v);
  }
  return redirect.href;
}

const COLOR_HEX = Object.freeze({
  violet: ['#7c3aed', '#a78bfa'], sky: ['#0284c7', '#38bdf8'], emerald: ['#059669', '#34d399'],
  orange: ['#ea580c', '#fb923c'], pink: ['#db2777', '#f472b6'], indigo: ['#4f46e5', '#818cf8'],
  teal: ['#0d9488', '#2dd4bf'], red: ['#dc2626', '#f87171'], amber: ['#d97706', '#fbbf24'],
  blue: ['#2563eb', '#60a5fa'],
});

// Fixed stylesheet: no scripts, remote resources or inline style attributes. Its SHA-256
// is the only style source the consent page's CSP allows.
export const CONSENT_CSS =
  ':root{color-scheme:light dark;--bg:#f3f4f6;--card:#fff;--fg:#111827;--mut:#4b5563;--bd:#d1d5db;--acc:#1d4ed8;--accfg:#fff;--code:#eef2f7;--warn:#92400e;--warnbg:#fffbeb;--warnbd:#f59e0b}' +
  '@media(prefers-color-scheme:dark){:root{--bg:#0b0f17;--card:#161b26;--fg:#f3f4f6;--mut:#aab2c0;--bd:#374151;--acc:#60a5fa;--accfg:#0b0f17;--code:#222a38;--warn:#fde68a;--warnbg:#2a2110;--warnbd:#b45309}}' +
  '*{box-sizing:border-box}' +
  'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}' +
  'main{width:100%;max-width:560px;background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:24px;box-shadow:0 4px 24px rgba(0,0,0,.12)}' +
  'h1{font-size:1.35rem;line-height:1.3;margin:0 0 16px;overflow-wrap:anywhere}' +
  'dl{margin:0 0 16px;display:grid;gap:10px}dt{font-size:.8rem;color:var(--mut)}dd{margin:0;overflow-wrap:anywhere}' +
  'code{background:var(--code);padding:1px 5px;border-radius:5px;font:.9em ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere;word-break:break-all}' +
  'p{margin:0 0 12px}.note{border:1px solid var(--warnbd);background:var(--warnbg);color:var(--warn);border-radius:8px;padding:8px 12px}' +
  'label.f{display:block;font-weight:600;margin:0 0 4px}' +
  'input:not([type=radio]){display:block;width:100%;min-height:44px;margin:4px 0 14px;padding:8px 12px;font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--bd);border-radius:8px}' +
  'fieldset{border:0;margin:0 0 14px;padding:0}legend{font-weight:600;padding:0;margin-bottom:6px}' +
  '.colors{display:flex;flex-wrap:wrap;gap:8px;align-items:center}' +
  '.colors input{position:absolute;opacity:0;width:1px;height:1px}' +
  '.sw{display:inline-flex;align-items:center;gap:6px;min-height:44px;padding:4px 10px;border:2px solid var(--bd);border-radius:999px;cursor:pointer;font-size:.9rem}' +
  '.sw::before{content:"";width:18px;height:18px;border-radius:50%;background:var(--c,transparent);border:1px solid var(--bd)}' +
  '.colors input:checked+.sw{border-color:var(--acc);background:var(--code);font-weight:600}' +
  '.colors input:focus-visible+.sw{outline:3px solid var(--acc);outline-offset:2px}' +
  '.pv{display:none;margin-top:6px;padding:6px 12px;border-radius:8px;border:1px solid var(--bd);border-left:10px solid var(--c);font-size:.9rem}' +
  Object.keys(COLOR_HEX).map((n) => `#c-${n}:checked~.pv,#c-default:checked+.c-${n}~.pv{display:block;--c:var(--k-${n})}`).join('') +
  '.btns{display:flex;flex-wrap:wrap;gap:10px;margin-top:8px}' +
  'button{flex:1 1 140px;min-height:48px;padding:10px 16px;font:inherit;font-weight:600;border-radius:10px;border:2px solid var(--acc);cursor:pointer;background:transparent;color:var(--fg)}' +
  'button[value=allow]{background:var(--acc);color:var(--accfg)}' +
  'button:focus-visible,input:focus-visible{outline:3px solid var(--acc);outline-offset:2px}' +
  ':root{' + Object.entries(COLOR_HEX).map(([n, [l]]) => `--k-${n}:${l}`).join(';') + '}' +
  '@media(prefers-color-scheme:dark){:root{' + Object.entries(COLOR_HEX).map(([n, [, d]]) => `--k-${n}:${d}`).join(';') + '}}' +
  Object.keys(COLOR_HEX).map((n) => `.c-${n}{--c:var(--k-${n})}`).join('');
const CONSENT_CSS_HASH = createHash('sha256').update(CONSENT_CSS).digest('base64');

export function consentCspHeader(redirectUri) {
  return (
    "default-src 'none'; form-action 'self' " +
    new URL(redirectUri).origin +
    "; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-" +
    CONSENT_CSS_HASH +
    "'"
  );
}

/**
 * Renders the owner consent page. Static HTML only: no scripts, no images, no remote
 * logos or outbound links. Clearly separates verified callback identity from the
 * client's unverified claimed name, describes exact granted capabilities (including
 * terminal/script write risk), and lets the owner assign a per-connection label.
 */
export function renderConsentPage({
  headingPrefix,
  actor,
  verifiedLabel,
  claimedName,
  redirectUri,
  resourceName,
  resourceUri,
  targets,
  scopes,
  ticket,
  googleOwner = false,
  // False for resources that are not A1 (decided by the issuer from its own validated
  // resource config, never from client-supplied values): hides A1 workspace-label and
  // OpenAI event-webhook UI that does not apply to them.
  a1Features = true,
}) {
  const isRc = !a1Features;
  const familyLabel =
    actor === 'dots'
      ? 'OpenAI'
      : actor === 'claude'
        ? 'Claude'
        : verifiedLabel
          ? `${verifiedLabel} (pre-configured)`
          : 'External MCP client (unverified)';
  const defaultLabel = DEFAULT_LABELS[actor] ?? DEFAULT_CLIENT_LABEL;
  const hasRead = scopes.includes('paseo') || scopes.includes('a1:read');
  const hasWrite = scopes.includes('paseo') || scopes.includes('a1:write');
  const hasEvents = actor === 'dots' && hasRead;

  const eventNote = isRc
    ? 'Access is limited to the permission and service listed on this page.'
    : hasEvents
    ? 'Verified OpenAI callback: allowed MCP scopes plus OpenAI event webhooks.'
    : 'Standard MCP access only: webhook event callbacks are not enabled for this request.';

  let resourceHtml;
  if (resourceName) {
    const scopeNotes = [];
    if (a1Features && scopes.includes('a1:read') && !scopes.includes('a1:write')) {
      scopeNotes.push(
        'Read-only A1 access: read projects, workspaces, conversations, terminal output, and usage. Write actions, agent control, and terminal execution are not granted.'
      );
    }
    if (a1Features && scopes.includes('a1:write')) {
      scopeNotes.push(
        'Warning: a1:write grants write and execution control on this resource, including starting and controlling agents, answering permission requests, creating terminals and sending terminal keystrokes, and starting/stopping workspace scripts.'
      );
    }
    resourceHtml =
      '<p>This lets the connector use <b>' +
      escapeHtml(resourceName) +
      '</b> (<code>' +
      escapeHtml(resourceUri) +
      '</code>) with these permissions: <code>' +
      escapeHtml(scopes.join(' ')) +
      '</code>. The access works only for that resource and expires quickly.</p>' +
      (scopeNotes.length ? '<p>' + escapeHtml(scopeNotes.join(' ')) + '</p>' : '');
  } else {
    const allowed = [];
    if (hasRead) allowed.push('read projects, workspaces, conversations, terminal output and usage');
    if (hasWrite)
      allowed.push(
        'start tasks and control agents, answer permission requests, open terminals and send terminal keystrokes, and start/stop workspace scripts'
      );
    if (hasEvents) allowed.push('subscribe to OpenAI event webhooks');
    const restrictions = [];
    if (!hasWrite) restrictions.push('Write actions (tasks, agent control, permissions, terminals, scripts) are not granted.');
    if (!hasEvents) restrictions.push('Event webhooks are not enabled.');
    resourceHtml =
      '<p>This lets the connector use the Paseo daemons behind this gateway (' +
      escapeHtml((targets ?? []).join(', ')) +
      '): ' +
      escapeHtml(allowed.join('; ')) +
      '. Requested scopes: <code>' +
      escapeHtml(scopes.join(' ')) +
      '</code>.' +
      (restrictions.length ? ' ' + escapeHtml(restrictions.join(' ')) : '') +
      '</p>';
  }

  const colorRadios =
    '<input type="radio" id="c-default" name="connection_color" value="" checked>' +
    '<label class="sw c-' + escapeHtml(defaultLabel.color) + '" for="c-default">Default (' + escapeHtml(defaultLabel.color) + ')</label>' +
    LABEL_COLORS.map(
      (c) => '<input type="radio" id="c-' + c + '" name="connection_color" value="' + c + '"><label class="sw c-' + c + '" for="c-' + c + '">' + c + '</label>'
    ).join('') +
    '<span class="pv">Selected label color preview</span>';

  return (
    '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>Connect to ' + escapeHtml(headingPrefix) + '</title>' +
    '<style>' + CONSENT_CSS + '</style><body><main>' +
    '<h1>' +
    escapeHtml(headingPrefix) +
    ' · ' +
    escapeHtml(familyLabel) +
    '</h1>' +
    '<dl>' +
    '<dt>Verified client type</dt><dd>' +
    escapeHtml(familyLabel) +
    '</dd>' +
    '<dt>Client-claimed name (unverified)</dt><dd>' +
    escapeHtml(claimedName ?? 'None provided') +
    '</dd>' +
    '<dt>Registered callback URL (exact)</dt><dd><code>' +
    escapeHtml(redirectUri) +
    '</code></dd>' +
    '<dt>Requested scope</dt><dd><code>' +
    escapeHtml(scopes.join(' ')) +
    '</code></dd>' +
    '<dt>' + (isRc ? 'Access policy' : 'Event route policy') + '</dt><dd>' +
    escapeHtml(eventNote) +
    '</dd>' +
    '</dl>' +
    resourceHtml +
    '<p>Approve only a connection you started yourself. Verify the exact callback URL above before ' +
    (googleOwner ? 'approving with your Google account.' : 'entering the owner password.') +
    ' After 5 minutes you must start again from the original app.</p>' +
    '<form method="post" action="/approve">' +
    '<input type="hidden" name="ticket" value="' +
    escapeHtml(ticket) +
    '">' +
    (isRc
      ? ''
      : '<label class="f" for="cn">Connection label name (optional)</label><input id="cn" name="connection_name" type="text" maxlength="64" placeholder="' +
        escapeHtml(defaultLabel.name) +
        '"><fieldset><legend>Connection label color</legend><div class="colors">' +
        colorRadios +
        '</div></fieldset>') +
    (googleOwner ? '' : '<label class="f" for="pw">Owner password</label><input id="pw" name="password" type="password" required autocomplete="current-password">') +
    '<div class="btns"><button type="submit" name="decision" value="allow">Allow connection</button>' +
    '<button type="submit" name="decision" value="deny" formnovalidate>Deny</button></div>' +
    '</form></main></body></html>'
  );
}
