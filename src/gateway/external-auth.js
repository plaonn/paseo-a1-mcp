import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createLocalJWKSet, errors as joseErrors, jwtVerify } from 'jose';
import {
  isValidCallerIdentity,
  isValidLabelColorClaim,
  isValidLabelNameClaim,
} from './oauth-policy.js';

// Resource-server side of a split deployment. The gateway no longer issues
// tokens: a separate authorization server (the issuer) signs short-lived JWT
// access tokens. This gateway only verifies them, locally and on every request:
//   - signature, against the issuer's JWKS (ES256 only)
//   - iss: exactly the configured issuer
//   - aud: exactly one of this gateway's own resource URIs (RFC 8707/9068)
//   - exp/nbf/iat, typ "at+jwt", a known actor, and a scope claim
// Scopes then limit which tools the token can use. Tokens are never forwarded.

export const SCOPES = { read: 'a1:read', write: 'a1:write' };
const MAX_JWKS_BYTES = 64 * 1024;

export function loadExternalSettings(raw, { port } = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Invalid gateway.json: auth');
  if (typeof raw.issuer !== 'string' || !/^https:\/\/[a-z0-9.-]+(:\d+)?$/.test(raw.issuer))
    if (!(raw.allow_insecure_issuer === true && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(raw.issuer ?? '')))
      throw Error('Invalid gateway.json: auth.issuer must be an https origin without a path');
  if (!Array.isArray(raw.resources) || raw.resources.length === 0)
    throw Error('Invalid gateway.json: auth.resources is required');
  const resources = raw.resources.map((r) => {
    let u;
    try {
      u = new URL(r);
    } catch {
      throw Error('Invalid gateway.json: auth.resources');
    }
    if (u.hash || u.username || u.password || (u.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(u.hostname)))
      throw Error('Invalid gateway.json: auth.resources');
    return u.href;
  });
  const metadataOrigin = raw.metadata_origin ?? `http://127.0.0.1:${port}`;
  if (!/^https?:\/\/[a-z0-9.:-]+$/.test(metadataOrigin)) throw Error('Invalid gateway.json: auth.metadata_origin');
  const refreshSeconds = raw.jwks_refresh_seconds ?? 600;
  if (!Number.isInteger(refreshSeconds) || refreshSeconds < 30) throw Error('Invalid gateway.json: auth.jwks_refresh_seconds');
  return {
    issuer: raw.issuer,
    resources,
    metadataOrigin,
    refreshMs: refreshSeconds * 1000,
    allowInsecure: raw.allow_insecure_issuer === true,
  };
}

function sanitizeJwks(doc) {
  const keys = (doc?.keys ?? []).filter(
    (k) => k && k.kty === 'EC' && k.crv === 'P-256' && typeof k.kid === 'string' && (!k.use || k.use === 'sig')
  );
  if (!keys.length) throw Error('no usable keys');
  return { keys: keys.map(({ kty, crv, x, y, kid }) => ({ kty, crv, x, y, kid, alg: 'ES256', use: 'sig' })) };
}

/**
 * @param {object} settings  result of loadExternalSettings
 * @param {object} options
 * @param {string} options.cacheDir  where the last good JWKS is kept (survives issuer outages and restarts)
 */
export function externalAuth(settings, { cacheDir, fetchImpl = fetch, now = Date.now, scopeNames = SCOPES } = {}) {
  const jwksUrl = settings.issuer + '/.well-known/jwks.json';
  const cacheFile = cacheDir ? join(cacheDir, 'issuer-jwks.json') : null;
  let set = null,
    lastFetch = 0,
    lastAttempt = 0;
  const install = (doc) => {
    set = createLocalJWKSet(doc);
  };
  if (cacheFile && existsSync(cacheFile)) {
    try {
      install(sanitizeJwks(JSON.parse(readFileSync(cacheFile, 'utf8'))));
    } catch {
      /* ignore a corrupt cache; the next refresh replaces it */
    }
  }
  async function refresh() {
    lastAttempt = now();
    const res = await fetchImpl(jwksUrl, {
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) throw Error('jwks status');
    const text = await res.text();
    if (text.length > MAX_JWKS_BYTES) throw Error('jwks too large');
    const doc = sanitizeJwks(JSON.parse(text));
    install(doc);
    lastFetch = now();
    if (cacheFile) {
      writeFileSync(cacheFile + '.tmp', JSON.stringify(doc), { mode: 0o600, flush: true });
      renameSync(cacheFile + '.tmp', cacheFile);
    }
  }
  const prm = () => ({
    resource: settings.resources[0],
    authorization_servers: [settings.issuer],
    scopes_supported: Object.values(scopeNames),
    bearer_methods_supported: ['header'],
  });
  const challenge = (error, description) =>
    'Bearer resource_metadata="' +
    settings.metadataOrigin +
    '/.well-known/oauth-protected-resource/mcp", scope="' +
    Object.values(scopeNames).join(' ') +
    '"' +
    (error ? ', error="' + error + '"' : '') +
    (description ? ', error_description="' + description + '"' : '');

  async function verify(token) {
    const opts = {
      issuer: settings.issuer,
      audience: settings.resources,
      algorithms: ['ES256'],
      typ: 'at+jwt',
      clockTolerance: 30,
      requiredClaims: ['exp', 'iat', 'sub', 'jti'],
      currentDate: new Date(now()),
    };
    const attempt = async () => {
      if (!set) throw new joseErrors.JWKSNoMatchingKey();
      return jwtVerify(token, set, opts);
    };
    let result;
    try {
      result = await attempt();
    } catch (e) {
      // An unknown key id may mean the issuer rotated its key: refresh once per minute.
      if (e?.code === 'ERR_JWKS_NO_MATCHING_KEY' && now() - lastAttempt > 60_000) {
        await refresh().catch(() => {});
        result = await attempt();
      } else throw e;
    }
    const { payload } = result;
    if (typeof payload.aud !== 'string') throw Error('aud must be a single resource');
    if (typeof payload.client_id !== 'string' || !payload.client_id || payload.client_id.length > 128)
      throw Error('claims');
    const connectionId = payload.connection_id;
    if (!isValidCallerIdentity({ actor: payload.actor, connectionId })) throw Error('claims');
    if (payload.connection_name !== undefined && !isValidLabelNameClaim(payload.connection_name))
      throw Error('claims');
    if (payload.connection_color !== undefined && !isValidLabelColorClaim(payload.connection_color))
      throw Error('claims');
    if (typeof payload.scope !== 'string') throw Error('scope');
    const scopes = payload.scope.split(' ').filter((s) => Object.values(scopeNames).includes(s));
    return {
      actor: payload.actor,
      scopes,
      clientId: payload.client_id,
      resource: payload.aud,
      ...(connectionId ? { connectionId } : {}),
      ...(payload.connection_name ? { connectionName: payload.connection_name } : {}),
      ...(payload.connection_color ? { connectionColor: payload.connection_color } : {}),
    };
  }

  // Express-free handler with the same shape as oauth(): returns the caller
  // identity, or null after answering the request itself.
  async function handler(req, res) {
    const url = new URL(req.url, settings.metadataOrigin);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const json = (code, msg) => {
      res.writeHead(code, { 'Content-Type': 'application/json' }).end(JSON.stringify(msg));
      return null;
    };
    if (url.pathname === '/mcp') {
      const bearer = /^Bearer ([\w-]+\.[\w-]+\.[\w-]+)$/i.exec(req.headers.authorization || '');
      if (!bearer) {
        res.setHeader('WWW-Authenticate', challenge());
        return json(401, { error: 'invalid_token' });
      }
      try {
        const who = await verify(bearer[1]);
        if (!who.scopes.length) {
          res.setHeader('WWW-Authenticate', challenge('insufficient_scope'));
          return json(403, { error: 'insufficient_scope' });
        }
        return who;
      } catch {
        res.setHeader('WWW-Authenticate', challenge('invalid_token'));
        return json(401, { error: 'invalid_token' });
      }
    }
    if (
      req.method === 'GET' &&
      ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'].includes(url.pathname)
    )
      return json(200, prm());
    return json(404, { error: 'not_found' });
  }

  return {
    handler,
    verify,
    refresh,
    prm,
    get lastFetch() {
      return lastFetch;
    },
    // Keep the key set fresh in the background; failures keep the last good set.
    start() {
      const run = () =>
        refresh().catch(() => {
          console.error('Issuer key refresh failed; using the last good key set');
        });
      run();
      const t = setInterval(run, settings.refreshMs);
      t.unref();
      return () => clearInterval(t);
    },
  };
}
