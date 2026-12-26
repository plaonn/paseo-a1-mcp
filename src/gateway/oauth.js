import { timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import {
  APPROVED_CLIENT_TTL_MS,
  CODE_TTL_MS,
  CODE_VERIFIER_RE,
  HASH_RE,
  MAX_CLIENTS,
  MAX_PENDING,
  MAX_TOKENS,
  TICKET_TTL_MS,
  UNAPPROVED_CLIENT_TTL_MS,
  actorForRedirectUri,
  appendRedirectParams,
  clientIpFromReq,
  consentCspHeader,
  createIpRateLimiter,
  digest,
  identify,
  isClientId,
  isValidCallerIdentity,
  isValidLabelColorClaim,
  isValidLabelNameClaim,
  newClientId,
  newConnectionId,
  newTokenFamilyId,
  randomToken,
  renderConsentPage,
  sanitizeOwnerLabelInput,
  validateNonce,
  validateRedirectUri,
  validateRegistrationMetadata,
  validateState,
} from './oauth-policy.js';

export { digest, identify };

const valid = (s) => typeof s === 'string' && HASH_RE.test(s);
const safeEqual = (a, b) => {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

export async function body(req, max = 4 * 1024 * 1024) {
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    if ((length += chunk.length) > max) throw Error('too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString();
}

const hasDuplicateParams = (params) => {
  const seen = new Set();
  for (const k of params.keys()) {
    if (seen.has(k)) return true;
    seen.add(k);
  }
  return false;
};

const GATEWAY_SCOPES = ['paseo', 'a1:read', 'a1:write'];
const GRANULAR_SCOPES = new Set(['a1:read', 'a1:write']);
const isAccessKind = (k) => k === 'access' || k === 'scoped_access';
const isRefreshKind = (k) => k === 'refresh' || k === 'scoped_refresh';
const isTokenKind = (k) => isAccessKind(k) || isRefreshKind(k);

function parseGatewayScopes(raw) {
  if (raw === undefined || raw === '') return null;
  if (typeof raw !== 'string') return false;
  const parts = raw.split(' ');
  if (parts.some((s) => !s)) return false;
  const unique = [...new Set(parts)];
  if (unique.length === 1 && unique[0] === 'paseo') return ['paseo'];
  if (unique.length > 0 && unique.every((s) => GRANULAR_SCOPES.has(s))) return unique;
  return false;
}

function scopeAllows(granted, requested) {
  const effective = Array.isArray(granted) && granted.length ? granted : ['paseo'];
  if (effective.includes('paseo')) {
    return requested.every((s) => s === 'paseo' || GRANULAR_SCOPES.has(s));
  }
  return requested.every((s) => effective.includes(s));
}

function loadStore(file) {
  if (!existsSync(file)) return Object.create(null);
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw Error('invalid token store');
  }
  const out = Object.create(null);
  for (const [k, v] of Object.entries(raw)) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw Error('invalid token store entry');
    out[k] = v;
  }
  return out;
}

// Built-in OAuth 2.1 authorization server + resource server for direct gateway mode.
// - Recognized callbacks ('dots', 'claude') remain stateless (deterministic client_id = digest(uri))
//   so invalid /register spam or generic client registrations can never starve or rate-limit them.
// - Generic clients register into a bounded pool with per-IP rate limiting; when full, only the
//   oldest unapproved/ungranted entry is evicted (approved/granted clients are never evicted).
// - Scoped-narrow and generic client tokens are tagged `scoped_access` / `scoped_refresh` so an
//   accidental rollback to v0.6.0 fails closed instead of silently escalating read-only tokens to write.
export function oauth(
  origin,
  passwordHash,
  file,
  {
    now = Date.now,
    refreshGraceMs = 60_000,
    targets = () => [],
    registerRateLimit = { windowMs: 3600_000, max: 20 },
  } = {}
) {
  if (!valid(passwordHash) || !/^https:\/\/[a-z0-9.-]+$/.test(origin))
    throw Error('invalid issuer or verifier');
  const resource = origin + '/mcp';
  const tickets = new Map(),
    grants = new Map();
  const data = loadStore(file);
  const ipLimiter = registerRateLimit ? createIpRateLimiter(registerRateLimit) : null;

  const prune = (t = now()) => {
    for (const k of Object.keys(data)) {
      if (typeof data[k]?.until === 'number' && data[k].until <= t) delete data[k];
    }
  };
  const save = () => {
    prune(now());
    writeFileSync(file + '.tmp', JSON.stringify(data), { mode: 0o600, flush: true });
    renameSync(file + '.tmp', file);
  };
  const storePending = (map, value, ttlMs) => {
    const t = now();
    for (const [k, v] of map) if (v.until <= t) map.delete(k);
    if (map.size >= MAX_PENDING) throw Error('busy');
    const key = randomToken();
    map.set(key, { ...value, until: t + ttlMs });
    return key;
  };
  const countKind = (predicate) => {
    let n = 0;
    for (const k of Object.keys(data)) if (predicate(data[k])) n++;
    return n;
  };
  const hasActiveTokens = (clientId, t = now()) => {
    for (const k of Object.keys(data)) {
      const rec = data[k];
      if (isTokenKind(rec?.kind) && rec.client_id === clientId && rec.until > t) return true;
    }
    return false;
  };
  const evictOldestUnapprovedClient = (t = now()) => {
    let oldestKey = null;
    let oldestCreated = Infinity;
    for (const k of Object.keys(data)) {
      const rec = data[k];
      if (rec?.kind !== 'client') continue;
      if (rec.approved === true || hasActiveTokens(rec.client_id, t)) continue;
      const created = typeof rec.created_at === 'number' ? rec.created_at : 0;
      if (created < oldestCreated) {
        oldestCreated = created;
        oldestKey = k;
      }
    }
    if (!oldestKey) return false;
    delete data[oldestKey];
    return true;
  };
  const getClient = (clientId) => {
    if (!isClientId(clientId)) return null;
    const key = 'client:' + clientId;
    if (!Object.hasOwn(data, key)) return null;
    const client = data[key];
    if (client?.kind !== 'client' || client.until <= now()) return null;
    return client;
  };

  let failures = [];

  return async (req, res) => {
    const url = new URL(req.url, origin);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const json = (code, msg) => {
      res.writeHead(code, { 'Content-Type': 'application/json' }).end(JSON.stringify(msg));
      return null;
    };
    const deny = (error = 'invalid_request') => json(400, { error });
    if (url.origin !== origin || req.url.startsWith('//')) return deny();

    if (url.pathname === '/mcp') {
      const bearer = /^Bearer ([\w-]{43})$/i.exec(req.headers.authorization || '');
      const key = bearer ? digest(bearer[1]) : null;
      const token = key && Object.hasOwn(data, key) ? data[key] : null;
      if (
        isAccessKind(token?.kind) &&
        token.until > now() &&
        isValidCallerIdentity({ actor: token.actor, connectionId: token.connection_id }) &&
        (token.connection_name === undefined || isValidLabelNameClaim(token.connection_name)) &&
        (token.connection_color === undefined || isValidLabelColorClaim(token.connection_color))
      ) {
        const scopes =
          Array.isArray(token.scopes) && token.scopes.length && !token.scopes.includes('paseo')
            ? token.scopes
            : undefined;
        return {
          actor: token.actor,
          clientId: token.client_id,
          ...(scopes ? { scopes } : {}),
          ...(token.connection_id ? { connectionId: token.connection_id } : {}),
          ...(token.connection_name ? { connectionName: token.connection_name } : {}),
          ...(token.connection_color ? { connectionColor: token.connection_color } : {}),
        };
      }
      res.setHeader(
        'WWW-Authenticate',
        'Bearer resource_metadata="' + origin + '/.well-known/oauth-protected-resource/mcp"'
      );
      return json(401, { error: 'invalid_token' });
    }

    if (req.method === 'GET') {
      if (
        ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'].includes(
          url.pathname
        )
      )
        return json(200, {
          resource,
          authorization_servers: [origin],
          scopes_supported: GATEWAY_SCOPES,
          bearer_methods_supported: ['header'],
        });
      if (url.pathname === '/.well-known/oauth-authorization-server')
        return json(200, {
          issuer: origin,
          authorization_endpoint: origin + '/authorize',
          token_endpoint: origin + '/token',
          registration_endpoint: origin + '/register',
          revocation_endpoint: origin + '/revoke',
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          scopes_supported: GATEWAY_SCOPES,
          authorization_response_iss_parameter_supported: true,
          code_challenge_methods_supported: ['S256'],
          token_endpoint_auth_methods_supported: ['none'],
          revocation_endpoint_auth_methods_supported: ['none'],
        });
      if (url.pathname !== '/authorize') return json(404, { error: 'not_found' });
      if (hasDuplicateParams(url.searchParams)) return deny();

      const p = Object.fromEntries(url.searchParams);
      if (typeof p.redirect_uri !== 'string' || validateRedirectUri(p.redirect_uri) !== p.redirect_uri) {
        return deny();
      }
      let client = getClient(p.client_id);
      if (client) {
        // Strict exact string match against registered redirect_uris (never redirects on mismatch).
        if (!client.redirect_uris.includes(p.redirect_uri)) return deny();
      } else {
        // Recognized provider callbacks (ChatGPT/Claude) use stateless deterministic client_id = digest(uri).
        const recognizedActor = identify(p.redirect_uri);
        if (!recognizedActor || p.client_id !== digest(p.redirect_uri)) return deny();
        client = { client_id: p.client_id, redirect_uris: [p.redirect_uri], actor: recognizedActor, stateless: true };
      }

      const state = validateState(p.state);
      const nonce = validateNonce(p.nonce);
      const parsedScopes = parseGatewayScopes(p.scope);
      if (
        p.response_type !== 'code' ||
        !valid(p.code_challenge) ||
        p.code_challenge_method !== 'S256' ||
        (p.resource && p.resource !== resource) ||
        parsedScopes === false ||
        !state ||
        nonce === null
      )
        return deny();

      const scopes = parsedScopes ?? ['paseo'];
      // Capability is bound strictly to verified redirect URI, never client_name.
      const actor = actorForRedirectUri(p.redirect_uri);
      let ticket;
      try {
        ticket = storePending(
          tickets,
          {
            client_id: client.client_id,
            redirect_uri: p.redirect_uri,
            state,
            ...(nonce !== undefined ? { nonce } : {}),
            code_challenge: p.code_challenge,
            actor,
            scopes,
            claimed_name: client.client_name,
          },
          TICKET_TTL_MS
        );
      } catch {
        return json(503, { error: 'temporarily_unavailable' });
      }

      // no-referrer can turn the form POST's Origin into "null". Send only
      // the origin, never the authorization URL or its query parameters.
      res.setHeader('Referrer-Policy', 'strict-origin');
      res.setHeader('Content-Security-Policy', consentCspHeader(p.redirect_uri));
      res.setHeader(
        'Set-Cookie',
        '__Host-paseo=' + ticket + '; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict'
      );
      res
        .writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
        .end(
          renderConsentPage({
            headingPrefix: 'Paseo',
            actor,
            claimedName: client.client_name,
            redirectUri: p.redirect_uri,
            targets: targets(),
            scopes,
            ticket,
          })
        );
      return null;
    }

    if (req.method !== 'POST') return deny();

    if (url.pathname === '/register') {
      const t = now();
      let rawBody;
      try {
        rawBody = await body(req, 16384);
      } catch {
        return json(413, { error: 'invalid_request' });
      }
      let meta;
      try {
        meta = JSON.parse(rawBody);
      } catch {
        return deny('invalid_client_metadata');
      }
      const checked = validateRegistrationMetadata(meta);
      if (!checked.ok) return deny('invalid_client_metadata');

      // Recognized provider callbacks stay stateless and deterministic: invalid spam
      // and generic DCR capacity limits can never block ChatGPT or Claude registration.
      if (checked.value.actor !== 'client') {
        if (checked.value.redirect_uris.length !== 1) return deny('invalid_client_metadata');
        const uri = checked.value.redirect_uris[0];
        return json(201, {
          client_id: digest(uri),
          redirect_uris: [uri],
          token_endpoint_auth_method: 'none',
          grant_types: checked.value.grant_types,
          response_types: checked.value.response_types,
          scope: GATEWAY_SCOPES.join(' '),
        });
      }

      if (ipLimiter && !ipLimiter.allow(clientIpFromReq(req), t)) {
        return json(429, { error: 'too_many_requests' });
      }

      prune(t);
      if (countKind((v) => v?.kind === 'client') >= MAX_CLIENTS) {
        if (!evictOldestUnapprovedClient(t)) {
          return json(503, { error: 'temporarily_unavailable' });
        }
      }
      const client_id = newClientId();
      const issuedAt = Math.floor(t / 1000);
      const record = {
        kind: 'client',
        client_id,
        client_id_issued_at: issuedAt,
        redirect_uris: checked.value.redirect_uris,
        ...(checked.value.client_name ? { client_name: checked.value.client_name } : {}),
        actor: 'client',
        approved: false,
        token_endpoint_auth_method: 'none',
        grant_types: checked.value.grant_types,
        response_types: checked.value.response_types,
        created_at: t,
        until: t + UNAPPROVED_CLIENT_TTL_MS,
      };
      data['client:' + client_id] = record;
      save();
      return json(201, {
        client_id,
        client_id_issued_at: issuedAt,
        redirect_uris: record.redirect_uris,
        ...(record.client_name ? { client_name: record.client_name } : {}),
        token_endpoint_auth_method: 'none',
        grant_types: record.grant_types,
        response_types: record.response_types,
        scope: GATEWAY_SCOPES.join(' '),
      });
    }

    let formRaw;
    try {
      formRaw = await body(req, 16384);
    } catch {
      return json(413, { error: 'invalid_request' });
    }
    const formParams = new URLSearchParams(formRaw);
    if (hasDuplicateParams(formParams)) return deny();
    const p = Object.fromEntries(formParams);

    if (url.pathname === '/approve') {
      const info = typeof p.ticket === 'string' ? tickets.get(p.ticket) : undefined;
      if (!info || info.until <= now()) {
        res
          .writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
          .end('This connection request has expired. Start the connection again from the original app.');
        return null;
      }
      if (
        req.headers.origin !== origin ||
        !req.headers.cookie?.split(/; */).includes('__Host-paseo=' + p.ticket)
      ) {
        res
          .writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' })
          .end(
            'Could not confirm the browser that started this connection. Allow cookies in the same browser and start again from the original app.'
          );
        return null;
      }
      if (p.decision === 'deny') {
        tickets.delete(p.ticket);
        res.writeHead(303, {
          Location: appendRedirectParams(info.redirect_uri, {
            error: 'access_denied',
            state: info.state,
            iss: origin,
          }),
        }).end();
        return null;
      }
      failures = failures.filter((t) => t > now() - 60000);
      if (failures.length >= 10) return json(429, { error: 'slow_down' });
      if (!safeEqual(digest(p.password || ''), passwordHash)) {
        failures.push(now());
        res
          .writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
          .end('The password does not match. Go back and try again.');
        return null;
      }
      const ownerLabel = sanitizeOwnerLabelInput(p);
      if (!ownerLabel.ok) {
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' }).end(ownerLabel.error);
        return null;
      }
      tickets.delete(p.ticket);
      const connection_id = newConnectionId();
      const clientKey = 'client:' + info.client_id;
      if (Object.hasOwn(data, clientKey) && data[clientKey]?.kind === 'client') {
        data[clientKey].approved = true;
        data[clientKey].until = now() + APPROVED_CLIENT_TTL_MS;
        save();
      }
      let code;
      try {
        code = storePending(
          grants,
          {
            ...info,
            connection_id,
            ...(ownerLabel.value.name ? { connection_name: ownerLabel.value.name } : {}),
            ...(ownerLabel.value.color ? { connection_color: ownerLabel.value.color } : {}),
          },
          CODE_TTL_MS
        );
      } catch {
        return json(503, { error: 'temporarily_unavailable' });
      }
      res.writeHead(303, {
        Location: appendRedirectParams(info.redirect_uri, {
          code,
          state: info.state,
          iss: origin,
        }),
      }).end();
      return null;
    }

    if (url.pathname === '/revoke') {
      if (!isClientId(p.client_id) || typeof p.token !== 'string' || !p.token) return deny();
      const key = digest(p.token);
      if (Object.hasOwn(data, key)) {
        const rec = data[key];
        if (isTokenKind(rec?.kind) && rec.client_id === p.client_id) {
          delete data[key];
          // Revoke all tokens belonging to this connection or rotated legacy token family (same client only).
          const chainField = rec.connection_id ? 'connection_id' : rec.token_family ? 'token_family' : null;
          const chainValue = chainField ? rec[chainField] : null;
          if (chainField && chainValue && (isRefreshKind(rec.kind) || rec.token_family)) {
            for (const otherKey of Object.keys(data)) {
              const other = data[otherKey];
              if (
                isTokenKind(other?.kind) &&
                other.client_id === p.client_id &&
                other[chainField] === chainValue
              ) {
                delete data[otherKey];
              }
            }
          }
          save();
        }
      }
      return json(200, {});
    }

    if (url.pathname !== '/token' || (p.resource && p.resource !== resource)) return deny();

    const requestedScopes = parseGatewayScopes(p.scope);
    if (requestedScopes === false) return deny('invalid_scope');

    let grant;
    let isRefreshGrant = false;
    if (p.grant_type === 'authorization_code') {
      grant = typeof p.code === 'string' ? grants.get(p.code) : undefined;
      if (
        !grant ||
        grant.redirect_uri !== p.redirect_uri ||
        !CODE_VERIFIER_RE.test(p.code_verifier || '') ||
        !safeEqual(digest(p.code_verifier), grant.code_challenge)
      )
        return deny('invalid_grant');
    } else if (p.grant_type === 'refresh_token' && valid(p.refresh_token)) {
      const key = digest(p.refresh_token);
      grant = Object.hasOwn(data, key) ? data[key] : undefined;
      if (!isRefreshKind(grant?.kind)) return deny('invalid_grant');
      isRefreshGrant = true;
    } else return deny();

    const t = now();
    if (grant.until <= t || grant.client_id !== p.client_id) return deny('invalid_grant');

    const grantedScopes = Array.isArray(grant.scopes) && grant.scopes.length ? grant.scopes : ['paseo'];
    const scopes = requestedScopes ?? grantedScopes;
    if (!scopeAllows(grantedScopes, scopes)) return deny('invalid_scope');

    prune(t);
    if (countKind((v) => isTokenKind(v?.kind)) >= MAX_TOKENS) {
      return json(503, { error: 'temporarily_unavailable' });
    }

    let token_family = grant.token_family;
    if (isRefreshGrant) {
      const oldKey = digest(p.refresh_token);
      // Link legacy rotated refresh chains so revoking either predecessor or successor revokes both.
      if (!grant.connection_id && !token_family) {
        token_family = newTokenFamilyId();
        data[oldKey].token_family = token_family;
      }
      if (refreshGraceMs > 0) data[oldKey].until = Math.min(data[oldKey].until, t + refreshGraceMs);
      else delete data[oldKey];
    } else {
      grants.delete(p.code);
    }

    const clientKey = 'client:' + grant.client_id;
    if (Object.hasOwn(data, clientKey) && data[clientKey]?.kind === 'client') {
      data[clientKey].approved = true;
      data[clientKey].until = t + APPROVED_CLIENT_TTL_MS;
    }

    const access_token = randomToken(),
      refresh_token = randomToken();
    const isLegacyFullScope =
      (grant.actor === 'dots' || grant.actor === 'claude') &&
      scopes.length === 1 &&
      scopes[0] === 'paseo';
    const base = {
      actor: grant.actor,
      client_id: grant.client_id,
      scopes,
      ...(grant.connection_id ? { connection_id: grant.connection_id } : {}),
      ...(!grant.connection_id && token_family ? { token_family } : {}),
      ...(grant.connection_name ? { connection_name: grant.connection_name } : {}),
      ...(grant.connection_color ? { connection_color: grant.connection_color } : {}),
    };
    data[digest(access_token)] = {
      ...base,
      kind: isLegacyFullScope ? 'access' : 'scoped_access',
      until: t + 3600000,
    };
    data[digest(refresh_token)] = {
      ...base,
      kind: isLegacyFullScope ? 'refresh' : 'scoped_refresh',
      until: t + 30 * 86400000,
    };
    save();
    return json(200, {
      access_token,
      refresh_token,
      token_type: 'Bearer',
      expires_in: 3600,
      scope: scopes.join(' '),
    });
  };
}
