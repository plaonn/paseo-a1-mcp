import express from 'express';
import { createPrivateKey, createPublicKey, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { SignJWT, calculateJwkThumbprint, exportJWK, exportPKCS8, generateKeyPair } from 'jose';
import { authorizationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/authorize.js';
import { tokenHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/token.js';
import { clientRegistrationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/register.js';
import { revocationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/revoke.js';
import { metadataHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/metadata.js';
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  ServerError,
} from '@modelcontextprotocol/sdk/server/auth/errors.js';
import {
  APPROVED_CLIENT_TTL_MS,
  CODE_TTL_MS,
  HASH_RE,
  MAX_CLIENTS,
  MAX_PENDING,
  MAX_TOKENS,
  TICKET_TTL_MS,
  UNAPPROVED_CLIENT_TTL_MS,
  actorForRedirectUri,
  appendRedirectParams,
  consentCspHeader,
  digest,
  newClientId,
  newConnectionId,
  randomToken,
  renderConsentPage,
  sanitizeOwnerLabelInput,
  validateNonce,
  validateRedirectUri,
  validateRegistrationMetadata,
  validateState,
} from '../gateway/oauth-policy.js';

// Standalone OAuth 2.1 authorization server for the A1 resource servers.
//
// It only authenticates the owner and issues tokens. It never talks to a Paseo
// daemon. Each resource server (an A1 gateway, or any other MCP server that
// verifies these tokens) is a separate audience: an access token is a short-lived JWT
// (RFC 9068 shape, ES256) whose `aud` is exactly the RFC 8707 `resource` the
// owner approved, so a token for one resource server is useless at another.
//
// Generalized DCR allows undefined MCP clients to register exact HTTPS or RFC 8252
// loopback (<port>) callbacks. Every approved authorization mints a durable
// connection_id and optional owner-specified label metadata, separate from verified
// provider family capabilities.

const SCOPE_RE = /^[a-z0-9]+:[a-z0-9_-]+$/;
const valid = (s) => typeof s === 'string' && HASH_RE.test(s);
const safeEqual = (a, b) => {
  const x = Buffer.from(a),
    y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

export function loadIssuerSettings(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Invalid issuer.json');
  if (typeof raw.issuer !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(raw.issuer))
    throw Error('Invalid issuer.json: issuer must be an https origin without a path');
  const listen = { host: raw.listen?.host ?? '127.0.0.1', port: raw.listen?.port ?? 13500 };
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(listen.host) || !Number.isInteger(listen.port))
    throw Error('Invalid issuer.json: listen');
  const accessTtl = raw.access_token_ttl_seconds ?? 900;
  if (!Number.isInteger(accessTtl) || accessTtl < 60 || accessTtl > 3600)
    throw Error('Invalid issuer.json: access_token_ttl_seconds must be 60..3600');
  if (!Array.isArray(raw.resources) || raw.resources.length === 0)
    throw Error('Invalid issuer.json: resources is required');
  const seen = new Set();
  const resources = raw.resources.map((r) => {
    let u;
    try {
      u = new URL(r?.uri);
    } catch {
      throw Error('Invalid issuer.json: resource uri');
    }
    if (u.protocol !== 'https:' && !['127.0.0.1', 'localhost'].includes(u.hostname))
      throw Error('Invalid issuer.json: resource uri must be https');
    if (u.hash || u.username || u.password) throw Error('Invalid issuer.json: resource uri');
    if (seen.has(u.href)) throw Error('Invalid issuer.json: duplicate resource');
    seen.add(u.href);
    if (!Array.isArray(r.scopes) || r.scopes.length === 0 || !r.scopes.every((s) => SCOPE_RE.test(s)))
      throw Error('Invalid issuer.json: resource scopes');
    return { uri: u.href, name: String(r.name ?? u.host).slice(0, 80), scopes: [...new Set(r.scopes)] };
  });
  return { issuer: raw.issuer, listen, accessTtl, resources };
}

function writeJson(file, value) {
  writeFileSync(file + '.tmp', JSON.stringify(value), { mode: 0o600, flush: true });
  renameSync(file + '.tmp', file);
}

function loadJsonMap(file, label) {
  if (!existsSync(file)) return Object.create(null);
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw Error(`Invalid ${label}; refusing to start (fail closed)`);
  }
  const out = Object.create(null);
  for (const [k, v] of Object.entries(raw)) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) {
      throw Error(`Invalid ${label} entry; refusing to start (fail closed)`);
    }
    out[k] = v;
  }
  return out;
}

async function loadSigningKey(dir) {
  const file = join(dir, 'signing-key.pem');
  let privateKey;
  if (existsSync(file)) privateKey = createPrivateKey(readFileSync(file, 'utf8'));
  else {
    ({ privateKey } = await generateKeyPair('ES256', { extractable: true }));
    writeFileSync(file, await exportPKCS8(privateKey), { mode: 0o600, flag: 'wx', flush: true });
  }
  const publicJwk = await exportJWK(createPublicKey(privateKey));
  const kid = await calculateJwkThumbprint(publicJwk);
  return { privateKey, jwk: { ...publicJwk, kid, alg: 'ES256', use: 'sig' }, kid };
}

/**
 * @param {object} options
 * @param {string} options.dir        private state directory (signing key, clients, refresh tokens)
 * @param {string} options.ownerHash  sha256/base64url verifier of the owner password
 */
export async function createIssuer(
  settingsRaw,
  { dir, ownerHash, now = Date.now, refreshGraceMs = 60_000, rateLimit } = {}
) {
  const settings = loadIssuerSettings(settingsRaw);
  if (!valid(ownerHash)) throw Error('invalid owner verifier');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const origin = settings.issuer;
  const key = await loadSigningKey(dir);
  const clientsFile = join(dir, 'clients.json'),
    refreshFile = join(dir, 'refresh.json');
  const clients = loadJsonMap(clientsFile, 'clients.json');
  const refresh = loadJsonMap(refreshFile, 'refresh.json');
  const tickets = new Map(),
    codes = new Map();
  const resourceFor = (uri) => settings.resources.find((r) => r.uri === uri);
  const keep = (map, value, ttlMs = TICKET_TTL_MS) => {
    const t = now();
    for (const [k, v] of map) if (v.until <= t) map.delete(k);
    if (map.size >= MAX_PENDING) throw new ServerError('busy');
    const id = randomToken();
    map.set(id, { ...value, until: t + ttlMs });
    return id;
  };
  const pruneClients = (t = now()) => {
    for (const k of Object.keys(clients)) {
      if (typeof clients[k]?.expires_at === 'number' && clients[k].expires_at <= t) delete clients[k];
    }
  };
  const saveClients = () => {
    pruneClients(now());
    writeJson(clientsFile, clients);
  };
  const saveRefresh = () => {
    const t = now();
    for (const k of Object.keys(refresh)) if (refresh[k].until <= t) delete refresh[k];
    writeJson(refreshFile, refresh);
  };
  const getLiveClient = (id) => {
    if (typeof id !== 'string' || !Object.hasOwn(clients, id)) return undefined;
    const c = clients[id];
    if (typeof c?.expires_at === 'number' && c.expires_at <= now()) return undefined;
    return c;
  };

  // RFC 8707: bind the grant to exactly one configured resource server.
  function chooseResource(resource) {
    if (resource === undefined) {
      if (settings.resources.length === 1) return settings.resources[0];
      throw new InvalidTargetError('resource is required');
    }
    const found = resourceFor(resource.href);
    if (!found) throw new InvalidTargetError('Unknown resource');
    return found;
  }

  async function mint({ actor, client_id, resource, scopes, connection_id, connection_name, connection_color }) {
    const tMs = now();
    for (const k of Object.keys(refresh)) if (refresh[k].until <= tMs) delete refresh[k];
    if (Object.keys(refresh).length >= MAX_TOKENS) throw new ServerError('busy');

    const t = Math.floor(tMs / 1000);
    const access_token = await new SignJWT({
      scope: scopes.join(' '),
      client_id,
      actor,
      ...(connection_id ? { connection_id } : {}),
      ...(connection_name ? { connection_name } : {}),
      ...(connection_color ? { connection_color } : {}),
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid: key.kid })
      .setIssuer(origin)
      .setSubject('owner')
      .setAudience(resource)
      .setJti(randomToken())
      .setIssuedAt(t)
      .setExpirationTime(t + settings.accessTtl)
      .sign(key.privateKey);
    const refresh_token = randomToken();
    refresh[digest(refresh_token)] = {
      actor,
      client_id,
      resource,
      scopes,
      ...(connection_id ? { connection_id } : {}),
      ...(connection_name ? { connection_name } : {}),
      ...(connection_color ? { connection_color } : {}),
      until: tMs + 30 * 86_400_000,
    };
    saveRefresh();
    return {
      access_token,
      token_type: 'Bearer',
      expires_in: settings.accessTtl,
      scope: scopes.join(' '),
      refresh_token,
    };
  }

  const provider = {
    clientsStore: {
      getClient: (id) => getLiveClient(id),
      registerClient(info) {
        const checked = validateRegistrationMetadata(info);
        if (!checked.ok) throw new InvalidClientMetadataError(checked.error);
        const t = now();
        pruneClients(t);
        if (Object.keys(clients).length >= MAX_CLIENTS) throw new ServerError('busy');
        const client_id = newClientId();
        const client_id_issued_at = Math.floor(t / 1000);
        const stored = {
          redirect_uris: checked.value.redirect_uris,
          ...(checked.value.client_name ? { client_name: checked.value.client_name } : {}),
          token_endpoint_auth_method: 'none',
          grant_types: checked.value.grant_types,
          response_types: checked.value.response_types,
          scope: undefined,
          client_id,
          client_id_issued_at,
          created_at: t,
          expires_at: t + UNAPPROVED_CLIENT_TTL_MS,
        };
        clients[client_id] = stored;
        saveClients();
        return {
          client_id,
          client_id_issued_at,
          redirect_uris: stored.redirect_uris,
          ...(stored.client_name ? { client_name: stored.client_name } : {}),
          token_endpoint_auth_method: 'none',
          grant_types: stored.grant_types,
          response_types: stored.response_types,
        };
      },
    },
    async authorize(client, params, res) {
      // Exact redirect_uri match is also enforced pre-redirect in middleware; re-verify here.
      if (
        typeof params.redirectUri !== 'string' ||
        validateRedirectUri(params.redirectUri) !== params.redirectUri ||
        !Array.isArray(client.redirect_uris) ||
        !client.redirect_uris.includes(params.redirectUri)
      ) {
        throw new InvalidRequestError('bad redirect_uri');
      }
      if (!valid(params.codeChallenge)) throw new InvalidRequestError('bad code_challenge');
      const state = validateState(params.state);
      if (!state) throw new InvalidRequestError('state is required');
      const resource = chooseResource(params.resource);
      const scopes = params.scopes?.length ? [...new Set(params.scopes)] : resource.scopes;
      if (!scopes.every((s) => resource.scopes.includes(s))) throw new InvalidScopeError('Unsupported scope');
      const actor = actorForRedirectUri(params.redirectUri);
      const ticket = keep(
        tickets,
        {
          client_id: client.client_id,
          redirect_uri: params.redirectUri,
          state,
          code_challenge: params.codeChallenge,
          actor,
          resource: resource.uri,
          scopes,
          claimed_name: client.client_name,
        },
        TICKET_TTL_MS
      );
      res.setHeader('Referrer-Policy', 'strict-origin');
      res.setHeader('Content-Security-Policy', consentCspHeader(params.redirectUri));
      res.setHeader(
        'Set-Cookie',
        '__Host-a1issuer=' + ticket + '; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict'
      );
      res
        .status(200)
        .type('text/html; charset=utf-8')
        .send(
          renderConsentPage({
            headingPrefix: 'Paseo A1',
            actor,
            claimedName: client.client_name,
            redirectUri: params.redirectUri,
            resourceName: resource.name,
            resourceUri: resource.uri,
            scopes,
            ticket,
          })
        );
    },
    async challengeForAuthorizationCode(client, code) {
      const grant = codes.get(code);
      if (!grant || grant.until <= now() || grant.client_id !== client.client_id)
        throw new InvalidGrantError('Invalid authorization code');
      return grant.code_challenge;
    },
    async exchangeAuthorizationCode(client, code, _verifier, redirectUri, resource) {
      const grant = codes.get(code);
      if (!grant || grant.until <= now() || grant.client_id !== client.client_id)
        throw new InvalidGrantError('Invalid authorization code');
      codes.delete(code);
      if (grant.redirect_uri !== redirectUri) throw new InvalidGrantError('redirect_uri mismatch');
      if (resource && resource.href !== grant.resource) throw new InvalidTargetError('resource mismatch');
      return mint(grant);
    },
    async exchangeRefreshToken(client, token, scopes, resource) {
      const key0 = digest(token);
      const old = Object.hasOwn(refresh, key0) ? refresh[key0] : undefined;
      if (!old || old.until <= now() || old.client_id !== client.client_id)
        throw new InvalidGrantError('Invalid refresh token');
      if (resource && resource.href !== old.resource) throw new InvalidTargetError('resource mismatch');
      const granted = scopes?.length ? [...new Set(scopes)] : old.scopes;
      if (!granted.every((s) => old.scopes.includes(s))) throw new InvalidScopeError('Scope was not granted');
      if (refreshGraceMs > 0) old.until = Math.min(old.until, now() + refreshGraceMs);
      else delete refresh[key0];
      if (Object.hasOwn(clients, client.client_id) && typeof clients[client.client_id].expires_at === 'number') {
        clients[client.client_id].expires_at = now() + APPROVED_CLIENT_TTL_MS;
        saveClients();
      }
      return mint({ ...old, scopes: granted });
    },
    async verifyAccessToken() {
      throw new Error('The issuer does not serve resources');
    },
    async revokeToken(client, { token }) {
      const key0 = digest(token);
      const old = Object.hasOwn(refresh, key0) ? refresh[key0] : undefined;
      if (old?.client_id === client.client_id) {
        delete refresh[key0];
        // Also clear grace-window predecessor refresh tokens for the same connection only.
        if (old.connection_id) {
          for (const k of Object.keys(refresh)) {
            if (refresh[k]?.client_id === client.client_id && refresh[k]?.connection_id === old.connection_id) {
              delete refresh[k];
            }
          }
        }
        saveRefresh();
      }
    },
  };

  const metadata = {
    issuer: origin,
    authorization_endpoint: origin + '/authorize',
    token_endpoint: origin + '/token',
    registration_endpoint: origin + '/register',
    revocation_endpoint: origin + '/revoke',
    jwks_uri: origin + '/.well-known/jwks.json',
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    scopes_supported: [...new Set(settings.resources.flatMap((r) => r.scopes))],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    revocation_endpoint_auth_methods_supported: ['none'],
    authorization_response_iss_parameter_supported: true,
  };

  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 'loopback');
  app.use((req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    next();
  });
  app.use('/.well-known/oauth-authorization-server', metadataHandler(metadata));
  app.get('/.well-known/jwks.json', (req, res) => {
    res.setHeader('Cache-Control', 'public, max-age=300');
    res.json({ keys: [key.jwk] });
  });

  // Pre-redirect guard on /authorize: enforce exact registered redirect_uri match
  // (no loopback port relaxation) and valid nonce before the SDK handler can issue
  // any error redirect.
  app.use('/authorize', express.urlencoded({ extended: false, limit: '16kb' }), (req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'POST') return next();
    const p = req.method === 'POST' ? req.body ?? {} : req.query ?? {};
    const client = typeof p.client_id === 'string' ? getLiveClient(p.client_id) : undefined;
    if (!client) {
      return res.status(400).json({ error: 'invalid_client', error_description: 'Invalid client_id' });
    }
    const requestedRedirect = p.redirect_uri;
    if (requestedRedirect !== undefined) {
      if (
        typeof requestedRedirect !== 'string' ||
        validateRedirectUri(requestedRedirect) !== requestedRedirect ||
        !Array.isArray(client.redirect_uris) ||
        !client.redirect_uris.includes(requestedRedirect)
      ) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Unregistered redirect_uri' });
      }
    } else if (!Array.isArray(client.redirect_uris) || client.redirect_uris.length !== 1) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri is required' });
    }
    if (p.nonce !== undefined && validateNonce(p.nonce) === null) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid nonce' });
    }
    next();
  });

  app.use('/authorize', authorizationHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));
  app.use('/token', tokenHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));
  app.use(
    '/register',
    clientRegistrationHandler({
      clientsStore: provider.clientsStore,
      clientIdGeneration: false,
      ...(rateLimit !== undefined ? { rateLimit } : {}),
    })
  );
  app.use('/revoke', revocationHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));

  let failures = [];
  app.post('/approve', express.urlencoded({ extended: false, limit: '16kb' }), (req, res) => {
    const text = (code, msg) => res.status(code).type('text/plain; charset=utf-8').send(msg);
    const p = req.body ?? {};
    const info = typeof p.ticket === 'string' ? tickets.get(p.ticket) : undefined;
    if (!info || info.until <= now())
      return text(400, 'This connection request has expired. Start the connection again from the original app.');
    if (req.headers.origin !== origin || !req.headers.cookie?.split(/; */).includes('__Host-a1issuer=' + p.ticket))
      return text(
        400,
        'Could not confirm the browser that started this connection. Allow cookies in the same browser and start again from the original app.'
      );
    if (p.decision === 'deny') {
      tickets.delete(p.ticket);
      return res.redirect(
        303,
        appendRedirectParams(info.redirect_uri, { error: 'access_denied', state: info.state, iss: origin })
      );
    }
    failures = failures.filter((t) => t > now() - 60_000);
    if (failures.length >= 10) return text(429, 'Too many attempts. Wait a minute.');
    if (!safeEqual(digest(String(p.password ?? '')), ownerHash)) {
      failures.push(now());
      return text(403, 'The password does not match. Go back and try again.');
    }
    const ownerLabel = sanitizeOwnerLabelInput(p);
    if (!ownerLabel.ok) return text(400, ownerLabel.error);

    tickets.delete(p.ticket);
    const connection_id = newConnectionId();
    if (Object.hasOwn(clients, info.client_id) && typeof clients[info.client_id].expires_at === 'number') {
      clients[info.client_id].expires_at = now() + APPROVED_CLIENT_TTL_MS;
      saveClients();
    }
    const code = keep(
      codes,
      {
        ...info,
        connection_id,
        ...(ownerLabel.value.name ? { connection_name: ownerLabel.value.name } : {}),
        ...(ownerLabel.value.color ? { connection_color: ownerLabel.value.color } : {}),
      },
      CODE_TTL_MS
    );
    res.redirect(303, appendRedirectParams(info.redirect_uri, { code, state: info.state, iss: origin }));
  });
  app.use((req, res) => res.status(404).json({ error: 'not_found' }));
  return { app, settings, metadata, jwk: key.jwk };
}

export async function startIssuer(configDir, { onListening } = {}) {
  if (process.platform !== 'win32') process.umask(0o077);
  const dir = resolve(configDir);
  const raw = JSON.parse(readFileSync(join(dir, 'issuer.json'), 'utf8'));
  const ownerHash = readFileSync(join(dir, 'owner.hash'), 'utf8').trim();
  const { app, settings, metadata } = await createIssuer(raw, { dir: join(dir, 'state'), ownerHash });
  const server = app.listen(settings.listen.port, settings.listen.host, () =>
    onListening?.({ settings, metadata, configDir: dir, server })
  );
  return { server, settings, configDir: dir };
}
