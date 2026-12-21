import express from 'express';
import { createPrivateKey, createPublicKey, randomBytes, timingSafeEqual } from 'node:crypto';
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
import { digest, identify } from '../gateway/oauth.js';

// Standalone OAuth 2.1 authorization server for the A1 resource servers.
//
// It only authenticates the owner and issues tokens. It never talks to a Paseo
// daemon. Each resource server (an A1 gateway, or any other MCP server that
// verifies these tokens) is a separate audience: an access token is a short-lived JWT
// (RFC 9068 shape, ES256) whose `aud` is exactly the RFC 8707 `resource` the
// owner approved, so a token for one resource server is useless at another.
//
// The authorize/token/register/revoke endpoints, PKCE S256 verification and
// metadata come from the MCP TypeScript SDK; this module supplies the owner
// consent step, the key, and the token minting.

const SCOPE_RE = /^[a-z0-9]+:[a-z0-9_-]+$/;
const random = () => randomBytes(32).toString('base64url');
const valid = (s) => typeof s === 'string' && /^[\w-]{43}$/.test(s);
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
export async function createIssuer(settingsRaw, { dir, ownerHash, now = Date.now, refreshGraceMs = 60_000 }) {
  const settings = loadIssuerSettings(settingsRaw);
  if (!valid(ownerHash)) throw Error('invalid owner verifier');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const origin = settings.issuer;
  const key = await loadSigningKey(dir);
  const clientsFile = join(dir, 'clients.json'),
    refreshFile = join(dir, 'refresh.json');
  const clients = existsSync(clientsFile) ? JSON.parse(readFileSync(clientsFile, 'utf8')) : {};
  const refresh = existsSync(refreshFile) ? JSON.parse(readFileSync(refreshFile, 'utf8')) : {};
  const tickets = new Map(),
    codes = new Map();
  const resourceFor = (uri) => settings.resources.find((r) => r.uri === uri);
  const keep = (map, value) => {
    const t = now();
    for (const [k, v] of map) if (v.until <= t) map.delete(k);
    if (map.size >= 512) throw new ServerError('busy');
    const id = random();
    map.set(id, { ...value, until: t + 300_000 });
    return id;
  };
  const saveRefresh = () => {
    const t = now();
    for (const [k, v] of Object.entries(refresh)) if (v.until <= t) delete refresh[k];
    writeJson(refreshFile, refresh);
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

  async function mint({ actor, client_id, resource, scopes }) {
    const t = Math.floor(now() / 1000);
    const access_token = await new SignJWT({ scope: scopes.join(' '), client_id, actor })
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid: key.kid })
      .setIssuer(origin)
      .setSubject('owner')
      .setAudience(resource)
      .setJti(random())
      .setIssuedAt(t)
      .setExpirationTime(t + settings.accessTtl)
      .sign(key.privateKey);
    const refresh_token = random();
    refresh[digest(refresh_token)] = { actor, client_id, resource, scopes, until: now() + 30 * 86_400_000 };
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
      getClient: (id) => clients[id],
      // Only the two assistant callback families may register. The client id is
      // a deterministic public identifier of the exact redirect URI.
      registerClient(info) {
        const uri = info.redirect_uris?.[0];
        if (info.redirect_uris?.length !== 1 || typeof uri !== 'string' || !identify(uri))
          throw new InvalidClientMetadataError('redirect_uris must be one supported assistant callback');
        const client_id = digest(uri);
        if (!clients[client_id] && Object.keys(clients).length >= 256) throw new ServerError('busy');
        const client = {
          redirect_uris: [uri],
          client_name: typeof info.client_name === 'string' ? info.client_name.slice(0, 80) : undefined,
          token_endpoint_auth_method: 'none',
          grant_types: ['authorization_code', 'refresh_token'],
          response_types: ['code'],
          scope: undefined,
          client_id,
        };
        clients[client_id] = client;
        writeJson(clientsFile, clients);
        return client;
      },
    },
    async authorize(client, params, res) {
      const actor = identify(params.redirectUri);
      if (!actor || client.client_id !== digest(params.redirectUri)) throw new InvalidRequestError('bad client');
      if (!valid(params.codeChallenge)) throw new InvalidRequestError('bad code_challenge');
      if (!params.state || params.state.length > 2048) throw new InvalidRequestError('state is required');
      const resource = chooseResource(params.resource);
      const scopes = params.scopes?.length ? [...new Set(params.scopes)] : resource.scopes;
      if (!scopes.every((s) => resource.scopes.includes(s))) throw new InvalidScopeError('Unsupported scope');
      const ticket = keep(tickets, {
        client_id: client.client_id,
        redirect_uri: params.redirectUri,
        state: params.state,
        code_challenge: params.codeChallenge,
        actor,
        resource: resource.uri,
        scopes,
      });
      res.setHeader('Referrer-Policy', 'strict-origin');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'none'; form-action 'self' " +
          new URL(params.redirectUri).origin +
          "; frame-ancestors 'none'; base-uri 'none'"
      );
      res.setHeader(
        'Set-Cookie',
        '__Host-a1issuer=' + ticket + '; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict'
      );
      const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);
      res
        .status(200)
        .type('text/html; charset=utf-8')
        .send(
          '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect to Paseo</title><h1>Paseo A1 · ' +
            (actor === 'dots' ? 'OpenAI' : 'Claude') +
            '</h1><p>This lets the connector use <b>' +
            esc(resource.name) +
            '</b> with these permissions: <code>' +
            esc(scopes.join(' ')) +
            '</code>. The access works only for that resource and expires quickly.</p>' +
            '<p>Approve only a connection you started yourself. After 5 minutes you must start again from the original app.</p><form method="post" action="/approve"><input type="hidden" name="ticket" value="' +
            ticket +
            '"><label>Owner password <input name="password" type="password" required autocomplete="current-password"></label><button>Allow connection</button></form></html>'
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
      const old = refresh[key0];
      if (!old || old.until <= now() || old.client_id !== client.client_id)
        throw new InvalidGrantError('Invalid refresh token');
      if (resource && resource.href !== old.resource) throw new InvalidTargetError('resource mismatch');
      const granted = scopes?.length ? [...new Set(scopes)] : old.scopes;
      if (!granted.every((s) => old.scopes.includes(s))) throw new InvalidScopeError('Scope was not granted');
      if (refreshGraceMs > 0) old.until = Math.min(old.until, now() + refreshGraceMs);
      else delete refresh[key0];
      return mint({ ...old, scopes: granted });
    },
    async verifyAccessToken() {
      throw new Error('The issuer does not serve resources');
    },
    async revokeToken(client, { token }) {
      const old = refresh[digest(token)];
      if (old?.client_id === client.client_id) {
        delete refresh[digest(token)];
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
  app.use('/authorize', authorizationHandler({ provider }));
  app.use('/token', tokenHandler({ provider }));
  app.use('/register', clientRegistrationHandler({ clientsStore: provider.clientsStore, clientIdGeneration: false }));
  app.use('/revoke', revocationHandler({ provider }));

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
    failures = failures.filter((t) => t > now() - 60_000);
    if (failures.length >= 10) return text(429, 'Too many attempts. Wait a minute.');
    if (!safeEqual(digest(String(p.password ?? '')), ownerHash)) {
      failures.push(now());
      return text(403, 'The password does not match. Go back and try again.');
    }
    tickets.delete(p.ticket);
    const code = keep(codes, info);
    const redirect = new URL(info.redirect_uri);
    redirect.search = new URLSearchParams({ code, state: info.state, iss: origin });
    res.redirect(303, redirect.href);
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
