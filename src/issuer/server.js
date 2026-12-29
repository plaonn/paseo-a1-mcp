import express from 'express';
import { createPrivateKey, createPublicKey, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { SignJWT, calculateJwkThumbprint, compactVerify, exportJWK, exportPKCS8, generateKeyPair, jwtVerify } from 'jose';
import { authorizationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/authorize.js';
import { tokenHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/token.js';
import { revocationHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/revoke.js';
import { metadataHandler } from '@modelcontextprotocol/sdk/server/auth/handlers/metadata.js';
import {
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
  clientIpFromReq,
  consentCspHeader,
  createIpRateLimiter,
  digest,
  identify,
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
} from '../gateway/oauth-policy.js';
import { bindingCookie, bindingName, loadGoogleOwner, ownerCheck } from './google-owner.js';

// Standalone OAuth 2.1 authorization server for the A1 resource servers.
//
// It only authenticates the owner and issues tokens. It never talks to a Paseo
// daemon. Each resource server (an A1 gateway, or any other MCP server that
// verifies these tokens) is a separate audience: an access token is a short-lived JWT
// (RFC 9068 shape, ES256) whose `aud` is exactly the RFC 8707 `resource` the
// owner approved, so a token for one resource server is useless at another.
//
// Security invariants:
// - Recognized callbacks ('dots', 'claude') keep deterministic client_id = digest(uri)
//   in reserved capacity so invalid /register spam or generic client volume cannot block them.
// - Generic clients are rate-limited per IP, bounded to MAX_CLIENTS, and evict only the
//   oldest unapproved/ungranted registration (approved/granted clients are never evicted).
// - Generic clients never receive a 302 error redirect from /authorize before informed
//   owner consent (eliminating pre-consent open redirect via DCR).
// - Refresh rotation records the successor synchronously before awaiting JWT signing and
//   revalidates revocation after signing, eliminating the concurrent refresh/revoke race.

const SCOPE_RE = /^[a-z0-9]+:[a-z0-9_-]+$/;
const ACTOR_RE = /^[a-z0-9_-]{1,32}$/;
const STATIC_CLIENT_ID_RE = /^[A-Za-z0-9_-]{16,128}$/;
const INTROSPECT_CLIENT_RE = /^[A-Za-z0-9._-]{1,128}$/;
const REVOCATION_TOMBSTONE_MS = 10 * 60 * 1000;
const DURABLE_CHAIN_REVOKE_MS = 30 * 86_400_000 + 60_000;
const escHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const valid = (s) => typeof s === 'string' && HASH_RE.test(s);
const safeEqual = (a, b) => {
  const x = Buffer.from(a),
    y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
};

const LEGACY_A1_RESOURCE_NAME = 'Paseo A1';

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
  const seenIntrospect = new Set();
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
    const ownerAuth = r.owner_auth === undefined ? 'password' : r.owner_auth;
    if (!['password', 'google'].includes(ownerAuth) || Object.hasOwn(r, 'ownerAuth'))
      throw Error('Invalid issuer.json: resource owner_auth');
    if (Object.hasOwn(r, 'allowedActors')) throw Error('Invalid issuer.json: resource allowed_actors');
    let allowedActors;
    if (r.allowed_actors !== undefined) {
      if (
        !Array.isArray(r.allowed_actors) ||
        r.allowed_actors.length === 0 ||
        !r.allowed_actors.every((a) => typeof a === 'string' && ACTOR_RE.test(a))
      )
        throw Error('Invalid issuer.json: resource allowed_actors');
      allowedActors = [...new Set(r.allowed_actors)];
    }
    let introspection;
    if (r.introspection !== undefined) {
      const cfg = r.introspection;
      if (
        !cfg ||
        typeof cfg !== 'object' ||
        Array.isArray(cfg) ||
        Object.hasOwn(cfg, 'clientId') ||
        Object.hasOwn(cfg, 'secretHash') ||
        typeof cfg.client_id !== 'string' ||
        !INTROSPECT_CLIENT_RE.test(cfg.client_id) ||
        !valid(cfg.secret_hash)
      )
        throw Error('Invalid issuer.json: resource introspection');
      if (seenIntrospect.has(cfg.client_id)) throw Error('Invalid issuer.json: duplicate introspection client_id');
      seenIntrospect.add(cfg.client_id);
      introspection = { clientId: cfg.client_id, secretHash: cfg.secret_hash };
    }
    return {
      uri: u.href,
      name: String(r.name ?? u.host).slice(0, 80),
      scopes: [...new Set(r.scopes)],
      ownerAuth,
      allowedActors,
      introspection,
    };
  });
  if (Object.hasOwn(raw, 'staticClients')) throw Error('Invalid issuer.json: static_clients');
  const staticClients = [];
  if (raw.static_clients !== undefined) {
    if (!Array.isArray(raw.static_clients) || raw.static_clients.length > 64)
      throw Error('Invalid issuer.json: static_clients');
    const seenClients = new Set();
    for (const c of raw.static_clients) {
      if (!c || typeof c !== 'object' || Array.isArray(c)) throw Error('Invalid issuer.json: static_clients');
      if (Object.hasOwn(c, 'clientId') || Object.hasOwn(c, 'redirectUris') || Object.hasOwn(c, 'returnMode'))
        throw Error('Invalid issuer.json: static_clients');
      if (
        typeof c.client_id !== 'string' ||
        !STATIC_CLIENT_ID_RE.test(c.client_id) ||
        c.client_id.startsWith('cli_') ||
        seenClients.has(c.client_id)
      )
        throw Error('Invalid issuer.json: static client_id');
      seenClients.add(c.client_id);
      if (typeof c.name !== 'string' || !c.name.trim() || c.name.length > 80)
        throw Error('Invalid issuer.json: static client name');
      if (typeof c.actor !== 'string' || !ACTOR_RE.test(c.actor) || ['dots', 'claude', 'client'].includes(c.actor))
        throw Error('Invalid issuer.json: static client actor');
      if (!Array.isArray(c.redirect_uris) || c.redirect_uris.length === 0 || c.redirect_uris.length > 4)
        throw Error('Invalid issuer.json: static client redirect_uris');
      const redirectUris = c.redirect_uris.map((uri) => {
        if (typeof uri !== 'string' || validateRedirectUri(uri) !== uri)
          throw Error('Invalid issuer.json: static client redirect_uri');
        if (new URL(uri).protocol !== 'https:' || identify(uri))
          throw Error('Invalid issuer.json: static client redirect_uri must be exact non-DCR https');
        return uri;
      });
      if (!Array.isArray(c.resources) || c.resources.length === 0)
        throw Error('Invalid issuer.json: static client resources');
      const clientResources = [
        ...new Set(
          c.resources.map((uri) => {
            let parsed;
            try {
              parsed = new URL(uri);
            } catch {
              throw Error('Invalid issuer.json: static client resource');
            }
            if (!seen.has(parsed.href)) throw Error('Invalid issuer.json: static client unknown resource');
            return parsed.href;
          })
        ),
      ];
      const returnMode = c.return_mode === undefined ? 'redirect' : c.return_mode;
      if (!['redirect', 'page'].includes(returnMode))
        throw Error('Invalid issuer.json: static client return_mode');
      staticClients.push({
        client_id: c.client_id,
        client_name: c.name.trim(),
        actor: c.actor,
        redirect_uris: [...new Set(redirectUris)],
        resources: clientResources,
        returnMode,
        static: true,
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: undefined,
      });
    }
  }
  const googleOwner = raw.google_owner === undefined ? undefined : loadGoogleOwner(raw.google_owner);
  if (Boolean(googleOwner) !== resources.some((r) => r.ownerAuth === 'google'))
    throw Error('Invalid issuer.json: google_owner and a resource with owner_auth "google" go together');
  return { issuer: raw.issuer, listen, accessTtl, resources, staticClients, googleOwner };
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

function loadAccessState(file) {
  const empty = () => ({
    active: Object.create(null),
    revoked_chains: Object.create(null),
    revoked_jtis: Object.create(null),
  });
  if (!existsSync(file)) return empty();
  const raw = JSON.parse(readFileSync(file, 'utf8'));
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) || raw.version !== 1) {
    throw Error('Invalid access.json; refusing to start (fail closed)');
  }
  const out = empty();
  if (!raw.active || typeof raw.active !== 'object' || Array.isArray(raw.active)) {
    throw Error('Invalid access.json active map; refusing to start (fail closed)');
  }
  for (const [k, v] of Object.entries(raw.active)) {
    if (!v || typeof v !== 'object' || Array.isArray(v) || typeof v.until !== 'number') {
      throw Error('Invalid access.json active entry; refusing to start (fail closed)');
    }
    out.active[k] = v;
  }
  for (const bucket of ['revoked_chains', 'revoked_jtis']) {
    if (!raw[bucket] || typeof raw[bucket] !== 'object' || Array.isArray(raw[bucket])) {
      throw Error(`Invalid access.json ${bucket}; refusing to start (fail closed)`);
    }
    for (const [k, v] of Object.entries(raw[bucket])) {
      if (typeof v !== 'number' || !Number.isFinite(v)) {
        throw Error(`Invalid access.json ${bucket} entry; refusing to start (fail closed)`);
      }
      out[bucket][k] = v;
    }
  }
  return out;
}

function cloneNullMap(src) {
  const out = Object.create(null);
  for (const [k, v] of Object.entries(src)) out[k] = v;
  return out;
}

function pruneMapByUntil(src, t) {
  const out = Object.create(null);
  for (const [k, v] of Object.entries(src)) {
    if (v && typeof v.until === 'number' && v.until > t) out[k] = v;
  }
  return out;
}

function serializeAccessState(state, t) {
  const active = pruneMapByUntil(state.active, t);
  const revoked_chains = Object.create(null);
  const revoked_jtis = Object.create(null);
  for (const [k, until] of Object.entries(state.revoked_chains)) {
    if (until > t) revoked_chains[k] = until;
  }
  for (const [k, until] of Object.entries(state.revoked_jtis)) {
    if (until > t) revoked_jtis[k] = until;
  }
  return { version: 1, active, revoked_chains, revoked_jtis };
}

async function loadSigningKey(dir) {
  const file = join(dir, 'signing-key.pem');
  let privateKey;
  if (existsSync(file)) privateKey = createPrivateKey(readFileSync(file, 'utf8'));
  else {
    ({ privateKey } = await generateKeyPair('ES256', { extractable: true }));
    writeFileSync(file, await exportPKCS8(privateKey), { mode: 0o600, flag: 'wx', flush: true });
  }
  const publicKey = createPublicKey(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk);
  return { privateKey, publicKey, jwk: { ...publicJwk, kid, alg: 'ES256', use: 'sig' }, kid };
}

function isRecognizedStoredClient(c) {
  return (
    c?.recognized === true ||
    (Array.isArray(c?.redirect_uris) && c.redirect_uris.length === 1 && Boolean(identify(c.redirect_uris[0])))
  );
}

/**
 * @param {object} options
 * @param {string} options.dir        private state directory (signing key, clients, refresh tokens)
 * @param {string} options.ownerHash  sha256/base64url verifier of the owner password
 */
export async function createIssuer(
  settingsRaw,
  {
    dir,
    ownerHash,
    now = Date.now,
    refreshGraceMs = 60_000,
    rateLimit,
    registerRateLimit,
    introspectRateLimit,
  } = {}
) {
  const settings = loadIssuerSettings(settingsRaw);
  if (!valid(ownerHash)) throw Error('invalid owner verifier');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const origin = settings.issuer;
  const key = await loadSigningKey(dir);
  const clientsFile = join(dir, 'clients.json'),
    refreshFile = join(dir, 'refresh.json'),
    accessFile = join(dir, 'access.json');
  const staticClients = new Map(settings.staticClients.map((c) => [c.client_id, c]));
  const introspectors = new Map(
    settings.resources.filter((r) => r.introspection).map((r) => [r.introspection.clientId, r])
  );
  const clients = loadJsonMap(clientsFile, 'clients.json');
  let refresh = loadJsonMap(refreshFile, 'refresh.json');
  // Noninterference: access.json is ONLY read/written when at least one resource enables introspection.
  let accessState = introspectors.size > 0 ? loadAccessState(accessFile) : null;
  const tickets = new Map(),
    codes = new Map();
  // Short-lived in-memory revocation tombstones eliminate the async SignJWT.sign() race.
  const revokedChains = new Map();
  const revokedKeys = new Map();
  const revokedJtis = new Map();
  // Ephemeral in-memory bridge for stateless recognized callbacks between /authorize and /approve.
  const pendingRecognized = new Map();

  const effectiveRegLimit =
    registerRateLimit !== undefined
      ? registerRateLimit
      : rateLimit === false
        ? false
        : { windowMs: 3600_000, max: 20 };
  const ipLimiter = effectiveRegLimit ? createIpRateLimiter(effectiveRegLimit) : null;

  const effectiveIntrospectAuthLimit =
    introspectRateLimit !== undefined
      ? introspectRateLimit
      : rateLimit === false
        ? false
        : { windowMs: 15 * 60_000, max: 20 };
  const introspectFailLimiter = effectiveIntrospectAuthLimit ? createIpRateLimiter(effectiveIntrospectAuthLimit) : null;
  const introspectCallLimiter =
    rateLimit === false ? null : createIpRateLimiter({ windowMs: 60_000, max: 600 });

  const resourceFor = (uri) => settings.resources.find((r) => r.uri === uri);
  const checkOwner = settings.googleOwner && ownerCheck(settings.googleOwner, { origin });
  const ownerMark = settings.googleOwner && digest(settings.googleOwner.email);
  const pruneTombstones = (t = now()) => {
    const cutoff = t - REVOCATION_TOMBSTONE_MS;
    for (const [k, ts] of revokedChains) if (ts <= cutoff) revokedChains.delete(k);
    for (const [k, ts] of revokedKeys) if (ts <= cutoff) revokedKeys.delete(k);
    for (const [k, ts] of revokedJtis) if (ts <= cutoff) revokedJtis.delete(k);
  };
  const keep = (map, value, ttlMs = TICKET_TTL_MS) => {
    const t = now();
    for (const [k, v] of map) if (v.until <= t) map.delete(k);
    if (map.size >= MAX_PENDING) throw new ServerError('busy');
    const id = randomToken();
    map.set(id, { ...value, until: t + ttlMs });
    return id;
  };
  const hasActiveRefresh = (clientId, t = now()) => {
    for (const k of Object.keys(refresh)) {
      const rec = refresh[k];
      if (rec?.client_id === clientId && rec.until > t) return true;
    }
    return false;
  };
  const pruneClients = (t = now()) => {
    for (const k of Object.keys(clients)) {
      const c = clients[k];
      if (isRecognizedStoredClient(c)) continue;
      if (typeof c?.expires_at === 'number' && c.expires_at <= t) delete clients[k];
    }
  };
  const countGenericClients = () => {
    let n = 0;
    for (const k of Object.keys(clients)) {
      if (!isRecognizedStoredClient(clients[k])) n++;
    }
    return n;
  };
  const evictOldestUnapprovedGenericClient = (t = now()) => {
    let oldestKey = null;
    let oldestCreated = Infinity;
    for (const k of Object.keys(clients)) {
      const c = clients[k];
      if (isRecognizedStoredClient(c)) continue;
      if (c.approved === true || hasActiveRefresh(c.client_id, t)) continue;
      const created = typeof c.created_at === 'number' ? c.created_at : 0;
      if (created < oldestCreated) {
        oldestCreated = created;
        oldestKey = k;
      }
    }
    if (!oldestKey) return false;
    delete clients[oldestKey];
    return true;
  };
  const saveClients = () => {
    pruneClients(now());
    writeJson(clientsFile, clients);
  };
  const saveRefresh = () => {
    const t = now();
    const pruned = pruneMapByUntil(refresh, t);
    writeJson(refreshFile, pruned);
    refresh = pruned;
  };
  const saveAccess = () => {
    if (!accessState) return;
    const t = now();
    const serialized = serializeAccessState(accessState, t);
    writeJson(accessFile, serialized);
    accessState = {
      active: serialized.active,
      revoked_chains: serialized.revoked_chains,
      revoked_jtis: serialized.revoked_jtis,
    };
  };
  const isChainRevoked = (chainKey, t = now()) =>
    Boolean(
      chainKey &&
        (revokedChains.has(chainKey) ||
          (accessState && Object.hasOwn(accessState.revoked_chains, chainKey) && accessState.revoked_chains[chainKey] > t))
    );
  const isJtiRevoked = (jti, t = now()) =>
    Boolean(
      jti &&
        (revokedJtis.has(jti) ||
          (accessState && Object.hasOwn(accessState.revoked_jtis, jti) && accessState.revoked_jtis[jti] > t))
    );
  const hasLiveRefreshChain = (clientId, chainField, chainValue, t = now()) => {
    if (!chainField || !chainValue) return false;
    for (const k of Object.keys(refresh)) {
      const rec = refresh[k];
      if (rec?.client_id === clientId && rec?.[chainField] === chainValue && rec.until > t && !revokedKeys.has(k)) {
        return true;
      }
    }
    return false;
  };
  const getLiveClient = (id) => {
    if (typeof id !== 'string') return undefined;
    if (staticClients.has(id)) return staticClients.get(id);
    if (Object.hasOwn(clients, id)) {
      const c = clients[id];
      if (!isRecognizedStoredClient(c) && typeof c?.expires_at === 'number' && c.expires_at <= now()) {
        return undefined;
      }
      return c;
    }
    const pending = pendingRecognized.get(id);
    if (pending && pending.until > now()) return pending.client;
    if (pending) pendingRecognized.delete(id);
    return undefined;
  };

  // RFC 8707: bind the grant to exactly one configured resource server.
  function chooseResource(resource, staticClient) {
    if (resource === undefined) {
      if (staticClient && staticClient.resources.length === 1) return resourceFor(staticClient.resources[0]);
      if (settings.resources.length === 1) return settings.resources[0];
      throw new InvalidTargetError('resource is required');
    }
    const found = resourceFor(resource.href);
    if (!found) throw new InvalidTargetError('Unknown resource');
    if (staticClient && !staticClient.resources.includes(found.uri))
      throw new InvalidTargetError('Client is not allowed for this resource');
    return found;
  }

  async function mint({
    actor,
    client_id,
    resource,
    scopes,
    connection_id,
    token_family,
    connection_name,
    connection_color,
    google_owner,
    sourceKey,
  }) {
    const tMs = now();
    pruneTombstones(tMs);
    const trackedAccess = Boolean(accessState && resourceFor(resource)?.introspection);
    const effectiveFamily = connection_id ? undefined : (token_family ?? (trackedAccess ? newTokenFamilyId() : undefined));
    const chainKey = connection_id ?? effectiveFamily ?? null;
    if (isChainRevoked(chainKey, tMs) || (sourceKey && revokedKeys.has(sourceKey))) {
      throw new InvalidGrantError('Invalid refresh token');
    }

    for (const k of Object.keys(refresh)) if (refresh[k].until <= tMs) delete refresh[k];
    if (Object.keys(refresh).length >= MAX_TOKENS) throw new ServerError('busy');

    if (trackedAccess) {
      for (const k of Object.keys(accessState.active)) if (accessState.active[k].until <= tMs) delete accessState.active[k];
      if (Object.keys(accessState.active).length >= MAX_TOKENS) throw new ServerError('busy');
    }

    // Synchronously pre-register the new refresh token (and allowlisted jti when introspected)
    // BEFORE awaiting SignJWT.sign() so a concurrent /revoke sees and removes both immediately.
    const refresh_token = randomToken();
    const newKey = digest(refresh_token);
    const jti = randomToken();
    const t = Math.floor(tMs / 1000);
    const newRefreshRec = {
      actor,
      client_id,
      resource,
      scopes,
      ...(connection_id ? { connection_id } : {}),
      ...(!connection_id && effectiveFamily ? { token_family: effectiveFamily } : {}),
      ...(google_owner ? { google_owner } : {}),
      ...(connection_name ? { connection_name } : {}),
      ...(connection_color ? { connection_color } : {}),
      until: tMs + 30 * 86_400_000,
    };
    const nextRefresh = cloneNullMap(refresh);
    nextRefresh[newKey] = newRefreshRec;
    const prunedRefresh = pruneMapByUntil(nextRefresh, tMs);
    writeJson(refreshFile, prunedRefresh);
    refresh = prunedRefresh;

    if (trackedAccess) {
      const nextAccess = {
        active: cloneNullMap(accessState.active),
        revoked_chains: cloneNullMap(accessState.revoked_chains),
        revoked_jtis: cloneNullMap(accessState.revoked_jtis),
      };
      nextAccess.active[jti] = {
        actor,
        client_id,
        resource,
        ...(connection_id ? { connection_id } : {}),
        ...(!connection_id && effectiveFamily ? { token_family: effectiveFamily } : {}),
        ...(google_owner ? { google_owner } : {}),
        until: (t + settings.accessTtl) * 1000,
      };
      try {
        const serialized = serializeAccessState(nextAccess, tMs);
        writeJson(accessFile, serialized);
        accessState = {
          active: serialized.active,
          revoked_chains: serialized.revoked_chains,
          revoked_jtis: serialized.revoked_jtis,
        };
      } catch (err) {
        delete refresh[newKey];
        try {
          saveRefresh();
        } catch {
          /* preserve original persistence error */
        }
        throw err;
      }
    }

    let access_token;
    try {
      access_token = await new SignJWT({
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
        .setJti(jti)
        .setIssuedAt(t)
        .setExpirationTime(t + settings.accessTtl)
        .sign(key.privateKey);
    } catch (err) {
      delete refresh[newKey];
      try {
        saveRefresh();
      } catch {
        /* preserve sign error */
      }
      if (trackedAccess && Object.hasOwn(accessState.active, jti)) {
        delete accessState.active[jti];
        try {
          saveAccess();
        } catch {
          /* preserve sign error */
        }
      }
      throw err;
    }

    // Revalidate after async signing: if /revoke ran while signing, abort and never return tokens.
    const postNow = now();
    if (
      !Object.hasOwn(refresh, newKey) ||
      refresh[newKey].until <= postNow ||
      isChainRevoked(chainKey, postNow) ||
      (sourceKey && revokedKeys.has(sourceKey)) ||
      (trackedAccess && (!Object.hasOwn(accessState.active, jti) || accessState.active[jti].until <= postNow || isJtiRevoked(jti, postNow)))
    ) {
      if (Object.hasOwn(refresh, newKey)) {
        delete refresh[newKey];
        try {
          saveRefresh();
        } catch {
          /* already fail-closed via tombstones */
        }
      }
      if (trackedAccess && Object.hasOwn(accessState.active, jti)) {
        delete accessState.active[jti];
        try {
          saveAccess();
        } catch {
          /* already fail-closed via tombstones */
        }
      }
      throw new InvalidGrantError('Refresh token was revoked');
    }

    return {
      access_token,
      token_type: 'Bearer',
      expires_in: settings.accessTtl,
      scope: scopes.join(' '),
      refresh_token,
    };
  }

  function consent(res, ticket, info) {
    const resource = resourceFor(info.resource);
    // Title and heading always come from the operator-validated resource name. A1-only
    // presentation (label fields, OpenAI event notes) is never inferred from scopes: it is
    // limited to the legacy A1 identity, i.e. the exact operator-set name 'Paseo A1'.
    // (A1 resources with another or no name get the generic, resource-titled page; the
    // label POST fields are still accepted and issued unchanged.)
    const a1Resource = resource.name === LEGACY_A1_RESOURCE_NAME;
    res.setHeader('Referrer-Policy', 'strict-origin');
    res.setHeader('Content-Security-Policy', consentCspHeader(info.redirect_uri));
    res.status(200).type('html').send(renderConsentPage({
      headingPrefix: resource.name,
      a1Features: a1Resource,
      actor: info.actor,
      verifiedLabel: info.verified_label,
      claimedName: info.claimed_name,
      redirectUri: info.redirect_uri,
      resourceName: resource.name,
      resourceUri: resource.uri,
      scopes: info.scopes,
      ticket,
      googleOwner: resource.ownerAuth === 'google',
    }));
  }

  const provider = {
    clientsStore: {
      getClient: (id) => getLiveClient(id),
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
      const staticClient = staticClients.get(client.client_id);
      const resource = chooseResource(params.resource, staticClient);
      const actor = staticClient ? staticClient.actor : actorForRedirectUri(params.redirectUri);
      if (resource.allowedActors && !resource.allowedActors.includes(actor))
        throw new InvalidRequestError('Client is not allowed for this resource');
      const scopes = params.scopes?.length ? [...new Set(params.scopes)] : resource.scopes;
      if (!scopes.every((s) => resource.scopes.includes(s))) throw new InvalidScopeError('Unsupported scope');
      const bind = resource.ownerAuth === 'google' ? randomToken() : undefined;
      let ticket;
      try {
        ticket = keep(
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
            ...(staticClient ? { verified_label: staticClient.client_name, return_mode: staticClient.returnMode } : {}),
            ...(bind && { bind: digest(bind) }),
          },
          TICKET_TTL_MS
        );
      } catch (err) {
        if (actor === 'client' || staticClient) {
          res.status(503).json({ error: 'temporarily_unavailable', error_description: 'Server busy' });
          return;
        }
        throw err;
      }
      if (bind) {
        res.setHeader('Set-Cookie', bindingCookie(ticket, bind, TICKET_TTL_MS / 1000));
        return res.redirect(302, '/approve?ticket=' + ticket);
      }
      res.setHeader(
        'Set-Cookie',
        '__Host-a1issuer=' + ticket + '; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict'
      );
      consent(res, ticket, tickets.get(ticket));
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
      const t = now();
      pruneTombstones(t);
      const key0 = digest(token);
      const old = Object.hasOwn(refresh, key0) ? refresh[key0] : undefined;
      if (!old || old.until <= t || old.client_id !== client.client_id)
        throw new InvalidGrantError('Invalid refresh token');
      const existingChain = old.connection_id ?? old.token_family ?? null;
      if (revokedKeys.has(key0) || isChainRevoked(existingChain, t)) {
        throw new InvalidGrantError('Invalid refresh token');
      }
      if (resource && resource.href !== old.resource) throw new InvalidTargetError('resource mismatch');
      const current = resourceFor(old.resource);
      if (!current || old.google_owner !== (current.ownerAuth === 'google' ? ownerMark : undefined))
        throw new InvalidGrantError('Owner sign-in is required again');
      if (current.allowedActors && !current.allowedActors.includes(old.actor))
        throw new InvalidGrantError('Client is not allowed for this resource');
      const staticClient = staticClients.get(client.client_id);
      if (staticClient && (!staticClient.resources.includes(current.uri) || staticClient.actor !== old.actor))
        throw new InvalidGrantError('Client is not allowed for this resource');
      const granted = scopes?.length ? [...new Set(scopes)] : old.scopes;
      if (!granted.every((s) => old.scopes.includes(s) && current.scopes.includes(s)))
        throw new InvalidScopeError('Scope was not granted');

      // Link legacy rotated refresh chains synchronously before grace clamping and signing.
      const token_family = old.connection_id ? undefined : (old.token_family ?? newTokenFamilyId());
      if (!old.connection_id) old.token_family = token_family;

      if (refreshGraceMs > 0) old.until = Math.min(old.until, t + refreshGraceMs);
      else delete refresh[key0];

      if (Object.hasOwn(clients, client.client_id) && !isRecognizedStoredClient(clients[client.client_id])) {
        clients[client.client_id].approved = true;
        clients[client.client_id].expires_at = t + APPROVED_CLIENT_TTL_MS;
        saveClients();
      }
      return mint({ ...old, token_family, scopes: granted, sourceKey: key0 });
    },
    async verifyAccessToken() {
      throw new Error('The issuer does not serve resources');
    },
    async revokeToken(client, { token }) {
      const t = now();
      pruneTombstones(t);

      // Step 1: Resolve what is being revoked WITHOUT mutating durable maps yet.
      // Untrusted JWT parsing errors are caught narrowly; storage errors MUST propagate (HTTP 500).
      let matchedRefreshKey = null;
      let matchedJti = null;
      let jtiUntil = t + settings.accessTtl * 1000 + 60_000;
      let chainField = null;
      let chainValue = null;
      let trackedResource = false;

      const key0 = digest(token);
      const old = Object.hasOwn(refresh, key0) ? refresh[key0] : undefined;
      if (old?.client_id === client.client_id) {
        matchedRefreshKey = key0;
        chainField = old.connection_id ? 'connection_id' : old.token_family ? 'token_family' : null;
        chainValue = chainField ? old[chainField] : null;
        trackedResource = Boolean(accessState && resourceFor(old.resource)?.introspection);
      } else if (typeof token === 'string' && token.length <= 4096 && token.split('.').length === 3) {
        let payload = null;
        try {
          const { payload: rawPayload, protectedHeader } = await compactVerify(token, key.publicKey, {
            algorithms: ['ES256'],
          });
          if (protectedHeader.alg === 'ES256' && protectedHeader.typ === 'at+jwt') {
            payload = JSON.parse(Buffer.from(rawPayload).toString('utf8'));
          }
        } catch {
          /* RFC 7009: invalid or foreign tokens return 200 without revealing state */
          return;
        }
        if (!payload || payload.iss !== origin || payload.client_id !== client.client_id || typeof payload.jti !== 'string') {
          return;
        }
        matchedJti = payload.jti;
        jtiUntil = Math.max(t, (Number(payload.exp) || 0) * 1000) + 60_000;
        const active = accessState && Object.hasOwn(accessState.active, matchedJti) ? accessState.active[matchedJti] : undefined;
        chainField = active?.connection_id
          ? 'connection_id'
          : active?.token_family
            ? 'token_family'
            : typeof payload.connection_id === 'string'
              ? 'connection_id'
              : null;
        chainValue = chainField ? (active?.[chainField] ?? payload[chainField]) : null;
        trackedResource = Boolean(accessState && (active || (typeof payload.aud === 'string' && resourceFor(payload.aud)?.introspection)));
      } else {
        return;
      }

      // Step 2: Prepare copy-on-write next snapshots and mark in-memory fail-closed tombstones immediately.
      if (matchedRefreshKey) revokedKeys.set(matchedRefreshKey, t);
      if (matchedJti) revokedJtis.set(matchedJti, t);
      if (chainValue) revokedChains.set(chainValue, t);

      const nextRefresh = cloneNullMap(refresh);
      let refreshChanged = false;
      if (matchedRefreshKey && Object.hasOwn(nextRefresh, matchedRefreshKey)) {
        delete nextRefresh[matchedRefreshKey];
        refreshChanged = true;
      }
      if (chainField && chainValue) {
        for (const k of Object.keys(nextRefresh)) {
          if (nextRefresh[k]?.client_id === client.client_id && nextRefresh[k]?.[chainField] === chainValue) {
            revokedKeys.set(k, t);
            delete nextRefresh[k];
            refreshChanged = true;
          }
        }
      }

      let nextAccess = null;
      let accessChanged = false;
      if (accessState && trackedResource) {
        nextAccess = {
          active: cloneNullMap(accessState.active),
          revoked_chains: cloneNullMap(accessState.revoked_chains),
          revoked_jtis: cloneNullMap(accessState.revoked_jtis),
        };
        if (matchedJti) {
          if (Object.hasOwn(nextAccess.active, matchedJti)) delete nextAccess.active[matchedJti];
          nextAccess.revoked_jtis[matchedJti] = Math.max(nextAccess.revoked_jtis[matchedJti] ?? 0, jtiUntil);
          accessChanged = true;
        }
        if (chainField && chainValue) {
          nextAccess.revoked_chains[chainValue] = Math.max(
            nextAccess.revoked_chains[chainValue] ?? 0,
            t + DURABLE_CHAIN_REVOKE_MS
          );
          accessChanged = true;
          for (const k of Object.keys(nextAccess.active)) {
            const rec = nextAccess.active[k];
            if (rec?.client_id === client.client_id && rec?.[chainField] === chainValue) {
              revokedJtis.set(k, t);
              nextAccess.revoked_jtis[k] = Math.max(nextAccess.revoked_jtis[k] ?? 0, Math.max(t, rec.until) + 60_000);
              delete nextAccess.active[k];
            }
          }
        }
      }

      // Step 3: Persist access.json (with durable chain+jti tombstones) FIRST, before refresh.json.
      // - If access.json write fails: refresh.json and in-memory refresh/access stay intact, HTTP 500 is
      //   returned, and a subsequent retry (before or after restart) finds and revokes the full chain.
      // - If access.json succeeds and refresh.json write fails: HTTP 500 is returned, access.json already
      //   durably blocks BOTH /introspect AND /token refresh across restarts, and a retry still finds and
      //   cleans refresh.json to HTTP 200.
      if (accessChanged && nextAccess) {
        const serialized = serializeAccessState(nextAccess, t);
        writeJson(accessFile, serialized);
        accessState = {
          active: serialized.active,
          revoked_chains: serialized.revoked_chains,
          revoked_jtis: serialized.revoked_jtis,
        };
      }
      if (refreshChanged) {
        const pruned = pruneMapByUntil(nextRefresh, t);
        writeJson(refreshFile, pruned);
        refresh = pruned;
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

  // Pre-redirect guard on /authorize:
  // 1. For ALL clients: reject duplicate params, unknown/expired client_id, non-exact
  //    redirect_uri (no loopback port relaxation), or malformed nonce directly with 400.
  // 2. For generic DCR clients ('client'): also validate response_type, PKCE S256, state,
  //    resource, and scope BEFORE the SDK handler can issue a 302 error redirect, preventing
  //    unauthenticated DCR from turning /authorize into an open redirector before owner consent.
  app.use('/authorize', express.urlencoded({ extended: false, limit: '16kb' }), (req, res, next) => {
    if (req.method !== 'GET' && req.method !== 'POST') return next();
    const p = req.method === 'POST' ? req.body ?? {} : req.query ?? {};
    for (const v of Object.values(p)) {
      if (Array.isArray(v)) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Duplicate parameter' });
      }
    }
    let client = typeof p.client_id === 'string' ? getLiveClient(p.client_id) : undefined;
    if (
      !client &&
      typeof p.client_id === 'string' &&
      typeof p.redirect_uri === 'string' &&
      validateRedirectUri(p.redirect_uri) === p.redirect_uri &&
      identify(p.redirect_uri) &&
      p.client_id === digest(p.redirect_uri)
    ) {
      // Stateless recognized provider callback: bridge into SDK authorizationHandler without writing disk before owner consent.
      const t = now();
      for (const [k, v] of pendingRecognized) if (v.until <= t) pendingRecognized.delete(k);
      if (pendingRecognized.size >= MAX_PENDING) {
        pendingRecognized.delete(pendingRecognized.keys().next().value);
      }
      client = {
        redirect_uris: [p.redirect_uri],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: undefined,
        client_id: p.client_id,
        recognized: true,
      };
      pendingRecognized.set(p.client_id, { client, until: t + TICKET_TTL_MS });
    }
    if (!client) {
      return res.status(400).json({ error: 'invalid_client', error_description: 'Invalid client_id' });
    }
    let resolvedRedirect = p.redirect_uri;
    if (resolvedRedirect !== undefined) {
      if (
        typeof resolvedRedirect !== 'string' ||
        validateRedirectUri(resolvedRedirect) !== resolvedRedirect ||
        !Array.isArray(client.redirect_uris) ||
        !client.redirect_uris.includes(resolvedRedirect)
      ) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Unregistered redirect_uri' });
      }
    } else if (Array.isArray(client.redirect_uris) && client.redirect_uris.length === 1) {
      resolvedRedirect = client.redirect_uris[0];
    } else {
      return res.status(400).json({ error: 'invalid_request', error_description: 'redirect_uri is required' });
    }
    if (p.nonce !== undefined && validateNonce(p.nonce) === null) {
      return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid nonce' });
    }

    const staticClient = staticClients.get(client.client_id);
    const resolvedActor = staticClient ? staticClient.actor : actorForRedirectUri(resolvedRedirect);
    if (resolvedActor === 'client' || staticClient) {
      if (
        p.response_type !== 'code' ||
        !valid(p.code_challenge) ||
        p.code_challenge_method !== 'S256' ||
        !validateState(p.state)
      ) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid authorization parameters' });
      }
      let resourceObj;
      try {
        if (p.resource !== undefined) {
          resourceObj = chooseResource(new URL(p.resource), staticClient);
        } else {
          resourceObj = chooseResource(undefined, staticClient);
        }
      } catch {
        return res.status(400).json({ error: 'invalid_target', error_description: 'Invalid or missing resource' });
      }
      if (resourceObj.allowedActors && !resourceObj.allowedActors.includes(resolvedActor)) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'Client is not allowed for this resource' });
      }
      if (p.scope !== undefined) {
        const requestedScopes = typeof p.scope === 'string' && p.scope.length ? p.scope.split(' ') : [];
        if (
          !requestedScopes.length ||
          requestedScopes.some((s) => !s || !resourceObj.scopes.includes(s))
        ) {
          return res.status(400).json({ error: 'invalid_scope', error_description: 'Unsupported scope' });
        }
      }
      // Never allow a full pending-ticket table to trigger an SDK 302 redirect before owner consent.
      const tNow = now();
      for (const [k, v] of tickets) if (v.until <= tNow) tickets.delete(k);
      if (tickets.size >= MAX_PENDING) {
        return res.status(503).json({ error: 'temporarily_unavailable', error_description: 'Server busy' });
      }
    }

    next();
  });

  app.use('/authorize', authorizationHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));
  app.use('/token', tokenHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));

  // Custom /register route: preserves CORS preflight (204, matching SDK register handler),
  // validates metadata BEFORE rate limiting so invalid requests never block recognized
  // callbacks; recognized callbacks stay stateless until /approve; generic clients are
  // per-IP rate-limited and evict only oldest unapproved slots.
  app.use('/register', (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'POST');
      const reqHeaders = req.headers['access-control-request-headers'];
      if (typeof reqHeaders === 'string' && reqHeaders.length <= 512 && !/[\r\n]/.test(reqHeaders)) {
        res.setHeader('Access-Control-Allow-Headers', reqHeaders);
      } else {
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
      }
      return res.status(204).end();
    }
    if (req.method !== 'POST') {
      return res.status(405).set('Allow', 'POST').json({ error: 'invalid_request', error_description: 'Method not allowed' });
    }
    next();
  });
  app.post('/register', express.json({ limit: '16kb' }), (req, res) => {
    const t = now();
    const checked = validateRegistrationMetadata(req.body);
    if (!checked.ok) {
      return res.status(400).json({ error: 'invalid_client_metadata', error_description: checked.error });
    }

    // Recognized provider callbacks (ChatGPT / Claude): stateless deterministic registration
    // (persisted only on owner /approve), immune to invalid spam, generic per-IP rate limits,
    // and generic capacity exhaustion without writing disk on unauthenticated /register.
    if (checked.value.actor !== 'client') {
      if (checked.value.redirect_uris.length !== 1) {
        return res.status(400).json({ error: 'invalid_client_metadata', error_description: 'Recognized callback must be a single URI' });
      }
      const uri = checked.value.redirect_uris[0];
      const recognizedId = digest(uri);
      if (staticClients.has(recognizedId)) {
        return res.status(400).json({ error: 'invalid_client_metadata', error_description: 'client_id is reserved' });
      }
      return res.status(201).json({
        client_id: recognizedId,
        redirect_uris: [uri],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
      });
    }

    if (ipLimiter && !ipLimiter.allow(clientIpFromReq(req), t)) {
      return res.status(429).json({
        error: 'too_many_requests',
        error_description: 'Too many client registrations from this address',
      });
    }

    pruneClients(t);
    if (countGenericClients() >= MAX_CLIENTS) {
      if (!evictOldestUnapprovedGenericClient(t)) {
        return res.status(503).json({ error: 'server_error', error_description: 'Client registry full' });
      }
    }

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
      approved: false,
      created_at: t,
      expires_at: t + UNAPPROVED_CLIENT_TTL_MS,
    };
    clients[client_id] = stored;
    saveClients();
    return res.status(201).json({
      client_id,
      client_id_issued_at,
      redirect_uris: stored.redirect_uris,
      ...(stored.client_name ? { client_name: stored.client_name } : {}),
      token_endpoint_auth_method: 'none',
      grant_types: stored.grant_types,
      response_types: stored.response_types,
    });
  });

  app.use('/revoke', revocationHandler({ provider, ...(rateLimit !== undefined ? { rateLimit } : {}) }));

  if (introspectors.size > 0) {
    app.all('/introspect', express.urlencoded({ extended: false, limit: '16kb' }), async (req, res) => {
      if (req.method !== 'POST') {
        res.setHeader('Allow', 'POST');
        return res.status(405).json({ error: 'method_not_allowed' });
      }
      const tReq = now();
      const reqIp = clientIpFromReq(req);
      if (introspectCallLimiter && !introspectCallLimiter.allow(reqIp, tReq)) {
        return res.status(429).json({ error: 'too_many_requests' });
      }
      const auth = /^Basic ([A-Za-z0-9+/]+=*)$/.exec(req.headers.authorization || '');
      let caller = null;
      if (auth) {
        const decoded = Buffer.from(auth[1], 'base64').toString('utf8');
        const sep = decoded.indexOf(':');
        if (sep > 0) {
          const id = decoded.slice(0, sep);
          const secret = decoded.slice(sep + 1);
          const candidate = introspectors.get(id);
          if (candidate && safeEqual(digest(secret), candidate.introspection.secretHash)) caller = candidate;
        }
      }
      if (!caller) {
        if (introspectFailLimiter && !introspectFailLimiter.allow(reqIp, tReq)) {
          return res.status(429).json({ error: 'too_many_requests' });
        }
        res.setHeader('WWW-Authenticate', 'Basic realm="introspect"');
        return res.status(401).json({ error: 'invalid_client' });
      }
      const body = req.body ?? {};
      for (const v of Object.values(body)) {
        if (Array.isArray(v)) return res.status(400).json({ error: 'invalid_request' });
      }
      const token = body.token;
      if (typeof token !== 'string' || !token || token.length > 4096 || token.split('.').length !== 3)
        return res.status(200).json({ active: false });
      try {
        const tMs = now();
        pruneTombstones(tMs);
        const { payload } = await jwtVerify(token, key.publicKey, {
          issuer: origin,
          audience: caller.uri,
          algorithms: ['ES256'],
          typ: 'at+jwt',
          clockTolerance: 0,
          requiredClaims: ['exp', 'iat', 'sub', 'jti'],
          currentDate: new Date(tMs),
        });
        if (payload.aud !== caller.uri) return res.status(200).json({ active: false });
        if (typeof payload.client_id !== 'string' || typeof payload.scope !== 'string')
          return res.status(200).json({ active: false });
        if (isJtiRevoked(payload.jti, tMs)) return res.status(200).json({ active: false });
        const active = accessState && Object.hasOwn(accessState.active, payload.jti) ? accessState.active[payload.jti] : undefined;
        if (!active || active.until <= tMs || active.resource !== caller.uri || active.client_id !== payload.client_id)
          return res.status(200).json({ active: false });
        const chainField = active.connection_id ? 'connection_id' : active.token_family ? 'token_family' : null;
        const chainValue = chainField ? active[chainField] : null;
        if (!chainField || !chainValue || isChainRevoked(chainValue, tMs))
          return res.status(200).json({ active: false });
        if (!hasLiveRefreshChain(payload.client_id, chainField, chainValue, tMs))
          return res.status(200).json({ active: false });
        if (active.google_owner !== (caller.ownerAuth === 'google' ? ownerMark : undefined))
          return res.status(200).json({ active: false });
        const staticClient = staticClients.get(payload.client_id);
        if (staticClient) {
          if (!staticClient.resources.includes(caller.uri) || staticClient.actor !== payload.actor)
            return res.status(200).json({ active: false });
        } else if (!getLiveClient(payload.client_id) || !['dots', 'claude', 'client'].includes(payload.actor)) {
          return res.status(200).json({ active: false });
        }
        if (caller.allowedActors && !caller.allowedActors.includes(payload.actor))
          return res.status(200).json({ active: false });
        const scopes = payload.scope.split(' ').filter(Boolean);
        if (!scopes.length || !scopes.every((s) => caller.scopes.includes(s)))
          return res.status(200).json({ active: false });
        return res.status(200).json({
          active: true,
          iss: payload.iss,
          sub: payload.sub,
          aud: payload.aud,
          client_id: payload.client_id,
          scope: scopes.join(' '),
          exp: payload.exp,
          iat: payload.iat,
          jti: payload.jti,
          token_type: 'Bearer',
        });
      } catch {
        return res.status(200).json({ active: false });
      }
    });
  }

  const waiting = (ticket) => {
    const info = typeof ticket === 'string' && tickets.get(ticket);
    return info && info.until > now() ? info : undefined;
  };
  const expired = 'This connection request has expired. Start the connection again from the original app.';
  const wrongBrowser = 'Could not confirm the browser that started this connection. Allow cookies in the same browser and start again from the original app.';

  // Only the loopback check can establish the owner. Repeat it at the click,
  // then re-check the ticket before issuing a code because the check yields.
  async function signedIn(req, res, ticket, info) {
    const prefix = bindingName(ticket) + '=';
    const bindings = req.headers.cookie?.split(/; */).filter((c) => c.startsWith(prefix));
    if (bindings?.length !== 1 || !safeEqual(digest(bindings[0].slice(prefix.length)), info.bind)) {
      res.status(400).type('text').send(wrongBrowser);
      return false;
    }
    const who = await checkOwner(req.headers.cookie);
    if (waiting(ticket) !== info) res.status(400).type('text').send(expired);
    else if (who === 'owner') return true;
    else if (who === 'signed_out') res.redirect(303, '/oauth2/start?rd=' + encodeURIComponent('/approve?ticket=' + ticket));
    else if (who === 'other') res.status(403).type('text').send('This Google account cannot approve. Sign in as the owner and try again.');
    else res.status(503).type('text').send('Could not check the Google sign-in. Try again later.');
    return false;
  }

  if (checkOwner) {
    app.get('/approve', async (req, res) => {
      const { ticket } = req.query;
      const info = waiting(ticket);
      if (!info?.bind || Object.keys(req.query).length !== 1) return res.status(400).type('text').send(expired);
      if (await signedIn(req, res, ticket, info)) consent(res, ticket, info);
    });
  }

  let failures = [];
  app.post('/approve', express.urlencoded({ extended: false, limit: '16kb' }), async (req, res) => {
    const text = (code, msg) => res.status(code).type('text/plain; charset=utf-8').send(msg);
    const p = req.body ?? {};
    for (const v of Object.values(p)) {
      if (Array.isArray(v)) return text(400, 'Invalid form submission.');
    }
    const info = waiting(p.ticket);
    if (!info) return text(400, expired);
    if (req.headers.origin !== origin) return text(400, wrongBrowser);
    const google = resourceFor(info.resource).ownerAuth === 'google';
    if (google) {
      if (p.decision !== 'allow' && p.decision !== 'deny') return text(400, 'Invalid decision.');
      if (!(await signedIn(req, res, p.ticket, info))) return;
      if (waiting(p.ticket) !== info) return text(400, expired);
    } else if (!req.headers.cookie?.split(/; */).includes('__Host-a1issuer=' + p.ticket)) {
      return text(400, wrongBrowser);
    }
    // A generic registration may expire or be evicted while consent is pending.
    const client = getLiveClient(info.client_id);
    if (info.actor === 'client' && !client?.redirect_uris?.includes(info.redirect_uri))
      return text(400, 'Registration expired. Start the connection again.');
    if (p.decision === 'deny') {
      if (google) res.setHeader('Set-Cookie', bindingCookie(p.ticket, '', 0));
      tickets.delete(p.ticket);
      return res.redirect(
        303,
        appendRedirectParams(info.redirect_uri, { error: 'access_denied', state: info.state, iss: origin })
      );
    }
    if (!google) {
      failures = failures.filter((t) => t > now() - 60_000);
      if (failures.length >= 10) return text(429, 'Too many attempts. Wait a minute.');
      if (!safeEqual(digest(String(p.password ?? '')), ownerHash)) {
        failures.push(now());
        return text(403, 'The password does not match. Go back and try again.');
      }
    }
    const ownerLabel = sanitizeOwnerLabelInput(p);
    if (!ownerLabel.ok) return text(400, ownerLabel.error);

    if (google) res.setHeader('Set-Cookie', bindingCookie(p.ticket, '', 0));
    tickets.delete(p.ticket);
    const connection_id = newConnectionId();
    if (Object.hasOwn(clients, info.client_id)) {
      if (!isRecognizedStoredClient(clients[info.client_id])) {
        clients[info.client_id].approved = true;
        clients[info.client_id].expires_at = now() + APPROVED_CLIENT_TTL_MS;
        saveClients();
      }
    } else if (identify(info.redirect_uri) && info.client_id === digest(info.redirect_uri)) {
      clients[info.client_id] = {
        redirect_uris: [info.redirect_uri],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: undefined,
        client_id: info.client_id,
        recognized: true,
      };
      pendingRecognized.delete(info.client_id);
      saveClients();
    }
    const code = keep(
      codes,
      {
        ...info,
        ...(google && { google_owner: ownerMark }),
        connection_id,
        ...(ownerLabel.value.name ? { connection_name: ownerLabel.value.name } : {}),
        ...(ownerLabel.value.color ? { connection_color: ownerLabel.value.color } : {}),
      },
      CODE_TTL_MS
    );
    const target = appendRedirectParams(info.redirect_uri, { code, state: info.state, iss: origin });
    if (info.return_mode === 'page') {
      const label = info.verified_label ?? 'client';
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
      res.setHeader('Refresh', '2; url=' + target);
      return res
        .status(200)
        .type('text/html; charset=utf-8')
        .send(
          '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Returning to ' +
            escHtml(label) +
            '</title><p>Returning to ' +
            escHtml(label) +
            '…</p><p><a href="' +
            escHtml(target) +
            '" rel="noreferrer">Return to ' +
            escHtml(label) +
            '</a></p></html>'
        );
    }
    res.redirect(303, target);
  });

  // Safe error handler: return clean JSON without leaking stack traces or filesystem paths.
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);
    if (err?.type === 'entity.too.large' || err?.status === 413) {
      return res.status(413).json({ error: 'invalid_request', error_description: 'Request body too large' });
    }
    if (err?.type === 'entity.parse.failed' || err?.status === 400) {
      const code = req.path === '/register' ? 'invalid_client_metadata' : 'invalid_request';
      return res.status(400).json({ error: code, error_description: 'Malformed request body' });
    }
    console.error('Issuer internal error', err?.name || 'Error');
    return res.status(500).json({ error: 'server_error', error_description: 'Internal server error' });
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
