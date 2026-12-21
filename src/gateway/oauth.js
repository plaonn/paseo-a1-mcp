import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

const random = () => randomBytes(32).toString('base64url');
export const digest = (s) => createHash('sha256').update(s).digest('base64url');
const valid = (s) => typeof s === 'string' && /^[\w-]{43}$/.test(s);
export function identify(uri) {
  if (uri === 'https://claude.ai/api/mcp/auth_callback') return 'claude';
  if (
    /^https:\/\/chatgpt\.com\/(connector_platform_oauth_redirect|connector\/oauth\/[\w-]{1,150})$/.test(uri)
  )
    return 'dots';
}
export async function body(req, max = 4 * 1024 * 1024) {
  const chunks = [];
  let length = 0;
  for await (const chunk of req) {
    if ((length += chunk.length) > max) throw Error('too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString();
}

// Only two known callback families. DCR identifiers are deterministic public
// identifiers bound to the exact URI. No user-supplied callback fetching.
export function oauth(
  origin,
  passwordHash,
  file,
  { now = Date.now, refreshGraceMs = 60_000, targets = () => [] } = {}
) {
  if (!valid(passwordHash) || !/^https:\/\/[a-z0-9.-]+$/.test(origin))
    throw Error('invalid issuer or verifier');
  const resource = origin + '/mcp';
  const clients = new Map(),
    grants = new Map();
  const data = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  const save = () => {
    const t = now();
    for (const [k, v] of Object.entries(data)) if (v.until <= t) delete data[k];
    writeFileSync(file + '.tmp', JSON.stringify(data), { mode: 0o600, flush: true });
    renameSync(file + '.tmp', file);
  };
  const store = (map, value) => {
    const t = now();
    for (const [k, v] of map) if (v.until <= t) map.delete(k);
    if (map.size >= 512) throw Error('busy');
    const key = random();
    map.set(key, { ...value, until: t + 300000 });
    return key;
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
    const deny = () => json(400, { error: 'invalid_request' });
    if (url.origin !== origin || req.url.startsWith('//')) return deny();
    if (url.pathname === '/mcp') {
      const bearer = /^Bearer ([\w-]{43})$/i.exec(req.headers.authorization || '');
      const token = bearer && data[digest(bearer[1])];
      if (token?.kind === 'access' && token.until > now()) return token.actor;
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
          scopes_supported: ['paseo'],
          bearer_methods_supported: ['header'],
        });
      if (url.pathname === '/.well-known/oauth-authorization-server')
        return json(200, {
          issuer: origin,
          authorization_endpoint: origin + '/authorize',
          token_endpoint: origin + '/token',
          registration_endpoint: origin + '/register',
          response_types_supported: ['code'],
          grant_types_supported: ['authorization_code', 'refresh_token'],
          scopes_supported: ['paseo'],
          authorization_response_iss_parameter_supported: true,
          code_challenge_methods_supported: ['S256'],
          token_endpoint_auth_methods_supported: ['none'],
        });
      if (url.pathname !== '/authorize') return json(404, { error: 'not_found' });
      const p = Object.fromEntries(url.searchParams);
      const actor = identify(p.redirect_uri);
      if (
        !actor ||
        p.client_id !== digest(p.redirect_uri) ||
        p.response_type !== 'code' ||
        !valid(p.code_challenge) ||
        p.code_challenge_method !== 'S256' ||
        (p.resource && p.resource !== resource) ||
        (p.scope && p.scope !== 'paseo') ||
        !p.state ||
        p.state.length > 2048
      )
        return deny();
      const ticket = store(clients, {
        client_id: p.client_id,
        redirect_uri: p.redirect_uri,
        state: p.state,
        code_challenge: p.code_challenge,
        actor,
      });
      // no-referrer can turn the form POST's Origin into "null". Send only
      // the origin, never the authorization URL or its query parameters.
      res.setHeader('Referrer-Policy', 'strict-origin');
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'none'; form-action 'self' " +
          new URL(p.redirect_uri).origin +
          "; frame-ancestors 'none'; base-uri 'none'"
      );
      res.setHeader(
        'Set-Cookie',
        '__Host-paseo=' + ticket + '; Path=/; Max-Age=300; Secure; HttpOnly; SameSite=Strict'
      );
      res
        .writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
        .end(
          '<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect to Paseo</title><h1>Paseo · ' +
            (actor === 'dots' ? 'OpenAI' : 'Claude') +
            '</h1><p>This lets the connector use the Paseo daemons behind this gateway (' +
            targets().join(', ') +
            '): read projects, workspaces, conversations and usage; start tasks, terminals and scripts; answer permission requests; control agents; and subscribe to events.</p>' +
            '<p>Approve only a connection you started yourself. After 5 minutes you must start again from the original app.</p><form method="post" action="/approve"><input type="hidden" name="ticket" value="' +
            ticket +
            '"><label>Owner password <input name="password" type="password" required autocomplete="current-password"></label><button>Allow connection</button></form></html>'
        );
      return null;
    }
    if (req.method !== 'POST') return deny();
    if (url.pathname === '/register') {
      const meta = JSON.parse(await body(req, 16384));
      if (
        !Array.isArray(meta.redirect_uris) ||
        meta.redirect_uris.length !== 1 ||
        typeof meta.redirect_uris[0] !== 'string' ||
        !identify(meta.redirect_uris[0])
      )
        return deny();
      return json(201, {
        client_id: digest(meta.redirect_uris[0]),
        redirect_uris: meta.redirect_uris,
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        scope: 'paseo',
      });
    }
    const p = Object.fromEntries(new URLSearchParams(await body(req, 16384)));
    if (url.pathname === '/approve') {
      const info = clients.get(p.ticket);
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
      failures = failures.filter((t) => t > now() - 60000);
      if (failures.length >= 10) return json(429, { error: 'slow_down' });
      if (!timingSafeEqual(Buffer.from(digest(p.password || '')), Buffer.from(passwordHash))) {
        failures.push(now());
        res
          .writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' })
          .end('The password does not match. Go back and try again.');
        return null;
      }
      clients.delete(p.ticket);
      const redirect = new URL(info.redirect_uri);
      redirect.search = new URLSearchParams({ code: store(grants, info), state: info.state, iss: origin });
      res.writeHead(303, { Location: redirect.href }).end();
      return null;
    }
    if (
      url.pathname !== '/token' ||
      (p.resource && p.resource !== resource) ||
      (p.scope && p.scope !== 'paseo')
    )
      return deny();
    let grant;
    if (p.grant_type === 'authorization_code') {
      grant = grants.get(p.code);
      if (
        !grant ||
        grant.redirect_uri !== p.redirect_uri ||
        !/^[\w.~-]{43,128}$/.test(p.code_verifier || '') ||
        grant.code_challenge !== digest(p.code_verifier)
      )
        return deny();
    } else if (p.grant_type === 'refresh_token' && valid(p.refresh_token)) {
      grant = data[digest(p.refresh_token)];
      if (grant?.kind !== 'refresh') return deny();
    } else return deny();
    const t = now();
    if (grant.until <= t || grant.client_id !== p.client_id) return deny();
    if (grant.kind === 'refresh') {
      const oldKey = digest(p.refresh_token);
      if (refreshGraceMs > 0) data[oldKey].until = Math.min(data[oldKey].until, t + refreshGraceMs);
      else delete data[oldKey];
    } else {
      grants.delete(p.code);
    }
    const access_token = random(),
      refresh_token = random();
    const base = { actor: grant.actor, client_id: grant.client_id };
    data[digest(access_token)] = { ...base, kind: 'access', until: t + 3600000 };
    data[digest(refresh_token)] = { ...base, kind: 'refresh', until: t + 30 * 86400000 };
    save();
    return json(200, { access_token, refresh_token, token_type: 'Bearer', expires_in: 3600, scope: 'paseo' });
  };
}
