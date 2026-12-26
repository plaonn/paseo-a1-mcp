import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SignJWT, generateKeyPair } from 'jose';
import { digest } from '../src/gateway/oauth.js';
import { gateway } from '../src/gateway/server.js';
import { configureTargets } from '../src/gateway/target.js';
import { externalAuth, loadExternalSettings } from '../src/gateway/external-auth.js';
import { loadSettings } from '../src/gateway/settings.js';
import { createIssuer, loadIssuerSettings } from '../src/issuer/server.js';

configureTargets({ alpha: 6767 });

const ISSUER = 'https://issuer.example.com';
const A1 = 'https://tunnel.example.com/v1/mcp/tunnel_a1';
const OTHER = 'https://tunnel.example.com/v1/mcp/tunnel_other';
const CHATGPT = 'https://chatgpt.com/connector_platform_oauth_redirect';
const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';

const temp = (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'paseo-issuer-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};

// An isolated issuer + gateway pair. The gateway reaches the issuer only through the
// same public JWKS URL it would use in production (fetch is routed to the local listener).
async function pair(t, { clock = { t: Date.parse('2026-12-21T00:00:00Z') }, ttl = 900, resource = A1, metadataOrigin = 'https://tunnel.example.com' } = {}) {
  const dir = temp(t);
  const issuer = await createIssuer(
    {
      issuer: ISSUER,
      access_token_ttl_seconds: ttl,
      resources: [
        { uri: resource, name: 'Paseo A1', scopes: ['a1:read', 'a1:write'] },
        { uri: OTHER, name: 'Other server', scopes: ['other:use'] },
      ],
    },
    { dir: join(dir, 'issuer'), ownerHash: digest('fixture'), now: () => clock.t }
  );
  const issuerServer = issuer.app.listen(0, '127.0.0.1');
  await new Promise((r) => issuerServer.once('listening', r));
  t.after(() => issuerServer.close());
  const issuerBase = 'http://127.0.0.1:' + issuerServer.address().port;
  const hits = [];
  const fetchImpl = (url, init) => {
    hits.push(String(url));
    assert.ok(String(url).startsWith(ISSUER + '/'), 'gateway must only fetch from the pinned issuer');
    return fetch(issuerBase + String(url).slice(ISSUER.length), init);
  };
  const calls = [];
  const settings = loadExternalSettings({
    mode: 'external',
    issuer: ISSUER,
    resources: [resource],
    metadata_origin: metadataOrigin,
  });
  const auth = externalAuth(settings, { cacheDir: dir, fetchImpl, now: () => clock.t });
  await auth.refresh();
  const gw = gateway(auth.handler, async (m) => {
    calls.push(m);
    return { actor: m.actor, method: m.method };
  });
  await new Promise((r) => gw.listen(0, '127.0.0.1', r));
  t.after(() => gw.close());
  const gwBase = 'http://127.0.0.1:' + gw.address().port;
  const ic = (path, opts = {}) => fetch(issuerBase + path, { redirect: 'manual', ...opts });
  const form = (path, p, headers) => ic(path, { method: 'POST', headers, body: new URLSearchParams(p) });

  async function login({ redirect_uri, resource: wanted = resource, scope, password = 'fixture' }) {
    const { client_id } = await (
      await ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [redirect_uri] }) })
    ).json();
    const code_verifier = 'v'.repeat(43);
    const q = {
      response_type: 'code',
      client_id,
      redirect_uri,
      code_challenge: digest(code_verifier),
      code_challenge_method: 'S256',
      state: 'st',
    };
    if (wanted) q.resource = wanted;
    if (scope) q.scope = scope;
    const page = await ic('/authorize?' + new URLSearchParams(q));
    if (page.status !== 200) return { page };
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const ticket = cookie.split('=')[1];
    const approve = await form('/approve', { ticket, password }, { origin: ISSUER, cookie });
    if (approve.status !== 303) return { page, approve };
    const loc = new URL(approve.headers.get('location'));
    assert.equal(loc.searchParams.get('iss'), ISSUER);
    assert.equal(loc.searchParams.get('state'), 'st');
    const grant = { grant_type: 'authorization_code', code: loc.searchParams.get('code'), client_id, redirect_uri, code_verifier };
    if (wanted) grant.resource = wanted;
    return { client_id, grant, page, approve };
  }
  const mcp = (token, method, params = {}, extra = {}) =>
    fetch(gwBase + '/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(token ? { authorization: 'Bearer ' + token } : {}),
        ...extra,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  return { issuer, issuerBase, ic, form, login, mcp, gwBase, auth, calls, hits, clock, dir };
}

for (const [actor, redirect_uri] of [
  ['dots', CHATGPT],
  ['claude', CLAUDE],
]) {
  test(actor + ': discovery, DCR, PKCE login at the issuer, then verified A1 access at the gateway', async (t) => {
    const p = await pair(t);

    // Discovery: unauthenticated MCP request -> challenge pointing at the protected-resource metadata.
    const noAuth = await p.mcp(null, 'tools/list');
    assert.equal(noAuth.status, 401);
    const challenge = noAuth.headers.get('www-authenticate');
    assert.match(challenge, /^Bearer resource_metadata="https:\/\/tunnel\.example\.com\/\.well-known\/oauth-protected-resource\/mcp"/);
    const prm = await (await fetch(p.gwBase + '/.well-known/oauth-protected-resource/mcp')).json();
    assert.deepEqual(prm, {
      resource: A1,
      authorization_servers: [ISSUER],
      scopes_supported: ['a1:read', 'a1:write'],
      bearer_methods_supported: ['header'],
    });
    const asm = await (await p.ic('/.well-known/oauth-authorization-server')).json();
    assert.equal(asm.issuer, ISSUER);
    assert.equal(asm.registration_endpoint, ISSUER + '/register');
    assert.deepEqual(asm.code_challenge_methods_supported, ['S256']);
    assert.equal(asm.authorization_response_iss_parameter_supported, true);
    const jwks = await (await p.ic('/.well-known/jwks.json')).json();
    assert.equal(jwks.keys.length, 1);
    assert.equal(jwks.keys[0].d, undefined, 'JWKS must be public keys only');

    // DCR rejects non-HTTPS/non-loopback, portless loopback, custom schemes and wildcards.
    for (const bad of ['http://evil.example/cb', 'http://localhost/cb', 'myapp://cb', 'https://*.example/cb'])
      assert.equal(
        (await p.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [bad] }) })).status,
        400
      );

    // Login: wrong password, then the right one.
    assert.equal((await p.login({ redirect_uri, password: 'wrong' })).approve.status, 403);
    const { grant } = await p.login({ redirect_uri });
    // PKCE: wrong verifier fails and burns nothing it should not.
    assert.equal((await p.form('/token', { ...grant, code_verifier: 'w'.repeat(43) })).status, 400);
    const res = await p.form('/token', grant);
    assert.equal(res.status, 200);
    const tokens = await res.json();
    assert.equal((await p.form('/token', grant)).status, 400, 'authorization code is single use');
    assert.equal(tokens.token_type, 'Bearer');
    assert.equal(tokens.scope, 'a1:read a1:write');
    const claims = JSON.parse(Buffer.from(tokens.access_token.split('.')[1], 'base64url'));
    assert.equal(claims.aud, A1);
    assert.equal(claims.iss, ISSUER);
    assert.equal(claims.actor, actor);
    assert.equal(claims.exp - claims.iat, 900);

    // The verified token reaches the real MCP surface.
    const list = await (await p.mcp(tokens.access_token, 'tools/list')).json();
    assert.equal(list.result.tools.length, actor === 'dots' ? 31 : 29);
    assert.equal(Boolean(list.result.tools.find((x) => x.name === 'watch_thread')), actor === 'dots');
    const events = await (await p.mcp(tokens.access_token, 'events/list')).json();
    assert.equal(events.result.events.length, actor === 'dots' ? 3 : 0);
    if (actor === 'dots') {
      const createTask = list.result.tools.find((x) => x.name === 'create_task');
      assert.ok(createTask.inputSchema.properties.thread_watch, 'new-thread watch option stays available');
    }
    const read = await (await p.mcp(tokens.access_token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json();
    assert.equal(read.result.structuredContent.actor, actor);
    const write = await (
      await p.mcp(tokens.access_token, 'tools/call', {
        name: 'send_followup',
        arguments: { target: 'alpha', agent_id: 'agent-aaaa-000000001', request_id: 'req-aaaa0001', text: 'hi' },
      })
    ).json();
    assert.equal(write.result.structuredContent.method, 'send_followup');

    // Refresh keeps the audience and scope; a different resource is refused.
    const refreshed = await p.form('/token', {
      grant_type: 'refresh_token',
      client_id: grant.client_id,
      refresh_token: tokens.refresh_token,
    });
    assert.equal(refreshed.status, 200);
    const next = await refreshed.json();
    assert.equal(JSON.parse(Buffer.from(next.access_token.split('.')[1], 'base64url')).aud, A1);
    assert.equal(
      (await p.form('/token', { grant_type: 'refresh_token', client_id: grant.client_id, refresh_token: next.refresh_token, resource: OTHER })).status,
      400
    );
    assert.equal(
      (await p.form('/token', { grant_type: 'refresh_token', client_id: grant.client_id, refresh_token: next.refresh_token, scope: 'other:use' })).status,
      400
    );
    assert.deepEqual(p.hits.filter((u) => !u.endsWith('/.well-known/jwks.json')), []);
  });
}

test('the gateway rejects tokens for other resources, issuers, keys, algorithms and expiry', async (t) => {
  const p = await pair(t);
  const { grant } = await p.login({ redirect_uri: CHATGPT });
  const { access_token } = await (await p.form('/token', grant)).json();
  assert.equal((await p.mcp(access_token, 'tools/list')).status, 200);

  // A token minted by the same issuer for another resource server is not accepted at A1.
  const other = await p.login({ redirect_uri: CHATGPT, resource: OTHER });
  const otherToken = await (await p.form('/token', other.grant)).json();
  assert.equal(otherToken.scope, 'other:use');
  const rejected = await p.mcp(otherToken.access_token, 'tools/list');
  assert.equal(rejected.status, 401);
  assert.match(rejected.headers.get('www-authenticate'), /error="invalid_token"/);

  // Unknown resources and unsupported scopes never reach consent.
  assert.equal((await p.login({ redirect_uri: CHATGPT, resource: 'https://tunnel.example.com/v1/mcp/other' })).page.status, 302);
  const scoped = await p.login({ redirect_uri: CHATGPT, scope: 'other:use' });
  assert.equal(scoped.page.status, 302);
  assert.match(scoped.page.headers.get('location'), /error=invalid_scope/);
  const noResource = await p.login({ redirect_uri: CHATGPT, resource: null });
  assert.equal(noResource.page.status, 302, 'with several resources a missing resource is ambiguous');

  // Forged tokens: right claims, wrong key / alg none / wrong issuer / wrong type / expired.
  const { privateKey } = await generateKeyPair('ES256');
  const kid = JSON.parse(Buffer.from(access_token.split('.')[0], 'base64url')).kid;
  const sign = (over = {}, header = {}, key = privateKey) => {
    const t = Math.floor(p.clock.t / 1000);
    const claims = { scope: 'a1:read a1:write', client_id: 'x', actor: 'dots', ...over.claims };
    let jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid, ...header })
      .setIssuer(over.iss ?? ISSUER)
      .setSubject('owner')
      .setAudience(over.aud ?? A1)
      .setJti('j')
      .setIssuedAt(t)
      .setExpirationTime(over.exp ?? t + 600);
    return jwt.sign(key);
  };
  assert.equal((await p.mcp(await sign(), 'tools/list')).status, 401, 'signed with an unknown key');
  assert.equal((await p.mcp(await sign({ iss: 'https://evil.example' }), 'tools/list')).status, 401);
  assert.equal((await p.mcp(await sign({ aud: OTHER }), 'tools/list')).status, 401);
  assert.equal((await p.mcp(await sign({}, { typ: 'JWT' }), 'tools/list')).status, 401);
  assert.equal((await p.mcp(await sign({ claims: { actor: 'admin' } }), 'tools/list')).status, 401);
  const none = [
    Buffer.from('{"alg":"none","typ":"at+jwt"}').toString('base64url'),
    Buffer.from(JSON.stringify({ iss: ISSUER, aud: A1, sub: 'owner', exp: 9999999999, iat: 1, jti: 'j', scope: 'a1:read', client_id: 'x', actor: 'dots' })).toString('base64url'),
    'x',
  ].join('.');
  assert.equal((await p.mcp(none, 'tools/list')).status, 401);
  assert.equal((await p.mcp('not-a-jwt', 'tools/list')).status, 401);
  assert.equal((await p.mcp(access_token + 'x', 'tools/list')).status, 401);

  // Expiry is enforced locally on every request.
  p.clock.t += 901_000 + 30_000;
  assert.equal((await p.mcp(access_token, 'tools/list')).status, 401);

  // A browser Origin on /mcp is still refused, and only POST reaches the MCP handler.
  assert.equal((await p.mcp(access_token, 'tools/list', {}, { origin: 'https://evil.example' })).status, 403);
  assert.equal(p.calls.length, 0, 'no rejected request reached the dispatcher');
});

test('scopes limit tools: read-only tokens cannot see or call write tools', async (t) => {
  const p = await pair(t);
  const { grant } = await p.login({ redirect_uri: CHATGPT, scope: 'a1:read' });
  const tokens = await (await p.form('/token', grant)).json();
  assert.equal(tokens.scope, 'a1:read');
  const list = await (await p.mcp(tokens.access_token, 'tools/list')).json();
  const names = list.result.tools.map((x) => x.name);
  assert.ok(names.includes('list_threads'));
  for (const w of ['create_task', 'send_followup', 'kill_agent', 'watch_thread', 'watch_turn', 'create_terminal'])
    assert.ok(!names.includes(w), w);
  assert.ok(list.result.tools.every((x) => x.annotations.readOnlyHint === true));
  const call = await (
    await p.mcp(tokens.access_token, 'tools/call', {
      name: 'send_followup',
      arguments: { target: 'alpha', agent_id: 'agent-aaaa-000000001', request_id: 'req-aaaa0001', text: 'x' },
    })
  ).json();
  assert.ok(call.error || call.result?.isError, 'write call is refused');
  assert.equal(p.calls.length, 0);
  const read = await (await p.mcp(tokens.access_token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json();
  assert.equal(read.result.structuredContent.method, 'get_usage_pools');
  // Events are reads; a write-only token has neither.
  const w = await (await p.form('/token', (await p.login({ redirect_uri: CHATGPT, scope: 'a1:write' })).grant)).json();
  const wl = (await (await p.mcp(w.access_token, 'tools/list')).json()).result.tools.map((x) => x.name);
  assert.ok(wl.includes('create_task') && !wl.includes('list_threads'));
  assert.equal((await (await p.mcp(w.access_token, 'events/list')).json()).result.events.length, 0);
});

test('consent safeguards: origin, cookie, ticket reuse and rate limiting', async (t) => {
  const p = await pair(t);
  const page = async () => {
    const { client_id } = await (
      await p.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [CHATGPT] }) })
    ).json();
    const r = await p.ic(
      '/authorize?' +
        new URLSearchParams({
          response_type: 'code',
          client_id,
          redirect_uri: CHATGPT,
          code_challenge: digest('c'.repeat(43)),
          code_challenge_method: 'S256',
          state: 's',
          resource: A1,
        })
    );
    const cookie = r.headers.get('set-cookie').split(';')[0];
    assert.match(r.headers.get('set-cookie'), /Secure; HttpOnly; SameSite=Strict/);
    assert.match(r.headers.get('content-security-policy'), /form-action 'self' https:\/\/chatgpt\.com/);
    const html = await r.text();
    assert.match(html, /Paseo A1/);
    assert.match(html, /a1:read a1:write/);
    return { cookie, ticket: cookie.split('=')[1] };
  };
  const { cookie, ticket } = await page();
  assert.equal((await p.form('/approve', { ticket, password: 'fixture' }, { origin: ISSUER })).status, 400, 'no cookie');
  assert.equal((await p.form('/approve', { ticket, password: 'fixture' }, { cookie })).status, 400, 'no origin');
  assert.equal((await p.form('/approve', { ticket, password: 'fixture' }, { cookie, origin: 'https://evil.example' })).status, 400);
  assert.equal((await p.form('/approve', { ticket, password: 'fixture' }, { cookie, origin: ISSUER })).status, 303);
  assert.equal((await p.form('/approve', { ticket, password: 'fixture' }, { cookie, origin: ISSUER })).status, 400, 'ticket is single use');
  const fresh = await page();
  for (let i = 0; i < 10; i++)
    assert.equal((await p.form('/approve', { ticket: fresh.ticket, password: 'no' + i }, { cookie: fresh.cookie, origin: ISSUER })).status, 403);
  assert.equal((await p.form('/approve', { ticket: fresh.ticket, password: 'fixture' }, { cookie: fresh.cookie, origin: ISSUER })).status, 429);
});

test('issuer key is private, persists across restarts, and the gateway survives an issuer outage', async (t) => {
  const p = await pair(t);
  const keyFile = join(p.dir, 'issuer', 'signing-key.pem');
  if (process.platform !== 'win32') assert.equal(statSync(keyFile).mode & 0o777, 0o600);
  const { grant } = await p.login({ redirect_uri: CHATGPT });
  const { access_token } = await (await p.form('/token', grant)).json();
  if (process.platform !== 'win32') assert.equal(statSync(join(p.dir, 'issuer-jwks.json')).mode & 0o777, 0o600);

  // A restarted issuer keeps the key (tokens stay valid); a restarted gateway uses the cached key set
  // even if the issuer is unreachable, and never fetches from anything but the issuer.
  const again = await createIssuer(
    { issuer: ISSUER, resources: [{ uri: A1, scopes: ['a1:read', 'a1:write'] }] },
    { dir: join(p.dir, 'issuer'), ownerHash: digest('fixture'), now: () => p.clock.t }
  );
  assert.deepEqual(again.jwk, p.issuer.jwk);
  const offline = externalAuth(loadExternalSettings({ mode: 'external', issuer: ISSUER, resources: [A1] , metadata_origin: 'https://tunnel.example.com' }), {
    cacheDir: p.dir,
    fetchImpl: async () => {
      throw Error('issuer down');
    },
    now: () => p.clock.t,
  });
  assert.equal((await offline.verify(access_token)).actor, 'dots');
  await assert.rejects(offline.refresh());
  assert.equal((await offline.verify(access_token)).actor, 'dots', 'a failed refresh keeps the last good keys');
});

test('settings: external auth needs https issuer and explicit resources; internal mode is unchanged', () => {
  const base = { listen: { port: 9499 }, auth: { mode: 'external', issuer: ISSUER, resources: [A1] } };
  const s = loadSettings(base, 'gateway');
  assert.equal(s.external.metadataOrigin, 'http://127.0.0.1:9499');
  assert.deepEqual(s.external.resources, [A1]);
  for (const bad of [
    { ...base.auth, issuer: 'http://issuer.example.com' },
    { ...base.auth, issuer: ISSUER + '/path' },
    { ...base.auth, resources: [] },
    { ...base.auth, resources: ['not a url'] },
    { ...base.auth, resources: ['http://tunnel.example.com/mcp'] },
    { ...base.auth, mode: 'internal' },
  ])
    assert.throws(() => loadSettings({ ...base, auth: bad }, 'gateway'));
  assert.equal(loadSettings({ issuer: ISSUER }, 'gateway').external, undefined);
  assert.throws(() => loadSettings({}, 'gateway'));
});

test('direct deployment: the published examples agree and the public origin is used for discovery and audience', async (t) => {
  const example = (path) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
  const settings = loadSettings(JSON.parse(example('examples/gateway.external-issuer.json')), 'gateway');
  const issuer = loadIssuerSettings(JSON.parse(example('deploy/issuer/issuer.json.example')));
  const direct = settings.external.resources[0];
  assert.equal(settings.external.issuer, issuer.issuer);
  assert.deepEqual(issuer.resources.map((r) => r.uri), settings.external.resources);
  assert.equal(direct, settings.external.metadataOrigin + '/mcp');

  // The tunnel example publishes only the MCP endpoint and its metadata, then falls through to 404.
  const ingress = example('deploy/gateway/cloudflared.yml.example');
  assert.ok(ingress.includes('hostname: ' + new URL(direct).hostname));
  assert.ok(ingress.includes(`service: http://${settings.listen.host}:${settings.listen.port}`));
  assert.match(ingress, /- service: http_status:404\s*$/);
  const path = new RegExp(/^\s*path: (.+)$/m.exec(ingress)[1]);
  for (const ok of ['/mcp', '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) assert.match(ok, path);
  for (const no of ['/', '/approve', '/token', '/mcp/', '/mcpx', '/x/mcp', '/.well-known/oauth-authorization-server', '/xwell-known/oauth-protected-resource'])
    assert.doesNotMatch(no, path);

  const p = await pair(t, { resource: direct, metadataOrigin: settings.external.metadataOrigin });
  const noAuth = await p.mcp(null, 'tools/list');
  assert.equal(noAuth.status, 401);
  const metadataUrl = /resource_metadata="([^"]+)"/.exec(noAuth.headers.get('www-authenticate'))[1];
  assert.equal(metadataUrl, settings.external.metadataOrigin + '/.well-known/oauth-protected-resource/mcp');
  assert.match(new URL(metadataUrl).pathname, path);
  assert.equal((await (await fetch(p.gwBase + new URL(metadataUrl).pathname)).json()).resource, direct);

  const mine = await (await p.form('/token', (await p.login({ redirect_uri: CLAUDE })).grant)).json();
  assert.equal((await p.mcp(mine.access_token, 'tools/list')).status, 200);
  assert.equal((await p.mcp(mine.access_token, 'tools/list', {}, { origin: settings.external.metadataOrigin })).status, 403);
  const other = await (await p.form('/token', (await p.login({ redirect_uri: CLAUDE, resource: OTHER })).grant)).json();
  assert.equal((await p.mcp(other.access_token, 'tools/list')).status, 401);
  // A gateway does not serve the issuer's endpoints.
  for (const gone of ['/authorize', '/token', '/register', '/approve', '/.well-known/oauth-authorization-server'])
    assert.equal((await fetch(p.gwBase + gone)).status, 404, gone);
});
