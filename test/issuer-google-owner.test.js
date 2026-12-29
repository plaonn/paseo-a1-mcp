import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { decodeJwt } from 'jose';
import { mkTempDir, stopAfter } from './cleanup.mjs';
import { createIssuer, loadIssuerSettings } from '../src/issuer/server.js';
import { digest } from '../src/gateway/oauth-policy.js';
import { externalAuth, loadExternalSettings } from '../src/gateway/external-auth.js';

const origin = 'https://issuer.example.com';
const primary = 'https://one.example.com/mcp';
const secondary = 'https://two.example.com/mcp';
const callback = 'http://127.0.0.1:34567/callback?app=one';
const recognized = 'https://claude.ai/api/mcp/auth_callback';
const login = '__Host-example=fixture';
const email = 'owner@example.com';
const password = 'fixture';
const verifier = 'v'.repeat(43);

function config(check_url, second = { uri: secondary, scopes: ['other:use'], owner_auth: 'google' }) {
  return {
    issuer: origin,
    resources: [
      { uri: primary, scopes: ['a1:read', 'a1:write'] },
      second,
    ],
    google_owner: { email, cookie_name: '__Host-example', check_url },
  };
}

async function listen(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  return 'http://127.0.0.1:' + server.address().port;
}

function endpoints(base) {
  const request = (path, opts) => fetch(base + path, { redirect: 'manual', ...opts });
  const form = (path, params, headers) =>
    request(path, { method: 'POST', headers, body: new URLSearchParams(params) });
  const refresh = (client_id, refresh_token, extra) =>
    form('/token', { grant_type: 'refresh_token', client_id, refresh_token, ...extra });
  return { request, form, refresh };
}

async function fixture(t, cli = false, second) {
  const seen = [];
  const proxy = createServer((req, res) => {
    seen.push(req.headers);
    const cookie = req.headers.cookie;
    if (cookie === login || cookie === '__Host-example_0=a; __Host-example_1=b')
      res.writeHead(202, { 'X-Auth-Request-Email': email.toUpperCase() });
    else if (cookie === '__Host-example=other') res.writeHead(200, { 'X-Auth-Request-Email': 'other@example.com' });
    else if (cookie === '__Host-example=missing') res.writeHead(202);
    else if (cookie === '__Host-example=expired') res.writeHead(401);
    else res.writeHead(302, { location: '/unexpected' });
    res.end();
  });
  const settings = config((await listen(t, proxy)) + '/oauth2/auth', second);
  const dir = mkTempDir(t, 'issuer-mixed-');
  const clock = { now: Date.now() };
  let base;
  if (cli) {
    const portProbe = createServer();
    portProbe.listen(0, '127.0.0.1');
    await once(portProbe, 'listening');
    settings.listen = { host: '127.0.0.1', port: portProbe.address().port };
    base = 'http://127.0.0.1:' + settings.listen.port;
    await new Promise((done) => portProbe.close(done));
    writeFileSync(join(dir, 'issuer.json'), JSON.stringify(settings));
    writeFileSync(join(dir, 'owner.hash'), digest(password));
    const child = spawn(process.execPath, [resolve('bin/a1.js'), 'issuer', '--config-dir', dir], {
      cwd: dir, stdio: 'ignore',
    });
    stopAfter(t, child);
    // Node warnings can precede the listening message. Probe the public endpoint.
    const deadline = Date.now() + 15000;
    while (true) {
      assert.equal(child.exitCode, null, 'issuer exited before serving JWKS');
      const response = await fetch(base + '/.well-known/jwks.json', {
        redirect: 'error', signal: AbortSignal.timeout(1000),
      }).catch(() => null);
      if (response?.ok && (await response.json()).keys.length) break;
      assert.ok(Date.now() < deadline, 'issuer did not serve JWKS');
      await new Promise((done) => setTimeout(done, 100));
    }
  } else {
    const { app } = await createIssuer(settings, { dir, ownerHash: digest(password), now: () => clock.now });
    base = await listen(t, createServer(app));
  }
  const api = endpoints(base);
  const reg = await api.request('/register', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [callback], client_name: 'Unverified <client>' }),
  });
  assert.equal(reg.status, 201);
  const { client_id } = await reg.json();
  const params = {
    client_id, redirect_uri: callback, state: 'state', resource: secondary, response_type: 'code',
    code_challenge: digest(verifier), code_challenge_method: 'S256',
  };
  const authorize = (extra) => api.request('/authorize?' + new URLSearchParams({ ...params, ...extra }));
  async function begin(extra) {
    const start = await authorize(extra);
    assert.equal(start.status, 302);
    const path = start.headers.get('location');
    assert.match(path, /^\/approve\?ticket=[\w-]+$/);
    const ticket = path.split('=')[1];
    const set = start.headers.get('set-cookie');
    assert.match(set, /^__Host-a1owner-.*Secure; HttpOnly; SameSite=Lax/);
    const bind = set.split(';')[0];
    const cookie = bind + '; ' + login;
    const page = (headers) => api.request(path, { headers: { cookie, ...headers } });
    const approve = (body, headers) =>
      api.form('/approve', { ticket, decision: 'allow', ...body }, { origin, cookie, ...headers });
    return { ticket, path, bind, cookie, page, approve };
  }
  const exchange = (code, extra) => api.form('/token', {
    client_id, grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: callback, ...extra,
  });
  return { ...api, settings, clock, seen, client_id, authorize, begin, exchange };
}

test('Google policy requires a configured owner and loopback verifier', () => {
  const ok = config('http://127.0.0.1:4180/oauth2/auth');
  const [one, two] = ok.resources;
  assert.deepEqual(loadIssuerSettings(ok).resources.map((r) => r.ownerAuth), ['password', 'google']);
  for (const invalid of [
    { google_owner: undefined }, { resources: [one] },
    ...[null, 'Google', ''].map((owner_auth) => ({ resources: [one, { ...two, owner_auth }] })),
    { resources: [{ ...one, ownerAuth: 'google' }, two] },
    ...[{ email: '' }, { cookie_name: 'login' }, { check_url: 'http://proxy.example.com/auth' },
      { check_url: 'http://127.0.0.1.example.com/auth' }].map((fields) => ({
      google_owner: { ...ok.google_owner, ...fields },
    })),
  ]) assert.throws(() => loadIssuerSettings({ ...ok, ...invalid }), /Invalid issuer.json/);
});

test('a1 issuer CLI: exact DCR callback, Google consent, PKCE, labels, JWKS and isolated audiences', async (t) => {
  const p = await fixture(t, true);
  for (const extra of [
    { redirect_uri: callback.replace('34567', '34568') }, { redirect_uri: recognized },
    { resource: primary, scope: 'other:use' }, { scope: 'a1:read' }, { resource: secondary + '/' },
  ]) {
    const bad = await p.authorize(extra);
    assert.equal(bad.status, 400);
    assert.equal(bad.headers.get('location'), null);
  }
  const a = await p.begin();
  const page = await a.page();
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.ok(html.includes(callback) && html.includes(secondary) && html.includes('other:use'));
  assert.match(html, /External MCP client \(unverified\)/);
  assert.match(html, /Unverified &lt;client&gt;/);
  // Non-A1 resource: the A1 label UI is hidden, but a direct label POST stays accepted below.
  assert.doesNotMatch(html, /name="connection_name"|name="connection_color"/);
  assert.match(html, /<h1>two\.example\.com · External MCP client \(unverified\)<\/h1>/);
  assert.doesNotMatch(html, /password|owner@example\.com/i);
  assert.equal((await a.approve({ connection_color: 'invalid' })).status, 400);
  const allow = await a.approve({ connection_name: 'My client', connection_color: 'teal' });
  assert.equal(allow.status, 303);
  const back = new URL(allow.headers.get('location'));
  assert.equal(back.searchParams.get('app'), 'one');
  assert.equal(back.searchParams.get('iss'), origin);
  assert.equal(back.searchParams.get('state'), 'state');
  const code = back.searchParams.get('code');
  assert.equal((await p.exchange(code, { code_verifier: 'w'.repeat(43) })).status, 400);
  const tokens = await (await p.exchange(code)).json();
  assert.equal((await p.exchange(code)).status, 400);
  const claims = decodeJwt(tokens.access_token);
  assert.equal(claims.scope, 'other:use');
  assert.equal(claims.sub, 'owner');
  assert.equal(claims.google_owner, undefined);
  assert.equal(claims.bind, undefined);
  assert.match(claims.connection_id, /^conn_[a-f0-9]{32}$/);
  const gateway = async (resource) => {
    const auth = externalAuth(loadExternalSettings({ issuer: origin, resources: [resource] }, { port: 1234 }), {
      fetchImpl: (url) => p.request(new URL(url).pathname),
      scopeNames: { read: 'other:use' },
    });
    await auth.refresh();
    return auth;
  };
  const same = await gateway(secondary);
  const other = await gateway(primary);
  const identity = await same.verify(tokens.access_token);
  assert.deepEqual(identity, {
    actor: 'client', clientId: p.client_id, resource: secondary, scopes: ['other:use'],
    connectionId: claims.connection_id, connectionName: 'My client', connectionColor: 'teal',
  });
  await assert.rejects(other.verify(tokens.access_token));
  const rotated = await (await p.refresh(p.client_id, tokens.refresh_token)).json();
  assert.deepEqual(await same.verify(rotated.access_token), identity);
  const b = await p.begin();
  const next = new URL((await b.approve()).headers.get('location')).searchParams.get('code');
  assert.equal((await p.exchange(next, { redirect_uri: recognized })).status, 400);
});

test('only a fresh owner check in the bound browser approves, with no password fallback', async (t) => {
  const p = await fixture(t);
  const a = await p.begin();
  const b = await p.begin();
  assert.equal((await a.page({ cookie: b.cookie })).status, 400);
  assert.equal((await p.request(a.path + '&ticket=again', { headers: { cookie: a.cookie } })).status, 400);
  const signedOut = await a.page({ cookie: a.bind, 'X-Auth-Request-Email': email });
  assert.equal(signedOut.headers.get('location'), '/oauth2/start?rd=' + encodeURIComponent(a.path));
  assert.equal(p.seen.length, 0);
  const chunks = '__Host-example_0=a; __Host-example_1=b';
  assert.equal((await a.page({ cookie: a.bind + '; unrelated=ignored; ' + chunks })).status, 200);
  assert.equal(p.seen[0].cookie, chunks);
  assert.equal((await a.approve({}, { origin: 'https://other.example.com' })).status, 400);
  assert.equal((await a.approve({}, { cookie: b.cookie })).status, 400);
  assert.equal((await a.approve({ decision: '' })).status, 400);
  for (const [value, status] of [['other', 403], ['missing', 403], ['expired', 303], ['redirect', 503]]) {
    const res = await a.approve({ password }, { cookie: a.bind + '; __Host-example=' + value, 'X-Auth-Request-Email': email });
    assert.equal(res.status, status);
    assert.ok(!res.headers.get('location')?.includes('code='));
  }
  const results = await Promise.all([a.approve(), a.approve()]);
  assert.deepEqual(results.map((r) => r.status).sort(), [303, 400]);
  assert.equal((await a.page()).status, 400);
  const denied = await b.approve({ decision: 'deny' });
  assert.match(denied.headers.get('location'), /error=access_denied/);
  assert.equal((await b.approve()).status, 400);
  const c = await p.begin();
  p.clock.now += 300001;
  assert.equal((await c.approve()).status, 400);
});

test('expired DCR registrations receive neither approval nor denial redirects', async (t) => {
  const p = await fixture(t);
  p.clock.now += 3599000;
  const a = await p.begin();
  const b = await p.begin();
  p.clock.now += 2000;
  for (const response of [await a.approve(), await b.approve({ decision: 'deny' })]) {
    assert.equal(response.status, 400);
    assert.equal(response.headers.get('location'), null);
  }
});

test('password resource keeps its own consent, even with a Google session', async (t) => {
  const p = await fixture(t);
  const page = await p.authorize({ resource: primary, scope: 'a1:read' });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /name="password"/);
  const pair = page.headers.get('set-cookie').split(';')[0];
  const ticket = pair.split('=')[1];
  const headers = { origin, cookie: pair + '; ' + login };
  assert.equal((await p.form('/approve', { ticket, decision: 'allow' }, headers)).status, 403);
  const res = await p.form('/approve', { ticket, password, connection_name: 'First' }, headers);
  const code = new URL(res.headers.get('location')).searchParams.get('code');
  const tokens = await (await p.exchange(code)).json();
  const claims = decodeJwt(tokens.access_token);
  assert.equal(claims.aud, primary);
  assert.equal(claims.scope, 'a1:read');
  assert.equal(claims.connection_name, 'First');
  assert.equal(p.seen.length, 0);
});

test('legacy grants survive restart with the same key, owner, grace period and revocation family', async (t) => {
  const dir = mkTempDir(t, 'issuer-upgrade-');
  const settings = config('http://127.0.0.1:1/oauth2/auth');
  let now = Date.now();
  const client_id = digest(recognized);
  const client = {
    client_id, redirect_uris: [recognized], token_endpoint_auth_method: 'none',
    grant_types: ['authorization_code', 'refresh_token'], response_types: ['code'],
  };
  writeFileSync(join(dir, 'clients.json'), JSON.stringify({ [client_id]: client }));
  const legacy = { client_id, actor: 'claude', until: now + 86400000 };
  const one = { ...legacy, resource: primary, scopes: ['a1:read'] };
  const two = { ...legacy, resource: secondary, scopes: ['other:use'] };
  const seeds = {
    [digest('first')]: one,
    [digest('unmarked')]: two,
    [digest('second')]: { ...two, google_owner: digest(email) },
  };
  writeFileSync(join(dir, 'refresh.json'), JSON.stringify(seeds));
  async function restart(config) {
    const { app, jwk } = await createIssuer(config, { dir, ownerHash: digest(password), now: () => now });
    const api = endpoints(await listen(t, createServer(app)));
    return { jwk, ...api, rotate: (token, extra) => api.refresh(client_id, token, extra) };
  }
  const before = await restart(settings);
  assert.equal((await before.rotate('unmarked')).status, 400);
  assert.equal((await before.rotate('second', { resource: primary })).status, 400);
  assert.equal((await before.rotate('second', { scope: 'a1:write' })).status, 400);
  const next = await (await before.rotate('second')).json();
  assert.equal((await before.rotate('second')).status, 200, 'retry within grace');
  const claims = decodeJwt(next.access_token);
  assert.equal(claims.actor, 'claude');
  assert.equal(claims.connection_id, undefined);
  assert.equal(claims.aud, secondary);
  assert.equal(claims.scope, 'other:use');
  assert.equal(claims.iss, origin);
  assert.equal(claims.google_owner, undefined);

  now += 60001;
  const changed = await restart({ ...settings, google_owner: { ...settings.google_owner, email: 'new@example.com' } });
  assert.equal((await changed.rotate(next.refresh_token)).status, 400);
  const after = await restart(settings);
  assert.deepEqual(after.jwk, before.jwk);
  assert.equal((await after.rotate('second')).status, 400, 'retry after grace');
  const rotated = await (await after.rotate(next.refresh_token)).json();
  assert.equal(decodeJwt(rotated.access_token).aud, secondary);
  assert.equal((await after.form('/revoke', { client_id, token: next.refresh_token })).status, 200);
  assert.equal((await after.rotate(rotated.refresh_token)).status, 400);
  const final = await restart(settings);
  assert.equal((await final.rotate(next.refresh_token)).status, 400);
  assert.equal((await final.rotate(rotated.refresh_token)).status, 400);
  const first = await (await final.rotate('first')).json();
  assert.equal(decodeJwt(first.access_token).aud, primary);
  assert.equal(first.scope, 'a1:read');
});

test('synthetic RC resource: service title, no A1 label fields, exact approval without labels', async (t) => {
  const p = await fixture(t, false, { uri: secondary, name: 'Remote Computer', scopes: ['rc:use'], owner_auth: 'google' });
  const a = await p.begin();
  const page = await a.page();
  assert.equal(page.status, 200);
  const csp = page.headers.get('content-security-policy');
  assert.match(csp, /style-src 'sha256-[A-Za-z0-9+/=]+'$/);
  const html = await page.text();
  assert.match(html, /<h1>Remote Computer · External MCP client \(unverified\)<\/h1>/);
  assert.ok(html.includes(callback) && html.includes(secondary) && html.includes('rc:use'));
  assert.doesNotMatch(html, /Paseo A1|a1:|connection_name|connection_color|webhook/i);
  assert.equal((await a.approve({ decision: 'deny' })).status, 303);
  const b = await p.begin();
  const allow = await b.approve();
  assert.equal(allow.status, 303);
  const back = new URL(allow.headers.get('location'));
  assert.equal(back.origin + back.pathname, new URL(callback).origin + '/callback');
  assert.equal(back.searchParams.get('state'), 'state');
  const tokens = await (await p.exchange(back.searchParams.get('code'))).json();
  const claims = decodeJwt(tokens.access_token);
  assert.equal(claims.scope, 'rc:use');
  assert.equal(claims.connection_name, undefined);
  assert.equal(claims.connection_color, undefined);
});

test('consent title and A1-only features follow the validated resource name, never a1: scopes', async (t) => {
  const page = async (second) => {
    const p = await fixture(t, false, { uri: secondary, owner_auth: 'google', ...second });
    const res = await (await p.begin()).page();
    assert.equal(res.status, 200);
    return res.text();
  };
  // Another service that merely has an a1: scope configured stays specific and generic.
  const other = await page({ name: 'Royale Deck', scopes: ['a1:write', 'royale:read'] });
  assert.match(other, /<h1>Royale Deck · External MCP client \(unverified\)<\/h1>/);
  assert.match(other, /<title>Connect to Royale Deck<\/title>/);
  assert.doesNotMatch(other, /Paseo A1|connection_name|connection_color|webhook|terminal|execution|Warning: a1:write/i);
  assert.match(other, /<code>a1:write royale:read<\/code>/);
  // A custom-named A1-like resource is titled by its name, without A1-only presentation.
  const custom = await page({ name: 'Acme A1 Gateway', scopes: ['a1:read', 'a1:write'] });
  assert.match(custom, /<h1>Acme A1 Gateway · /);
  assert.match(custom, /<title>Connect to Acme A1 Gateway<\/title>/);
  assert.doesNotMatch(custom, /connection_name|webhook/i);
  // Legacy A1 identity keeps the label UI.
  const a1 = await page({ name: 'Paseo A1', scopes: ['a1:read', 'a1:write'] });
  assert.match(a1, /<h1>Paseo A1 · /);
  assert.match(a1, /name="connection_name"/);
  assert.match(a1, /Warning: a1:write grants write and execution control/);
  // Unnamed resources fall back to their host name.
  const unnamed = await page({ scopes: ['a1:read'] });
  assert.match(unnamed, /<h1>two\.example\.com · /);
  assert.doesNotMatch(unnamed, /connection_name/);
});
