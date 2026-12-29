import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { copyFileSync, mkdirSync, mkdtempSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { digest } from '../src/gateway/oauth-policy.js';
import { gateway } from '../src/gateway/server.js';
import { configureTargets } from '../src/gateway/target.js';
import { externalAuth, loadExternalSettings } from '../src/gateway/external-auth.js';
import { createIssuer, loadIssuerSettings } from '../src/issuer/server.js';

configureTargets({ alpha: 6767 });

const ISSUER = 'https://auth.example.com';
const A1 = 'https://paseo.example.com/mcp';
const RC = 'https://rc.example.com/mcp';
const ROYALE = 'https://royale-mcp.example.com/mcp';
const CHATGPT = 'https://chatgpt.com/connector_platform_oauth_redirect';
const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';
const GENERIC_CB = 'https://generic-client.example.com/oauth/callback';
const MUSE_CALLBACK = 'https://agent.meta.ai/api/hatch/oauth/callback';
const MUSE_CLIENT_ID = 'muse-royale-public-client-0001';
const OWNER_EMAIL = 'owner@example.com';
const COOKIE_NAME = '__Host-fixture_login';
const RS_ID = 'royale-rs';
const RS_SECRET = 'synthetic-introspect-secret-value';
const RS_BASIC = 'Basic ' + Buffer.from(`${RS_ID}:${RS_SECRET}`).toString('base64');

const temp = (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-main-royale-muse-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};

async function startProxy(t, handler) {
  const srv = http.createServer(handler);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  t.after(() => srv.close());
  return 'http://127.0.0.1:' + srv.address().port;
}

async function setup(
  t,
  { clock = { t: Date.parse('2026-12-28T05:00:00Z') }, returnMode = 'redirect', ownerEmail = OWNER_EMAIL, extra = {} } = {}
) {
  const dir = temp(t);
  let signedIn = ownerEmail;
  const proxyUrl = await startProxy(t, (req, res) => {
    const cookie = req.headers.cookie || '';
    if (!cookie.includes(COOKIE_NAME + '=valid-session') || !signedIn) {
      res.writeHead(401).end();
      return;
    }
    res.writeHead(202, { 'X-Auth-Request-Email': signedIn }).end();
  });

  const makeSettings = (overrides = {}) => ({
    issuer: ISSUER,
    access_token_ttl_seconds: 900,
    google_owner: { email: ownerEmail, check_url: proxyUrl + '/oauth2/auth', cookie_name: COOKIE_NAME },
    resources: [
      { uri: A1, name: 'Paseo A1', scopes: ['a1:read', 'a1:write'] },
      { uri: RC, name: 'Remote Computer', scopes: ['rc:use'], owner_auth: 'google' },
      {
        uri: ROYALE,
        name: 'Royale',
        scopes: ['royale:read', 'royale:deck-write'],
        owner_auth: 'google',
        allowed_actors: ['muse'],
        introspection: { client_id: RS_ID, secret_hash: digest(RS_SECRET) },
      },
    ],
    static_clients: [
      {
        client_id: MUSE_CLIENT_ID,
        name: 'Muse',
        actor: 'muse',
        redirect_uris: [MUSE_CALLBACK],
        resources: [ROYALE],
        return_mode: returnMode,
      },
    ],
    ...extra,
    ...overrides,
  });

  const stateDir = join(dir, 'issuer');
  let issuer = await createIssuer(makeSettings(), {
    dir: stateDir,
    ownerHash: digest('fixture-pw'),
    now: () => clock.t,
    rateLimit: false,
  });
  let server = issuer.app.listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  t.after(() => server.close());
  const base = () => 'http://127.0.0.1:' + server.address().port;

  const ic = (path, opts = {}) => fetch(base() + path, { redirect: 'manual', ...opts });
  const form = (path, p, headers = {}) => ic(path, { method: 'POST', headers, body: new URLSearchParams(p) });

  async function restart(overrides = {}, customDir = stateDir) {
    await new Promise((r) => server.close(r));
    issuer = await createIssuer(makeSettings(overrides), {
      dir: customDir,
      ownerHash: digest('fixture-pw'),
      now: () => clock.t,
      rateLimit: false,
    });
    server = issuer.app.listen(0, '127.0.0.1');
    await new Promise((r) => server.once('listening', r));
  }

  async function museLogin({ scope, resource = ROYALE, omitResource = false, redirectUri = MUSE_CALLBACK } = {}) {
    const verifier = 'm'.repeat(43);
    const q = {
      response_type: 'code',
      client_id: MUSE_CLIENT_ID,
      redirect_uri: redirectUri,
      code_challenge: digest(verifier),
      code_challenge_method: 'S256',
      state: 'muse-state-1',
    };
    if (!omitResource && resource) q.resource = resource;
    if (scope) q.scope = scope;
    const authRes = await ic('/authorize?' + new URLSearchParams(q));
    const loc = authRes.headers.get('location');
    if (authRes.status !== 302 || !loc?.startsWith('/approve?')) return { authRes };
    const bindCookie = authRes.headers.get('set-cookie').split(';')[0];
    const cookies = `${bindCookie}; ${COOKIE_NAME}=valid-session`;
    const approvePage = await ic(loc, { headers: { Cookie: cookies } });
    assert.equal(approvePage.status, 200);
    const html = await approvePage.text();
    assert.match(html, /Muse \(pre-configured\)/);
    assert.match(html, /<h1>Royale · Muse \(pre-configured\)<\/h1>/);
    assert.doesNotMatch(html, /Paseo A1|connection_name|connection_color|webhook/i);
    const ticket = new URL(loc, ISSUER).searchParams.get('ticket');
    const postRes = await form('/approve', { ticket, decision: 'allow' }, { Origin: ISSUER, Cookie: cookies });
    let callbackUrl;
    if (returnMode === 'page') {
      assert.equal(postRes.status, 200);
      assert.equal(postRes.headers.get('referrer-policy'), 'no-referrer');
      assert.equal(postRes.headers.get('location'), null);
      const refresh = postRes.headers.get('refresh');
      assert.ok(refresh?.startsWith('2; url='));
      callbackUrl = new URL(refresh.slice('2; url='.length));
    } else {
      assert.equal(postRes.status, 303);
      callbackUrl = new URL(postRes.headers.get('location'));
    }
    assert.equal(callbackUrl.origin + callbackUrl.pathname, MUSE_CALLBACK);
    assert.equal(callbackUrl.searchParams.get('iss'), ISSUER);
    assert.equal(callbackUrl.searchParams.get('state'), 'muse-state-1');
    const code = callbackUrl.searchParams.get('code');
    const tokenBody = {
      grant_type: 'authorization_code',
      client_id: MUSE_CLIENT_ID,
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
    };
    if (!omitResource && resource) tokenBody.resource = resource;
    const tokenRes = await form('/token', tokenBody);
    assert.equal(tokenRes.status, 200);
    return { tokens: await tokenRes.json(), postRes, html };
  }

  async function dcrLogin({ redirectUri, resource, scope, google = false }) {
    const reg = await ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [redirectUri] }),
    });
    assert.equal(reg.status, 201);
    const { client_id } = await reg.json();
    const verifier = 'd'.repeat(43);
    const q = {
      response_type: 'code',
      client_id,
      redirect_uri: redirectUri,
      code_challenge: digest(verifier),
      code_challenge_method: 'S256',
      state: 'dcr-state',
      resource,
    };
    if (scope) q.scope = scope;
    const authRes = await ic('/authorize?' + new URLSearchParams(q));
    if (google) {
      const loc = authRes.headers.get('location');
      if (authRes.status !== 302 || !loc?.startsWith('/approve?')) return { client_id, authRes };
      const bindCookie = authRes.headers.get('set-cookie').split(';')[0];
      const cookies = `${bindCookie}; ${COOKIE_NAME}=valid-session`;
      const ticket = new URL(loc, ISSUER).searchParams.get('ticket');
      const postRes = await form('/approve', { ticket, decision: 'allow' }, { Origin: ISSUER, Cookie: cookies });
      assert.equal(postRes.status, 303);
      const code = new URL(postRes.headers.get('location')).searchParams.get('code');
      const tokenRes = await form('/token', {
        grant_type: 'authorization_code',
        client_id,
        code,
        code_verifier: verifier,
        redirect_uri: redirectUri,
        resource,
      });
      return { client_id, tokens: await tokenRes.json() };
    }
    if (authRes.status !== 200) return { client_id, authRes };
    const cookie = authRes.headers.get('set-cookie').split(';')[0];
    const ticket = cookie.split('=')[1];
    const postRes = await form('/approve', { ticket, password: 'fixture-pw' }, { Origin: ISSUER, Cookie: cookie });
    assert.equal(postRes.status, 303);
    const code = new URL(postRes.headers.get('location')).searchParams.get('code');
    const tokenRes = await form('/token', {
      grant_type: 'authorization_code',
      client_id,
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
      resource,
    });
    return { client_id, tokens: await tokenRes.json() };
  }

  const introspect = (token, authHeader = RS_BASIC) =>
    form('/introspect', { token, token_type_hint: 'access_token' }, authHeader ? { Authorization: authHeader } : {});

  return {
    dir,
    stateDir,
    proxyUrl,
    makeSettings,
    clock,
    ic,
    form,
    restart,
    museLogin,
    dcrLogin,
    introspect,
    get base() {
      return base();
    },
  };
}

test('main-adapted shared issuer: Muse on Royale works while A1, RC, and generic DCR clients stay isolated without open redirects', async (t) => {
  const s = await setup(t);

  // 1. Muse explicit resource login
  const { tokens: museTokens } = await s.museLogin({ scope: 'royale:read royale:deck-write' });
  const r1 = await (await s.introspect(museTokens.access_token)).json();
  assert.equal(r1.active, true);
  assert.equal(r1.iss, ISSUER);
  assert.equal(r1.sub, 'owner');
  assert.equal(r1.aud, ROYALE);
  assert.equal(r1.client_id, MUSE_CLIENT_ID);
  assert.equal(r1.scope, 'royale:read royale:deck-write');
  assert.equal(typeof r1.exp, 'number');

  // 2. Muse omitted resource still binds unambiguously to Royale
  const { tokens: omittedTokens } = await s.museLogin({ scope: 'royale:read', omitResource: true });
  const r2 = await (await s.introspect(omittedTokens.access_token)).json();
  assert.equal(r2.active, true);
  assert.equal(r2.aud, ROYALE);
  assert.equal(r2.scope, 'royale:read');

  // 3. Existing A1 (ChatGPT DCR + password), RC (Claude DCR + Google), and generic DCR (A1) work
  const { tokens: a1Tokens } = await s.dcrLogin({ redirectUri: CHATGPT, resource: A1, scope: 'a1:read' });
  const { tokens: rcTokens } = await s.dcrLogin({ redirectUri: CLAUDE, resource: RC, scope: 'rc:use', google: true });
  const { tokens: genTokens } = await s.dcrLogin({ redirectUri: GENERIC_CB, resource: A1, scope: 'a1:read' });

  // A1 gateway accepts A1 & generic A1 tokens, rejects Muse & RC tokens
  const a1Auth = externalAuth(
    loadExternalSettings({ mode: 'external', issuer: ISSUER, resources: [A1], metadata_origin: 'https://paseo.example.com' }),
    {
      fetchImpl: (url, init) => fetch(s.base + String(url).slice(ISSUER.length), init),
      now: () => s.clock.t,
    }
  );
  await a1Auth.refresh();
  const a1Gw = gateway(a1Auth.handler, async (m) => ({ ok: true, actor: m.actor }));
  await new Promise((r) => a1Gw.listen(0, '127.0.0.1', r));
  t.after(() => a1Gw.close());
  const a1Url = 'http://127.0.0.1:' + a1Gw.address().port + '/mcp';
  const hdrs = (tok) => ({
    Authorization: 'Bearer ' + tok,
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
  });
  assert.equal((await fetch(a1Url, { method: 'POST', headers: hdrs(a1Tokens.access_token), body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }) })).status, 200);
  assert.equal((await fetch(a1Url, { method: 'POST', headers: hdrs(genTokens.access_token), body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }) })).status, 200);
  assert.equal((await fetch(a1Url, { method: 'POST', headers: hdrs(museTokens.access_token), body: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }) })).status, 401);

  // Royale /introspect rejects A1, RC, generic, and refresh tokens
  assert.deepEqual(await (await s.introspect(a1Tokens.access_token)).json(), { active: false });
  assert.deepEqual(await (await s.introspect(rcTokens.access_token)).json(), { active: false });
  assert.deepEqual(await (await s.introspect(genTokens.access_token)).json(), { active: false });
  assert.deepEqual(await (await s.introspect(museTokens.refresh_token)).json(), { active: false });

  // 4. Pre-consent guard blocks cross-resource / cross-actor without 302 open redirect
  const museForA1 = await s.museLogin({ resource: A1, scope: 'a1:read' });
  assert.equal(museForA1.authRes.status, 400);
  assert.equal((await museForA1.authRes.json()).error, 'invalid_target');

  const museBadCb = await s.museLogin({ redirectUri: 'https://agent.meta.ai/other/callback' });
  assert.equal(museBadCb.authRes.status, 400);

  const genericForRoyale = await s.dcrLogin({ redirectUri: GENERIC_CB, resource: ROYALE, scope: 'royale:read', google: true });
  assert.equal(genericForRoyale.authRes.status, 400);
  assert.equal((await genericForRoyale.authRes.json()).error, 'invalid_request');

  const claudeForRoyale = await s.dcrLogin({ redirectUri: CLAUDE, resource: ROYALE, scope: 'royale:read', google: true });
  assert.equal(claudeForRoyale.authRes.status, 302);
  assert.equal(new URL(claudeForRoyale.authRes.headers.get('location')).searchParams.get('error'), 'invalid_request');
});

test('main-adapted shared issuer: scope escalation denied and concurrent refresh/revoke race leaves 0/30 active tokens', async (t) => {
  const s = await setup(t);

  // Scope escalation on refresh denied: granted royale:read cannot escalate to royale:deck-write
  const { tokens: ro } = await s.museLogin({ scope: 'royale:read' });
  const escRes = await s.form('/token', {
    grant_type: 'refresh_token',
    client_id: MUSE_CLIENT_ID,
    refresh_token: ro.refresh_token,
    scope: 'royale:read royale:deck-write',
    resource: ROYALE,
  });
  assert.equal(escRes.status, 400);
  assert.equal((await escRes.json()).error, 'invalid_scope');

  // 30 concurrent refresh vs revoke races (15 refresh-token revokes + 15 access-token revokes)
  let survivedRefresh = 0;
  let survivedIntrospect = 0;
  for (let i = 0; i < 30; i++) {
    const { tokens } = await s.museLogin({ scope: 'royale:read' });
    const revokeTarget = i % 2 === 0 ? tokens.refresh_token : tokens.access_token;
    const [refRes, revRes] = await Promise.all([
      s.form('/token', {
        grant_type: 'refresh_token',
        client_id: MUSE_CLIENT_ID,
        refresh_token: tokens.refresh_token,
        resource: ROYALE,
      }),
      s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: revokeTarget }),
    ]);
    assert.equal(revRes.status, 200);
    // Original access token must be dead immediately
    const origCheck = await (await s.introspect(tokens.access_token)).json();
    if (origCheck.active) survivedIntrospect++;
    if (refRes.status === 200) {
      const minted = await refRes.json();
      // If refresh won strictly BEFORE revoke ran, revoke still must have invalidated the same connection chain!
      const mintedCheck = await (await s.introspect(minted.access_token)).json();
      if (mintedCheck.active) survivedIntrospect++;
      const ref2 = await s.form('/token', {
        grant_type: 'refresh_token',
        client_id: MUSE_CLIENT_ID,
        refresh_token: minted.refresh_token,
      });
      if (ref2.status === 200) survivedRefresh++;
    }
  }
  assert.equal(survivedRefresh, 0);
  assert.equal(survivedIntrospect, 0);
});

test('main-adapted shared issuer: failover state boundaries (full sync, partial sync without access.json, corrupt access.json)', async (t) => {
  const s = await setup(t);
  const { tokens } = await s.museLogin({ scope: 'royale:read royale:deck-write' });
  assert.equal((await (await s.introspect(tokens.access_token)).json()).active, true);

  // Scenario 1: Full state sync (including access.json) -> standby immediately accepts active token
  const standbyFull = join(s.dir, 'standby-full');
  mkdirSync(standbyFull, { recursive: true, mode: 0o700 });
  for (const name of ['signing-key.pem', 'refresh.json', 'access.json']) {
    copyFileSync(join(s.stateDir, name), join(standbyFull, name));
  }
  await s.restart({}, standbyFull);
  assert.equal((await (await s.introspect(tokens.access_token)).json()).active, true);

  // Revoke on standby -> sync back -> fails closed everywhere
  const rev = await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: tokens.access_token });
  assert.equal(rev.status, 200);
  assert.deepEqual(await (await s.introspect(tokens.access_token)).json(), { active: false });

  // Scenario 2: Partial sync (signing-key.pem + refresh.json synced, access.json missing)
  // -> old access token fails CLOSED (active: false), but refresh succeeds on standby and mints active token!
  await s.restart({}, s.stateDir);
  const { tokens: t2 } = await s.museLogin({ scope: 'royale:read' });
  const standbyPartial = join(s.dir, 'standby-partial');
  mkdirSync(standbyPartial, { recursive: true, mode: 0o700 });
  for (const name of ['signing-key.pem', 'refresh.json']) {
    copyFileSync(join(s.stateDir, name), join(standbyPartial, name));
  }
  await s.restart({}, standbyPartial);
  assert.deepEqual(await (await s.introspect(t2.access_token)).json(), { active: false });
  const refreshed = await s.form('/token', {
    grant_type: 'refresh_token',
    client_id: MUSE_CLIENT_ID,
    refresh_token: t2.refresh_token,
    resource: ROYALE,
  });
  assert.equal(refreshed.status, 200);
  const t3 = await refreshed.json();
  assert.equal((await (await s.introspect(t3.access_token)).json()).active, true);

  // Scenario 3: Corrupt access.json refuses to start (fail closed)
  const corruptDir = join(s.dir, 'corrupt-access');
  mkdirSync(corruptDir, { recursive: true, mode: 0o700 });
  copyFileSync(join(s.stateDir, 'signing-key.pem'), join(corruptDir, 'signing-key.pem'));
  writeFileSync(join(corruptDir, 'access.json'), '[]');
  await assert.rejects(
    () => createIssuer(s.makeSettings(), { dir: corruptDir, ownerHash: digest('fixture-pw'), now: () => s.clock.t }),
    /Invalid access\.json/
  );

  // Scenario 4: Stale access.json + revoked refresh.json -> fails closed (active: false)
  await s.restart({}, s.stateDir);
  const { tokens: t4 } = await s.museLogin({ scope: 'royale:read' });
  const standbyStaleAccess = join(s.dir, 'standby-stale-access');
  mkdirSync(standbyStaleAccess, { recursive: true, mode: 0o700 });
  copyFileSync(join(s.stateDir, 'signing-key.pem'), join(standbyStaleAccess, 'signing-key.pem'));
  copyFileSync(join(s.stateDir, 'access.json'), join(standbyStaleAccess, 'access.json'));
  assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: t4.refresh_token })).status, 200);
  // Sync ONLY the revoked refresh.json, leaving access.json stale with t4's jti!
  copyFileSync(join(s.stateDir, 'refresh.json'), join(standbyStaleAccess, 'refresh.json'));
  await s.restart({}, standbyStaleAccess);
  assert.deepEqual(await (await s.introspect(t4.access_token)).json(), { active: false });

  // Scenario 5: Revoked access.json + stale refresh.json -> BOTH /introspect AND /token refresh fail closed!
  await s.restart({}, s.stateDir);
  const { tokens: t5 } = await s.museLogin({ scope: 'royale:read' });
  const standbyStaleRefresh = join(s.dir, 'standby-stale-refresh');
  mkdirSync(standbyStaleRefresh, { recursive: true, mode: 0o700 });
  copyFileSync(join(s.stateDir, 'signing-key.pem'), join(standbyStaleRefresh, 'signing-key.pem'));
  copyFileSync(join(s.stateDir, 'refresh.json'), join(standbyStaleRefresh, 'refresh.json'));
  assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: t5.refresh_token })).status, 200);
  // Sync ONLY the revoked access.json, leaving refresh.json stale with t5's refresh token!
  copyFileSync(join(s.stateDir, 'access.json'), join(standbyStaleRefresh, 'access.json'));
  await s.restart({}, standbyStaleRefresh);
  assert.deepEqual(await (await s.introspect(t5.access_token)).json(), { active: false });
  assert.equal(
    (await s.form('/token', { grant_type: 'refresh_token', client_id: MUSE_CLIENT_ID, refresh_token: t5.refresh_token })).status,
    400
  );

  // Scenario 6: Missing refresh.json + present access.json -> fails closed (active: false)
  await s.restart({}, s.stateDir);
  const { tokens: t6 } = await s.museLogin({ scope: 'royale:read' });
  const standbyNoRefresh = join(s.dir, 'standby-no-refresh');
  mkdirSync(standbyNoRefresh, { recursive: true, mode: 0o700 });
  copyFileSync(join(s.stateDir, 'signing-key.pem'), join(standbyNoRefresh, 'signing-key.pem'));
  copyFileSync(join(s.stateDir, 'access.json'), join(standbyNoRefresh, 'access.json'));
  await s.restart({}, standbyNoRefresh);
  assert.deepEqual(await (await s.introspect(t6.access_token)).json(), { active: false });
});

test('P0 persistence faults: EISDIR on access.json.tmp or refresh.json.tmp never resurrects tokens across retry or restart', async (t) => {
  const s = await setup(t);

  // P0-1: access_token revoke with access.json.tmp blocked -> HTTP 500, fail-closed while alive,
  // retry after clearing blocker -> HTTP 200, restart -> active: false & refresh: 400!
  const { tokens: p1 } = await s.museLogin({ scope: 'royale:read' });
  assert.equal((await (await s.introspect(p1.access_token)).json()).active, true);
  const accessTmp = join(s.stateDir, 'access.json.tmp');
  mkdirSync(accessTmp);
  const p1Fail = await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p1.access_token });
  assert.equal(p1Fail.status, 500);
  assert.deepEqual(await (await s.introspect(p1.access_token)).json(), { active: false });
  rmdirSync(accessTmp);
  const p1Retry = await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p1.access_token });
  assert.equal(p1Retry.status, 200);
  await s.restart();
  assert.deepEqual(await (await s.introspect(p1.access_token)).json(), { active: false });
  assert.equal(
    (await s.form('/token', { grant_type: 'refresh_token', client_id: MUSE_CLIENT_ID, refresh_token: p1.refresh_token })).status,
    400
  );

  // P0-2: refresh_token revoke with access.json.tmp blocked -> HTTP 500, retry same refresh -> HTTP 200, restart -> active: false!
  const { tokens: p2 } = await s.museLogin({ scope: 'royale:read' });
  assert.equal((await (await s.introspect(p2.access_token)).json()).active, true);
  mkdirSync(accessTmp);
  const p2Fail = await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p2.refresh_token });
  assert.equal(p2Fail.status, 500);
  assert.deepEqual(await (await s.introspect(p2.access_token)).json(), { active: false });
  rmdirSync(accessTmp);
  const p2Retry = await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p2.refresh_token });
  assert.equal(p2Retry.status, 200);
  await s.restart();
  assert.deepEqual(await (await s.introspect(p2.access_token)).json(), { active: false });
  assert.equal(
    (await s.form('/token', { grant_type: 'refresh_token', client_id: MUSE_CLIENT_ID, refresh_token: p2.refresh_token })).status,
    400
  );

  // P0-2b: refresh_token revoke fails on access.json.tmp -> restart BEFORE retry -> retry AFTER restart -> HTTP 200 -> restart -> active: false!
  const { tokens: p2b } = await s.museLogin({ scope: 'royale:read' });
  mkdirSync(accessTmp);
  assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p2b.refresh_token })).status, 500);
  rmdirSync(accessTmp);
  await s.restart();
  assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: p2b.refresh_token })).status, 200);
  await s.restart();
  assert.deepEqual(await (await s.introspect(p2b.access_token)).json(), { active: false });
  assert.equal(
    (await s.form('/token', { grant_type: 'refresh_token', client_id: MUSE_CLIENT_ID, refresh_token: p2b.refresh_token })).status,
    400
  );

  // Reverse direction: refresh.json.tmp blocked during refresh_token and access_token revoke ->
  // HTTP 500, access.json ALREADY durably fail-closed across restart (even WITHOUT retry), and retry after restart returns HTTP 200!
  const refreshTmp = join(s.stateDir, 'refresh.json.tmp');
  for (const kind of ['refresh_token', 'access_token']) {
    const { tokens: p3 } = await s.museLogin({ scope: 'royale:read' });
    assert.equal((await (await s.introspect(p3.access_token)).json()).active, true);
    mkdirSync(refreshTmp);
    const tok = kind === 'refresh_token' ? p3.refresh_token : p3.access_token;
    assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: tok })).status, 500);
    rmdirSync(refreshTmp);
    // Restart WITHOUT retrying first: must ALREADY be fail-closed for BOTH /introspect AND /token refresh!
    await s.restart();
    assert.deepEqual(await (await s.introspect(p3.access_token)).json(), { active: false });
    assert.equal(
      (await s.form('/token', { grant_type: 'refresh_token', client_id: MUSE_CLIENT_ID, refresh_token: p3.refresh_token })).status,
      400
    );
    // Retry AFTER restart cleans refresh.json and returns HTTP 200
    assert.equal((await s.form('/revoke', { client_id: MUSE_CLIENT_ID, token: tok })).status, 200);
    await s.restart();
    assert.deepEqual(await (await s.introspect(p3.access_token)).json(), { active: false });
  }
});

test('noninterference when introspection is off (ignores stale/corrupt access.json) and /introspect auth rate limit', async (t) => {
  // 1. Issuer with NO introspection configured ignores corrupt access.json and serves /introspect as 404
  const dir = temp(t);
  const stateDir = join(dir, 'no-introspect');
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(stateDir, 'access.json'), '{not-valid-json');
  const plainIssuer = await createIssuer(
    {
      issuer: ISSUER,
      resources: [{ uri: A1, name: 'Paseo A1', scopes: ['a1:read', 'a1:write'] }],
    },
    { dir: stateDir, ownerHash: digest('fixture-pw'), rateLimit: false }
  );
  const plainSrv = plainIssuer.app.listen(0, '127.0.0.1');
  await new Promise((r) => plainSrv.once('listening', r));
  t.after(() => plainSrv.close());
  const plainRes = await fetch('http://127.0.0.1:' + plainSrv.address().port + '/introspect', { method: 'POST' });
  assert.equal(plainRes.status, 404);

  // 2. /introspect failed Basic auth rate-limiting returns 429 after threshold
  const rlDir = temp(t);
  const rlIssuer = await createIssuer(
    {
      issuer: ISSUER,
      resources: [
        {
          uri: ROYALE,
          name: 'Royale',
          scopes: ['royale:read'],
          introspection: { client_id: RS_ID, secret_hash: digest(RS_SECRET) },
        },
      ],
    },
    { dir: join(rlDir, 'issuer'), ownerHash: digest('fixture-pw'), introspectRateLimit: { windowMs: 60_000, max: 3 } }
  );
  const rlSrv = rlIssuer.app.listen(0, '127.0.0.1');
  await new Promise((r) => rlSrv.once('listening', r));
  t.after(() => rlSrv.close());
  const url = 'http://127.0.0.1:' + rlSrv.address().port + '/introspect';
  const badAuth = { Authorization: 'Basic ' + Buffer.from(`${RS_ID}:wrong`).toString('base64') };
  for (let i = 0; i < 3; i++) {
    const r = await fetch(url, { method: 'POST', headers: badAuth, body: new URLSearchParams({ token: 'x' }) });
    assert.equal(r.status, 401);
  }
  const r4 = await fetch(url, { method: 'POST', headers: badAuth, body: new URLSearchParams({ token: 'x' }) });
  assert.equal(r4.status, 429);
});

test('main-adapted shared issuer: Muse page return_mode, expiry, auth guards, and strict settings validation', async (t) => {
  const clock = { t: Date.parse('2026-12-28T05:00:00Z') };
  const s = await setup(t, { clock, returnMode: 'page' });
  const { tokens } = await s.museLogin({ scope: 'royale:read' });

  assert.equal((await s.introspect(tokens.access_token, null)).status, 401);
  assert.equal((await s.introspect(tokens.access_token, 'Basic ' + Buffer.from('royale-rs:bad').toString('base64'))).status, 401);
  assert.equal((await s.ic('/introspect', { method: 'GET', headers: { Authorization: RS_BASIC } })).status, 405);
  assert.equal((await (await s.introspect(tokens.access_token)).json()).active, true);

  // Exact expiry
  clock.t += 900_000;
  assert.deepEqual(await (await s.introspect(tokens.access_token)).json(), { active: false });

  // Owner email change invalidates active token immediately
  const { tokens: t2 } = await s.museLogin({ scope: 'royale:read' });
  assert.equal((await (await s.introspect(t2.access_token)).json()).active, true);
  await s.restart({
    google_owner: { email: 'other@example.com', check_url: s.proxyUrl + '/oauth2/auth', cookie_name: COOKIE_NAME },
  });
  assert.deepEqual(await (await s.introspect(t2.access_token)).json(), { active: false });

  // Removing static client invalidates token immediately
  await s.restart();
  assert.equal((await (await s.introspect(t2.access_token)).json()).active, true);
  await s.restart({ static_clients: [] });
  assert.deepEqual(await (await s.introspect(t2.access_token)).json(), { active: false });

  // Deleting access.json fails closed
  await s.restart();
  unlinkSync(join(s.stateDir, 'access.json'));
  await s.restart();
  assert.deepEqual(await (await s.introspect(t2.access_token)).json(), { active: false });

  // Strict loadIssuerSettings checks
  const base = { issuer: ISSUER, resources: [{ uri: ROYALE, name: 'Royale', scopes: ['royale:read'] }] };
  assert.throws(() => loadIssuerSettings({ ...base, staticClients: [] }));
  assert.throws(() => loadIssuerSettings({ ...base, static_clients: [{ client_id: 'cli_0123456789abcdef0123456789abcdef', name: 'M', actor: 'muse', redirect_uris: [MUSE_CALLBACK], resources: [ROYALE] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, static_clients: [{ client_id: MUSE_CLIENT_ID, name: 'M', actor: 'client', redirect_uris: [MUSE_CALLBACK], resources: [ROYALE] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, static_clients: [{ client_id: MUSE_CLIENT_ID, name: 'M', actor: 'muse', redirect_uris: [CLAUDE], resources: [ROYALE] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, static_clients: [{ client_id: MUSE_CLIENT_ID, name: 'M', actor: 'muse', redirect_uris: ['https://example.com/*/cb'], resources: [ROYALE] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, static_clients: [{ client_id: MUSE_CLIENT_ID, name: 'M', actor: 'muse', redirect_uris: [MUSE_CALLBACK], resources: [A1] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, resources: [{ uri: ROYALE, name: 'Royale', scopes: ['royale:read'], allowedActors: ['muse'] }] }));
  assert.throws(() => loadIssuerSettings({ ...base, resources: [{ uri: ROYALE, name: 'Royale', scopes: ['royale:read'], introspection: { clientId: 'x', secret_hash: digest('y') } }] }));
});
