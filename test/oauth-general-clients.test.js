import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { SignJWT, generateKeyPair } from 'jose';
import { mkTempDir, stopAfter } from './cleanup.mjs';
import { oauth, digest } from '../src/gateway/oauth.js';
import {
  APPROVED_CLIENT_TTL_MS,
  MAX_CLIENTS,
  MAX_PENDING,
  UNAPPROVED_CLIENT_TTL_MS,
  isConnectionId,
} from '../src/gateway/oauth-policy.js';
import { externalAuth, loadExternalSettings } from '../src/gateway/external-auth.js';
import { gateway, gatewayDispatch, handleWorkerCall, surface } from '../src/gateway/server.js';
import { configureTargets, targetService } from '../src/gateway/target.js';
import { DEFAULT_LABELS, LabelDefaults } from '../src/gateway/labels.js';
import { createIssuer } from '../src/issuer/server.js';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { ToolError } from '../src/tools.js';
import { redact } from '../src/redact.js';
import { FakeDaemon } from './fake-daemon.mjs';

configureTargets({ alpha: 6767 });

const ISSUER = 'https://issuer.example.com';
const GATEWAY_ORIGIN = 'https://a1.example.com';
const RESOURCE_A1 = 'https://a1.example.com/mcp';
const RESOURCE_OTHER = 'https://other.example.com/mcp';
const CHATGPT = 'https://chatgpt.com/connector_platform_oauth_redirect';
const CLAUDE = 'https://claude.ai/api/mcp/auth_callback';
const PROJECT = 'prj_alpha00001';

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), 'paseo-oauth-gen-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function startBuiltIn(t, { clock = { t: Date.parse('2026-12-26T10:00:00Z') }, dispatch, registerRateLimit = false, tokensFile } = {}) {
  const dir = temp(t);
  const file = tokensFile ?? join(dir, 'tokens.json');
  const calls = [];
  const server = gateway(
    oauth(GATEWAY_ORIGIN, digest('fixture-pass'), file, {
      now: () => clock.t,
      targets: () => ['alpha'],
      registerRateLimit,
    }),
    dispatch ?? (async (m) => {
      calls.push(m);
      return { actor: m.actor, connectionId: m.connectionId ?? null, method: m.method };
    })
  );
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  t.after(() => server.close());
  const base = 'http://127.0.0.1:' + server.address().port;
  const call = (path, opts = {}) => fetch(base + path, { redirect: 'manual', ...opts });
  const form = (path, p, headers) => call(path, { method: 'POST', headers, body: new URLSearchParams(p) });
  const mcp = (token, method, params = {}) =>
    call('/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(token ? { authorization: 'Bearer ' + token } : {}),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  async function approveFlow({ client_id, redirect_uri, scope, nonce, password = 'fixture-pass', connection_name, connection_color, decision }) {
    const code_verifier = 'v'.repeat(44);
    const q = {
      response_type: 'code',
      client_id,
      redirect_uri,
      code_challenge: digest(code_verifier),
      code_challenge_method: 'S256',
      state: 'st-gen',
    };
    if (scope) q.scope = scope;
    if (nonce !== undefined) q.nonce = nonce;
    const page = await call('/authorize?' + new URLSearchParams(q));
    if (page.status !== 200) return { page };
    const html = await page.text();
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const ticket = cookie.split('=')[1];
    const bodyParams = { ticket, password };
    if (connection_name !== undefined) bodyParams.connection_name = connection_name;
    if (connection_color !== undefined) bodyParams.connection_color = connection_color;
    if (decision !== undefined) bodyParams.decision = decision;
    const approve = await form('/approve', bodyParams, { origin: GATEWAY_ORIGIN, cookie });
    if (approve.status !== 303) return { page, html, approve };
    const loc = new URL(approve.headers.get('location'));
    const code = loc.searchParams.get('code');
    if (!code) return { page, html, approve, loc };
    const tokRes = await form('/token', {
      grant_type: 'authorization_code',
      code,
      client_id,
      redirect_uri,
      code_verifier,
    });
    return { page, html, approve, loc, tokRes, tokens: tokRes.status === 200 ? await tokRes.json() : null };
  }
  return { dir, file, base, call, form, mcp, approveFlow, calls, clock };
}

async function startSplit(t, { clock = { t: Date.parse('2026-12-26T10:00:00Z') }, dispatch, issuerDir, rateLimit = false, registerRateLimit } = {}) {
  const dir = temp(t);
  const stateDir = issuerDir ?? join(dir, 'issuer');
  const issuer = await createIssuer(
    {
      issuer: ISSUER,
      access_token_ttl_seconds: 900,
      resources: [
        { uri: RESOURCE_A1, name: 'Paseo A1', scopes: ['a1:read', 'a1:write'] },
        { uri: RESOURCE_OTHER, name: 'Other', scopes: ['other:use'] },
      ],
    },
    {
      dir: stateDir,
      ownerHash: digest('fixture-pass'),
      now: () => clock.t,
      rateLimit,
      ...(registerRateLimit !== undefined ? { registerRateLimit } : {}),
    }
  );
  const issuerServer = issuer.app.listen(0, '127.0.0.1');
  await new Promise((r) => issuerServer.once('listening', r));
  t.after(() => issuerServer.close());
  const issuerBase = 'http://127.0.0.1:' + issuerServer.address().port;
  const fetchImpl = (url, init) => fetch(issuerBase + String(url).slice(ISSUER.length), init);
  const ext = externalAuth(
    loadExternalSettings({
      mode: 'external',
      issuer: ISSUER,
      resources: [RESOURCE_A1],
      metadata_origin: GATEWAY_ORIGIN,
    }),
    { cacheDir: dir, fetchImpl, now: () => clock.t }
  );
  await ext.refresh();
  const calls = [];
  const gw = gateway(
    ext.handler,
    dispatch ?? (async (m) => {
      calls.push(m);
      return { actor: m.actor, connectionId: m.connectionId ?? null, method: m.method };
    })
  );
  await new Promise((r) => gw.listen(0, '127.0.0.1', r));
  t.after(() => gw.close());
  const gwBase = 'http://127.0.0.1:' + gw.address().port;
  const ic = (path, opts = {}) => fetch(issuerBase + path, { redirect: 'manual', ...opts });
  const form = (path, p, headers) => ic(path, { method: 'POST', headers, body: new URLSearchParams(p) });
  const mcp = (token, method, params = {}) =>
    fetch(gwBase + '/mcp', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        ...(token ? { authorization: 'Bearer ' + token } : {}),
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
  async function approveFlow({ client_id, redirect_uri, scope, resource = RESOURCE_A1, nonce, password = 'fixture-pass', connection_name, connection_color, decision }) {
    const code_verifier = 'v'.repeat(44);
    const q = {
      response_type: 'code',
      client_id,
      redirect_uri,
      code_challenge: digest(code_verifier),
      code_challenge_method: 'S256',
      state: 'st-split',
      resource,
    };
    if (scope) q.scope = scope;
    if (nonce !== undefined) q.nonce = nonce;
    const page = await ic('/authorize?' + new URLSearchParams(q));
    if (page.status !== 200) return { page };
    const html = await page.text();
    const cookie = page.headers.get('set-cookie').split(';')[0];
    const ticket = cookie.split('=')[1];
    const bodyParams = { ticket, password };
    if (connection_name !== undefined) bodyParams.connection_name = connection_name;
    if (connection_color !== undefined) bodyParams.connection_color = connection_color;
    if (decision !== undefined) bodyParams.decision = decision;
    const approve = await form('/approve', bodyParams, { origin: ISSUER, cookie });
    if (approve.status !== 303) return { page, html, approve };
    const loc = new URL(approve.headers.get('location'));
    const code = loc.searchParams.get('code');
    if (!code) return { page, html, approve, loc };
    const tokRes = await form('/token', {
      grant_type: 'authorization_code',
      code,
      client_id,
      redirect_uri,
      code_verifier,
      resource,
    });
    return { page, html, approve, loc, tokRes, tokens: tokRes.status === 200 ? await tokRes.json() : null };
  }
  return { dir, stateDir, issuer, ic, form, mcp, approveFlow, ext, calls, clock };
}

test('redirect URI policy: exact HTTPS and RFC 8252 loopback<port> accepted; wildcards, custom schemes, non-loopback HTTP, and port-hopping rejected without open redirect', async (t) => {
  const gw = await startBuiltIn(t);
  const sp = await startSplit(t);

  const invalidUris = [
    'http://client.example/cb',
    'http://192.168.1.5:8080/cb',
    'http://10.0.0.1:8080/cb',
    'http://localhost/cb',
    'http://127.0.0.1/cb',
    'http://[::1]/cb',
    'http://[::1]:54321/callback',
    'https://[::1]/callback',
    'https://[2001:db8::1]/callback',
    'cursor://oauth/callback',
    'vscode://paseo/cb',
    'myapp:/cb',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'data:text/html,hi',
    'https://*.example.com/cb',
    'https://example.com/cb/*',
    'https://user:pass@example.com/cb',
    'https://example.com/cb#frag',
    'https://example.com/a/../cb',
    'https://chatgpt.com./connector_platform_oauth_redirect',
    'https://example.com/cb\\evil',
    'https://0.0.0.0/cb',
    'https://example.com/' + 'a'.repeat(2100),
  ];

  for (const bad of invalidUris) {
    const r1 = await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [bad] }) });
    assert.equal(r1.status, 400, 'built-in must reject ' + bad);
    const r2 = await sp.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [bad] }),
    });
    assert.equal(r2.status, 400, 'issuer must reject ' + bad);
  }

  // Mixing a recognized provider callback with an arbitrary URI is rejected.
  const mixedPayload = JSON.stringify({ redirect_uris: [CHATGPT, 'https://attacker.example/cb'] });
  assert.equal((await gw.call('/register', { method: 'POST', body: mixedPayload })).status, 400);
  assert.equal(
    (await sp.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: mixedPayload })).status,
    400
  );

  // Confidential auth method and unsupported grant/response types are rejected.
  for (const badMeta of [
    { redirect_uris: ['https://app.example/cb'], token_endpoint_auth_method: 'client_secret_post' },
    { redirect_uris: ['https://app.example/cb'], grant_types: ['client_credentials'] },
    { redirect_uris: ['https://app.example/cb'], response_types: ['token'] },
    { redirect_uris: Array.from({ length: 9 }, (_, i) => `https://app.example/cb/${i}`) },
  ]) {
    assert.equal((await gw.call('/register', { method: 'POST', body: JSON.stringify(badMeta) })).status, 400);
    assert.equal(
      (await sp.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(badMeta) })).status,
      400
    );
  }

  // Valid IPv4/localhost loopback with explicit port registers, and exact port match is enforced (NO port-hopping, NO 302 open redirect!).
  for (const loopback of ['http://127.0.0.1:54321/callback', 'http://localhost:6274/oauth/cb']) {
    const regGw = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [loopback] }) })).json();
    const regSp = await (
      await sp.ic('/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [loopback] }),
      })
    ).json();
    assert.ok(regGw.client_id && regSp.client_id);

    const wrongPort = loopback.replace(/:\d+/, ':59999');
    const authGw = await gw.approveFlow({ client_id: regGw.client_id, redirect_uri: wrongPort });
    assert.equal(authGw.page.status, 400, 'built-in must reject loopback port mismatch directly');
    assert.equal(authGw.page.headers.get('location'), null);

    // Duplicate redirect_uri query parameter (HTTP Parameter Pollution) is rejected directly.
    const hppParams = new URLSearchParams({
      response_type: 'code',
      client_id: regGw.client_id,
      redirect_uri: loopback,
      code_challenge: digest('v'.repeat(44)),
      code_challenge_method: 'S256',
      state: 'st-hpp',
    });
    hppParams.append('redirect_uri', 'https://evil.example/cb');
    const hppGw = await gw.call('/authorize?' + hppParams);
    assert.equal(hppGw.status, 400);
    assert.equal(hppGw.headers.get('location'), null);
    const hppSpParams = new URLSearchParams(hppParams);
    hppSpParams.set('client_id', regSp.client_id);
    hppSpParams.set('resource', RESOURCE_A1);
    const hppSp = await sp.ic('/authorize?' + hppSpParams);
    assert.equal(hppSp.status, 400);
    assert.equal(hppSp.headers.get('location'), null);

    const authSp = await sp.approveFlow({ client_id: regSp.client_id, redirect_uri: wrongPort });
    assert.equal(authSp.page.status, 400, 'split issuer must reject loopback port mismatch directly (no 302 redirect)');
    assert.equal(authSp.page.headers.get('location'), null);

    // Exact registered loopback URI succeeds after explicit owner consent.
    const okGw = await gw.approveFlow({ client_id: regGw.client_id, redirect_uri: loopback });
    assert.equal(okGw.tokRes.status, 200);
    const okSp = await sp.approveFlow({ client_id: regSp.client_id, redirect_uri: loopback });
    assert.equal(okSp.tokRes.status, 200);
  }
});

test('no metadata URL SSRF, no remote logo rendering, and XSS-safe consent page', async (t) => {
  const trapHits = [];
  const trap = http.createServer((req, res) => {
    trapHits.push(req.url);
    res.writeHead(200).end('trap');
  });
  await new Promise((r) => trap.listen(0, '127.0.0.1', r));
  t.after(() => trap.close());
  const trapBase = 'http://127.0.0.1:' + trap.address().port;

  const gw = await startBuiltIn(t);
  const sp = await startSplit(t);

  const maliciousMeta = {
    redirect_uris: ['https://custom-client.example/oauth/cb?mode=mcp'],
    client_name: 'OpenAI <script>alert(1)</script>',
    logo_uri: trapBase + '/logo.png',
    client_uri: trapBase + '/home',
    jwks_uri: trapBase + '/jwks.json',
    tos_uri: 'http://169.254.169.254/latest/meta-data/',
    policy_uri: trapBase + '/policy',
  };

  for (const [label, regFn, flowFn] of [
    [
      'built-in',
      () => gw.call('/register', { method: 'POST', body: JSON.stringify(maliciousMeta) }),
      (client_id) => gw.approveFlow({ client_id, redirect_uri: maliciousMeta.redirect_uris[0] }),
    ],
    [
      'split-issuer',
      () => sp.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(maliciousMeta) }),
      (client_id) => sp.approveFlow({ client_id, redirect_uri: maliciousMeta.redirect_uris[0] }),
    ],
  ]) {
    const regRes = await regFn();
    assert.equal(regRes.status, 201, label);
    const reg = await regRes.json();
    for (const stripped of ['logo_uri', 'client_uri', 'jwks_uri', 'tos_uri', 'policy_uri', 'client_secret']) {
      assert.equal(Object.hasOwn(reg, stripped), false, `${label} must not store or echo ${stripped}`);
    }
    const flow = await flowFn(reg.client_id);
    assert.equal(flow.page.status, 200);
    assert.match(flow.page.headers.get('content-security-policy'), /^default-src 'none'; form-action 'self' https:\/\/custom-client\.example;/);
    assert.ok(!flow.html.includes('<script>'), `${label} must escape client_name`);
    assert.ok(!flow.html.includes('<img'), `${label} must not render remote logos`);
    assert.ok(!flow.html.includes(trapBase), `${label} must not embed remote metadata URLs`);
    assert.match(flow.html, /External MCP client \(unverified\)/);
    assert.match(flow.html, /Client-claimed name \(unverified\)/);
    assert.match(flow.html, /https:\/\/custom-client\.example\/oauth\/cb\?mode=mcp/);
    assert.match(flow.html, /webhook event callbacks are not enabled/i);
    // Query parameter on registered redirect_uri is preserved on redirect.
    assert.equal(flow.loc.searchParams.get('mode'), 'mcp');
    assert.ok(flow.loc.searchParams.get('code'));
  }

  assert.deepEqual(trapHits, [], 'server must never fetch any DCR metadata URL');
  assert.equal(
    (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://ok.example/cb'], logo_uri: 'javascript:alert(1)' }) })).status,
    400
  );
});

test('spoofed name, spoofed callback, or owner label "A1 · OpenAI" NEVER grants OpenAI event routes or dots-only tools', async (t) => {
  const gw = await startBuiltIn(t);
  const sp = await startSplit(t);

  for (const spoofedUri of [
    'https://chatgpt.com.evil.example/connector_platform_oauth_redirect',
    CHATGPT + '.evil',
    'http://127.0.0.1:44444/connector_platform_oauth_redirect',
  ]) {
    const regGw = await (
      await gw.call('/register', {
        method: 'POST',
        body: JSON.stringify({ redirect_uris: [spoofedUri], client_name: 'OpenAI' }),
      })
    ).json();
    const flowGw = await gw.approveFlow({
      client_id: regGw.client_id,
      redirect_uri: spoofedUri,
      connection_name: 'A1 · OpenAI',
      connection_color: 'emerald',
    });
    assert.equal(flowGw.tokRes.status, 200);

    const regSp = await (
      await sp.ic('/register', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ redirect_uris: [spoofedUri], client_name: 'dots' }),
      })
    ).json();
    const flowSp = await sp.approveFlow({
      client_id: regSp.client_id,
      redirect_uri: spoofedUri,
      connection_name: 'A1 · OpenAI',
      connection_color: 'emerald',
    });
    assert.equal(flowSp.tokRes.status, 200);
    const jwtClaims = JSON.parse(Buffer.from(flowSp.tokens.access_token.split('.')[1], 'base64url'));
    assert.equal(jwtClaims.actor, 'client');
    assert.ok(isConnectionId(jwtClaims.connection_id));

    for (const [label, mcp, token] of [
      ['built-in', gw.mcp, flowGw.tokens.access_token],
      ['split', sp.mcp, flowSp.tokens.access_token],
    ]) {
      const tools = (await (await mcp(token, 'tools/list')).json()).result.tools;
      const names = tools.map((x) => x.name);
      assert.ok(names.includes('list_projects'), `${label}: allowed MCP read tool available`);
      assert.ok(names.includes('create_task'), `${label}: allowed MCP write tool available`);
      assert.ok(!names.includes('watch_thread'), `${label}: watch_thread blocked`);
      assert.ok(!names.includes('unwatch_thread'), `${label}: unwatch_thread blocked`);
      assert.equal(tools.find((x) => x.name === 'create_task').inputSchema.properties.thread_watch, undefined);

      const events = (await (await mcp(token, 'events/list')).json()).result.events;
      assert.deepEqual(events, [], `${label}: generic client sees zero events`);

      const sub = await (
        await mcp(token, 'events/subscribe', {
          name: 'paseo.turn_finished.alpha',
          delivery: { url: 'https://connectors.api.openai.com/hook', secret: 'whsec_test' },
        })
      ).json();
      assert.ok(sub.error, `${label}: events/subscribe must be rejected`);

      const watchCall = await (
        await mcp(token, 'tools/call', {
          name: 'watch_thread',
          arguments: { target: 'alpha', agent_id: 'agent-aaaa-000000001', filter: 'every_turn' },
        })
      ).json();
      assert.ok(watchCall.error || watchCall.result?.isError, `${label}: direct watch_thread call rejected`);

      const readRes = await (
        await mcp(token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })
      ).json();
      assert.equal(readRes.result.structuredContent.actor, 'client');
      assert.ok(isConnectionId(readRes.result.structuredContent.connectionId));
    }
  }
});

test('one registration vs multiple authorizations: distinct durable connection_ids, scope preservation, explicit deny, and isolated revocation', async (t) => {
  const gw = await startBuiltIn(t);
  const sp = await startSplit(t);
  const uri = 'https://multi-auth.example/oauth/cb';

  // Built-in gateway: one registration, two approved connections + one denied attempt
  const gwClient = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [uri], client_name: 'My IDE' }) })).json();
  const deniedGw = await gw.approveFlow({ client_id: gwClient.client_id, redirect_uri: uri, decision: 'deny' });
  assert.equal(deniedGw.approve.status, 303);
  assert.equal(deniedGw.loc.searchParams.get('error'), 'access_denied');
  assert.equal(deniedGw.loc.searchParams.get('code'), null);

  const gwAuth1 = await gw.approveFlow({ client_id: gwClient.client_id, redirect_uri: uri, scope: 'a1:read a1:write', connection_name: 'Work IDE', connection_color: 'sky' });
  const gwAuth2 = await gw.approveFlow({ client_id: gwClient.client_id, redirect_uri: uri, scope: 'a1:read', connection_name: 'Read IDE', connection_color: 'teal' });
  const gwId1 = (await (await gw.mcp(gwAuth1.tokens.access_token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json()).result.structuredContent.connectionId;
  const gwId2 = (await (await gw.mcp(gwAuth2.tokens.access_token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json()).result.structuredContent.connectionId;
  assert.ok(isConnectionId(gwId1) && isConnectionId(gwId2) && gwId1 !== gwId2);

  // Scope enforcement on built-in gateway: Auth 2 (a1:read) cannot see write tools or escalate on refresh.
  const gw2Tools = (await (await gw.mcp(gwAuth2.tokens.access_token, 'tools/list')).json()).result.tools.map((x) => x.name);
  assert.ok(gw2Tools.includes('list_projects') && !gw2Tools.includes('create_task'));
  assert.equal(
    (await gw.form('/token', { grant_type: 'refresh_token', client_id: gwClient.client_id, refresh_token: gwAuth2.tokens.refresh_token, scope: 'a1:write' })).status,
    400
  );
  // Refresh preserves connectionId.
  const gwRef1 = await (await gw.form('/token', { grant_type: 'refresh_token', client_id: gwClient.client_id, refresh_token: gwAuth1.tokens.refresh_token })).json();
  const gwId1After = (await (await gw.mcp(gwRef1.access_token, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json()).result.structuredContent.connectionId;
  assert.equal(gwId1After, gwId1);

  // Cross-client revocation attempt cannot revoke another client's token.
  const otherClient = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://other-ide.example/cb'] }) })).json();
  assert.equal((await gw.form('/revoke', { client_id: otherClient.client_id, token: gwRef1.refresh_token })).status, 200);
  assert.equal((await gw.mcp(gwRef1.access_token, 'tools/list')).status, 200);

  // Revoking Auth 1 invalidates Auth 1's access + refresh tokens while Auth 2 remains intact.
  assert.equal((await gw.form('/revoke', { client_id: gwClient.client_id, token: gwRef1.refresh_token })).status, 200);
  assert.equal((await gw.mcp(gwRef1.access_token, 'tools/list')).status, 401);
  assert.equal((await gw.form('/token', { grant_type: 'refresh_token', client_id: gwClient.client_id, refresh_token: gwRef1.refresh_token })).status, 400);
  assert.equal((await gw.mcp(gwAuth2.tokens.access_token, 'tools/list')).status, 200);
  assert.equal((await gw.form('/token', { grant_type: 'refresh_token', client_id: gwClient.client_id, refresh_token: gwAuth2.tokens.refresh_token })).status, 200);

  // Split issuer: same registration, two approved connections + deny + isolated revocation
  const spClient = await (
    await sp.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [uri], client_name: 'My IDE' }) })
  ).json();
  const deniedSp = await sp.approveFlow({ client_id: spClient.client_id, redirect_uri: uri, decision: 'deny' });
  assert.equal(deniedSp.approve.status, 303);
  assert.equal(deniedSp.loc.searchParams.get('error'), 'access_denied');

  const spAuth1 = await sp.approveFlow({ client_id: spClient.client_id, redirect_uri: uri, scope: 'a1:read a1:write', connection_name: 'Split One', connection_color: 'indigo' });
  const spAuth2 = await sp.approveFlow({ client_id: spClient.client_id, redirect_uri: uri, scope: 'a1:read', connection_name: 'Split Two', connection_color: 'pink' });
  const c1 = JSON.parse(Buffer.from(spAuth1.tokens.access_token.split('.')[1], 'base64url'));
  const c2 = JSON.parse(Buffer.from(spAuth2.tokens.access_token.split('.')[1], 'base64url'));
  assert.ok(isConnectionId(c1.connection_id) && isConnectionId(c2.connection_id) && c1.connection_id !== c2.connection_id);
  assert.equal(c1.connection_name, 'Split One');
  assert.equal(c1.connection_color, 'indigo');
  assert.equal(c2.connection_name, 'Split Two');
  assert.equal(c2.connection_color, 'pink');

  // Refresh preserves connection_id and owner display metadata.
  const spRef1 = await (await sp.form('/token', { grant_type: 'refresh_token', client_id: spClient.client_id, refresh_token: spAuth1.tokens.refresh_token })).json();
  const c1After = JSON.parse(Buffer.from(spRef1.access_token.split('.')[1], 'base64url'));
  assert.equal(c1After.connection_id, c1.connection_id);
  assert.equal(c1After.connection_name, 'Split One');
  assert.equal(c1After.connection_color, 'indigo');

  // Revoking Auth 1's refresh token clears Auth 1 (including grace-window predecessor) without affecting Auth 2.
  assert.equal((await sp.form('/revoke', { client_id: spClient.client_id, token: spRef1.refresh_token })).status, 200);
  assert.equal((await sp.form('/token', { grant_type: 'refresh_token', client_id: spClient.client_id, refresh_token: spRef1.refresh_token })).status, 400);
  assert.equal((await sp.form('/token', { grant_type: 'refresh_token', client_id: spClient.client_id, refresh_token: spAuth1.tokens.refresh_token })).status, 400);
  assert.equal((await sp.form('/token', { grant_type: 'refresh_token', client_id: spClient.client_id, refresh_token: spAuth2.tokens.refresh_token })).status, 200);
});

test('per-connection isolation end-to-end: separate delivery ledgers, idempotency, and workspace label defaults without altering legacy actor labels', async (t) => {
  const dir = temp(t);
  const fake = await new FakeDaemon().start();
  fake.serverId = 'srv-alpha';
  fake.handleCreates = true;
  fake.features.connectedHosts = true;
  fake.features.creationLifecycle = true;
  fake.features.entityMetadata = true;
  fake.features.workspaceLabels = true;
  fake.projects = [{ projectId: PROJECT, projectDisplayName: 'Project', projectRootPath: '/repo/alpha', projectKind: 'git' }];
  fake.availableProviders = [{ provider: 'claude', available: true }];
  fake.providerModels = { claude: [{ provider: 'claude', id: 'claude-opus-4', label: 'Opus 4' }] };
  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '3000' }));
  t.after(async () => {
    await daemon.close();
    await fake.stop();
  });

  // Pre-seed legacy claude actor default so we can verify safe read-only migration.
  const legacyClaude = new LabelDefaults(join(dir, 'claude', 'workspace-label-default.json'), DEFAULT_LABELS.claude);
  legacyClaude.set({ name: 'Legacy Claude', color: 'amber', request_id: 'legacy_seed_1', expected_revision: legacyClaude.get().revision });

  const services = new Map();
  const getService = (actor, connectionId) => {
    const key = actor === 'client' ? `client:${connectionId}` : actor;
    if (!services.has(key)) {
      const svc = targetService({ name: 'alpha', server: 'srv-alpha', dir, actor, connectionId }, daemon);
      t.after(() => svc.close());
      services.set(key, svc);
    }
    return services.get(key);
  };
  const dispatch = gatewayDispatch({
    stateDir: dir,
    local: (m) => getService(m.actor, m.connectionId).run(m.method, m.args, m.labelContext),
  });

  const connA = { actor: 'client', connectionId: 'conn_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', connectionName: 'Cursor Work', connectionColor: 'sky' };
  const connB = { actor: 'client', connectionId: 'conn_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', connectionName: 'Cursor Home', connectionColor: 'violet' };
  const claudeNew = { actor: 'claude', connectionId: 'conn_cccccccccccccccccccccccccccccccc' };

  const callAs = (caller, name, args) =>
    surface(caller, dispatch).tools.find((x) => x.name === name).handler(args).then((r) => r.structuredContent);

  // Two generic connections share the same request_id without colliding and get their own labels.
  const createA = await callAs(connA, 'create_task', { target: 'alpha', project_id: PROJECT, model: 'claude/claude-opus-4', request_id: 'same_req_001', text: 'task A' });
  const createB = await callAs(connB, 'create_task', { target: 'alpha', project_id: PROJECT, model: 'claude/claude-opus-4', request_id: 'same_req_001', text: 'task B' });
  assert.notEqual(createA.agent_id, createB.agent_id);
  assert.deepEqual(createA.workspace_label, { state: 'applied', name: 'Cursor Work', color: 'sky' });
  assert.deepEqual(createB.workspace_label, { state: 'applied', name: 'Cursor Home', color: 'violet' });

  // Delivery lookups are isolated per connection.
  assert.equal((await callAs(connA, 'get_delivery', { target: 'alpha', request_id: 'same_req_001' })).agent_id, createA.agent_id);
  assert.equal((await callAs(connB, 'get_delivery', { target: 'alpha', request_id: 'same_req_001' })).agent_id, createB.agent_id);

  // Updating connA's default label does not affect connB or legacy actor defaults.
  const defA = await callAs(connA, 'get_workspace_label_default', {});
  assert.equal(defA.scope, 'connection_gateway');
  assert.equal(defA.connection_id, connA.connectionId);
  await callAs(connA, 'set_workspace_label_default', { name: 'Renamed A', color: 'teal', request_id: 'set_a_0001', expected_revision: defA.revision });
  assert.equal((await callAs(connB, 'get_workspace_label_default', {})).value.name, 'Cursor Home');

  // New Claude authorization without custom name inherits legacy actor default read-only; updating it does NOT silently mutate legacy file.
  const claudeDef = await callAs(claudeNew, 'get_workspace_label_default', {});
  assert.deepEqual(claudeDef.value, { name: 'Legacy Claude', color: 'amber' });
  assert.equal(claudeDef.scope, 'connection_gateway');
  await callAs(claudeNew, 'set_workspace_label_default', { name: 'Claude Conn Only', color: 'pink', request_id: 'set_c_0001', expected_revision: claudeDef.revision });
  assert.deepEqual(legacyClaude.get().value, { name: 'Legacy Claude', color: 'amber' });

  // Corrupt legacy actor default fails closed for a new Claude connection that relies on legacy fallback.
  writeFileSync(join(dir, 'claude', 'workspace-label-default.json'), '{');
  const claudeFallback = { actor: 'claude', connectionId: 'conn_dddddddddddddddddddddddddddddddd' };
  assert.equal((await callAs(claudeFallback, 'get_workspace_label_default', {})).error.code, 'state_unavailable');
});

test('legacy compatibility & fail-closed migration: pre-upgrade tokens, clients, refresh, and corrupt stores', async (t) => {
  // 1. Built-in gateway: legacy v0.6.0 tokens.json with no connection_id or scopes still works & refreshes cleanly.
  const dir = temp(t);
  const tokensFile = join(dir, 'tokens.json');
  const legacyAccess = 'A'.repeat(43);
  const legacyRefresh = 'R'.repeat(43);
  const legacyClientId = digest(CHATGPT);
  const clock = { t: Date.parse('2026-12-26T10:00:00Z') };
  writeFileSync(
    tokensFile,
    JSON.stringify({
      [digest(legacyAccess)]: { actor: 'dots', client_id: legacyClientId, kind: 'access', until: clock.t + 3600_000 },
      [digest(legacyRefresh)]: { actor: 'dots', client_id: legacyClientId, kind: 'refresh', until: clock.t + 86_400_000 },
    }),
    { mode: 0o600 }
  );
  const gw = await startBuiltIn(t, { clock, tokensFile });
  const listRes = await (await gw.mcp(legacyAccess, 'tools/list')).json();
  assert.ok(listRes.result.tools.some((x) => x.name === 'watch_thread'));
  const callRes = await (await gw.mcp(legacyAccess, 'tools/call', { name: 'get_usage_pools', arguments: { target: 'alpha' } })).json();
  assert.equal(callRes.result.structuredContent.actor, 'dots');
  assert.equal(callRes.result.structuredContent.connectionId, null);

  // Legacy refresh works without connection_id.
  const refRes = await gw.form('/token', { grant_type: 'refresh_token', client_id: legacyClientId, refresh_token: legacyRefresh });
  assert.equal(refRes.status, 200);
  // Pre-registered legacy ChatGPT connector can still /authorize without re-registering.
  const legacyAuth = await gw.approveFlow({ client_id: legacyClientId, redirect_uri: CHATGPT });
  assert.equal(legacyAuth.tokRes.status, 200);

  // Corrupt tokens.json fails closed.
  const corruptTokens = join(dir, 'corrupt.json');
  writeFileSync(corruptTokens, '[]');
  assert.throws(() => oauth(GATEWAY_ORIGIN, digest('fixture-pass'), corruptTokens));

  // 2. Split issuer: legacy clients.json (no expires_at) & legacy refresh.json (no connection_id) continue working.
  const spDir = join(dir, 'legacy-issuer');
  mkdirSync(spDir, { recursive: true, mode: 0o700 });
  const legacyClaudeId = digest(CLAUDE);
  const legacySpRefresh = 'S'.repeat(43);
  writeFileSync(
    join(spDir, 'clients.json'),
    JSON.stringify({
      [legacyClaudeId]: {
        redirect_uris: [CLAUDE],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        client_id: legacyClaudeId,
      },
    }),
    { mode: 0o600 }
  );
  writeFileSync(
    join(spDir, 'refresh.json'),
    JSON.stringify({
      [digest(legacySpRefresh)]: {
        actor: 'claude',
        client_id: legacyClaudeId,
        resource: RESOURCE_A1,
        scopes: ['a1:read', 'a1:write'],
        until: clock.t + 86_400_000,
      },
    }),
    { mode: 0o600 }
  );
  const sp = await startSplit(t, { clock, issuerDir: spDir });
  const spRef = await sp.form('/token', { grant_type: 'refresh_token', client_id: legacyClaudeId, refresh_token: legacySpRefresh });
  assert.equal(spRef.status, 200);
  const spRefTokens = await spRef.json();
  const spClaims = JSON.parse(Buffer.from(spRefTokens.access_token.split('.')[1], 'base64url'));
  assert.equal(spClaims.actor, 'claude');
  assert.equal(spClaims.connection_id, undefined);
  assert.equal((await sp.mcp(spRefTokens.access_token, 'tools/list')).status, 200);

  // External auth rejects forged generic client JWTs missing or with malformed connection_id, or invalid label claims.
  const { privateKey } = await generateKeyPair('ES256');
  const validNow = Math.floor(clock.t / 1000);
  for (const badClaims of [
    { scope: 'a1:read', client_id: 'cli_x', actor: 'client' },
    { scope: 'a1:read', client_id: 'cli_x', actor: 'client', connection_id: '../dots' },
    { scope: 'a1:read', client_id: 'cli_x', actor: 'client', connection_id: 'conn_11111111111111111111111111111111', connection_color: 'neon' },
  ]) {
    const forged = await new SignJWT(badClaims)
      .setProtectedHeader({ alg: 'ES256', typ: 'at+jwt', kid: sp.issuer.jwk.kid })
      .setIssuer(ISSUER)
      .setSubject('owner')
      .setAudience(RESOURCE_A1)
      .setJti('j1')
      .setIssuedAt(validNow)
      .setExpirationTime(validNow + 600)
      .sign(privateKey);
    assert.equal((await sp.mcp(forged, 'tools/list')).status, 401);
  }

  // Corrupt issuer clients.json fails closed.
  const corruptIssuerDir = join(dir, 'corrupt-issuer');
  mkdirSync(corruptIssuerDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(corruptIssuerDir, 'clients.json'), '{');
  await assert.rejects(
    createIssuer({ issuer: ISSUER, resources: [{ uri: RESOURCE_A1, scopes: ['a1:read'] }] }, { dir: corruptIssuerDir, ownerHash: digest('fixture-pass') })
  );
});

test('mTLS worker compatibility: upgraded worker isolates generic client connections; old worker fails closed for generic clients while preserving legacy actors', async (t) => {
  const dir = temp(t);
  configureTargets({ alpha: 6767 }, ['beta']);
  t.after(() => configureTargets({ alpha: 6767 }));

  const received = [];
  const upgradedLocal = async (msg) => {
    received.push(msg);
    return { ok: true, actor: msg.actor, connectionId: msg.connectionId ?? null, label: msg.labelContext ?? null };
  };
  const upgradedWorker = (msg) => handleWorkerCall(msg, 'beta', upgradedLocal);

  const dispatchUpgraded = gatewayDispatch({ stateDir: dir, local: upgradedLocal, worker: upgradedWorker, workerTarget: 'beta' });
  const connId = 'conn_1234567890abcdef1234567890abcdef';
  const res = await dispatchUpgraded({ actor: 'client', connectionId: connId, connectionName: 'Remote IDE', connectionColor: 'blue', target: 'beta', method: 'list_projects', args: {} });
  assert.equal(res.actor, 'client');
  assert.equal(res.connectionId, connId);

  // Worker rejects mismatched connectionId in labelContext or dots-only methods for generic client.
  await assert.rejects(
    handleWorkerCall(
      {
        actor: 'client',
        connectionId: connId,
        target: 'beta',
        method: 'create_task',
        args: { project_id: PROJECT, model: 'claude/test', request_id: 'wk_req_001', text: 'hi' },
        labelContext: { version: 1, actor: 'client', connectionId: 'conn_ffffffffffffffffffffffffffffffff', state: 'ready', value: { name: 'X', color: 'blue' } },
      },
      'beta',
      upgradedLocal
    )
  );
  await assert.rejects(
    handleWorkerCall(
      { actor: 'client', connectionId: connId, target: 'beta', method: 'watch_thread', args: { agent_id: 'agent-aaaa-000000001', filter: 'every_turn' } },
      'beta',
      upgradedLocal
    )
  );

  // Old v0.6.0 worker rejects unknown actor 'client' with HTTP 400 -> gateway fails closed with unsupported, while claude still works.
  const oldWorker = async (msg) => {
    if (msg.actor !== 'dots' && msg.actor !== 'claude') {
      throw Object.assign(new ToolError('unavailable', 'Worker unavailable'), { workerStatus: 400 });
    }
    assert.equal(msg.connectionId, undefined, 'legacy actor payload to old worker must not carry connectionId');
    return { projects: [], providers: [] };
  };
  const dispatchOld = gatewayDispatch({ stateDir: dir, local: upgradedLocal, worker: oldWorker, workerTarget: 'beta' });
  await assert.rejects(
    dispatchOld({ actor: 'client', connectionId: connId, target: 'beta', method: 'list_projects', args: {} }),
    (e) => e instanceof ToolError && e.code === 'unsupported'
  );
  const legacyOk = await dispatchOld({ actor: 'claude', connectionId: connId, target: 'beta', method: 'list_projects', args: {} });
  assert.deepEqual(legacyOk, { projects: [], providers: [] });
});

test('bounded registration, expiry, nonce validation, and credential redaction', async (t) => {
  const clock = { t: Date.parse('2026-12-26T10:00:00Z') };
  const gw = await startBuiltIn(t, { clock });

  // Unapproved registration expires after 24h; approved registration persists past 24h.
  const unapproved = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://ephemeral.example/cb'] }) })).json();
  const approved = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://durable.example/cb'] }) })).json();
  assert.equal((await gw.approveFlow({ client_id: approved.client_id, redirect_uri: 'https://durable.example/cb', nonce: 'n-ok-123' })).tokRes.status, 200);
  // Invalid nonce with control character is rejected.
  assert.equal((await gw.approveFlow({ client_id: approved.client_id, redirect_uri: 'https://durable.example/cb', nonce: 'bad\nnonce' })).page.status, 400);

  clock.t += UNAPPROVED_CLIENT_TTL_MS + 1000;
  assert.equal((await gw.approveFlow({ client_id: unapproved.client_id, redirect_uri: 'https://ephemeral.example/cb' })).page.status, 400);
  assert.equal((await gw.approveFlow({ client_id: approved.client_id, redirect_uri: 'https://durable.example/cb' })).tokRes.status, 200);

  // Registration cap: MAX_CLIENTS unapproved spam evicts only oldest unapproved; approved/granted clients are never evicted and recognized callbacks are never blocked.
  const gwCap = await startBuiltIn(t, { clock: { t: Date.parse('2026-12-26T10:00:00Z') } });
  const approvedFirst = await (await gwCap.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: ['https://keep-me.example/cb'] }) })).json();
  assert.equal((await gwCap.approveFlow({ client_id: approvedFirst.client_id, redirect_uri: 'https://keep-me.example/cb' })).tokRes.status, 200);
  for (let i = 0; i < MAX_CLIENTS; i++) {
    gwCap.clock.t += 1;
    const r = await gwCap.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [`https://c${i}.example/cb`] }) });
    assert.equal(r.status, 201);
  }
  // Approved client survived 256 unapproved spam registrations, and recognized callback still registers.
  assert.equal((await gwCap.approveFlow({ client_id: approvedFirst.client_id, redirect_uri: 'https://keep-me.example/cb' })).tokRes.status, 200);
  const recGw = await gwCap.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [CHATGPT] }) });
  assert.equal(recGw.status, 201);

  // Credential redaction covers OAuth tokens, refresh_token, code_verifier, and client_secret in strictly linear time.
  const scrubbed = redact(
    'Authorization: Bearer opaqueSecret1234567890 refresh_token=secretRefreshVal123&access_token=secretAccessVal123&code_verifier=verifierSecretVal1234567890&client_secret=superSecret123'
  );
  assert.ok(!scrubbed.includes('opaqueSecret1234567890'));
  assert.ok(!scrubbed.includes('secretRefreshVal123'));
  assert.ok(!scrubbed.includes('secretAccessVal123'));
  assert.ok(!scrubbed.includes('verifierSecretVal1234567890'));
  assert.ok(!scrubbed.includes('superSecret123'));
  assert.match(scrubbed, /Authorization: Bearer \[redacted\] refresh_token=\[redacted\]/);

  // Performance regression guard (Audit #1): 1MB random [a-z0-9_-] and 200KB read_thread-like payload must stay linear (<500ms).
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789_-';
  let bigRandom = '';
  for (let i = 0; i < 1024 * 1024; i++) bigRandom += alphabet[(i * 31 + 7) % alphabet.length];
  const t0 = performance.now();
  const bigOut = redact(bigRandom);
  const elapsedRandom = performance.now() - t0;
  assert.equal(bigOut.length, bigRandom.length);
  assert.ok(elapsedRandom < 500, `1MB random redact took ${elapsedRandom.toFixed(1)}ms`);

  const readThreadPayload = ('{"role":"assistant","text":"' + 'a-'.repeat(50_000) + ' refresh_token=tokSecret999999"}').repeat(2);
  const t1 = performance.now();
  const threadOut = redact(readThreadPayload);
  const elapsedThread = performance.now() - t1;
  assert.ok(!threadOut.includes('tokSecret999999'));
  assert.ok(elapsedThread < 500, `200KB read_thread redact took ${elapsedThread.toFixed(1)}ms`);

  // Approved client stays valid well beyond unapproved TTL (sanity check on constant).
  assert.ok(APPROVED_CLIENT_TTL_MS > UNAPPROVED_CLIENT_TTL_MS);
});

test('audit #2: invalid /register spam and per-IP generic limits never block recognized callbacks; approved slots never evicted (direct & split)', async (t) => {
  const clock = { t: Date.parse('2026-12-26T10:00:00Z') };
  const gw = await startBuiltIn(t, { clock, registerRateLimit: { windowMs: 3600_000, max: 3 } });
  const sp = await startSplit(t, { clock, rateLimit: undefined, registerRateLimit: { windowMs: 3600_000, max: 3 } });

  for (const [label, regPost] of [
    [
      'direct',
      (payload, ip) =>
        gw.call('/register', {
          method: 'POST',
          headers: ip ? { 'x-forwarded-for': ip } : {},
          body: typeof payload === 'string' ? payload : JSON.stringify(payload),
        }),
    ],
    [
      'split',
      (payload, ip) =>
        sp.ic('/register', {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...(ip ? { 'x-forwarded-for': ip } : {}) },
          body: typeof payload === 'string' ? payload : JSON.stringify(payload),
        }),
    ],
  ]) {
    // 1. 65 invalid registrations from IP A do not block recognized callbacks or valid generic clients.
    for (let i = 0; i < 65; i++) {
      const bad = await regPost({ redirect_uris: ['http://evil.example/cb'] }, '198.51.100.10');
      assert.equal(bad.status, 400, `${label} invalid #${i}`);
    }
    assert.equal((await regPost({ redirect_uris: [CHATGPT] }, '198.51.100.10')).status, 201, `${label} chatgpt unaffected by invalid spam`);
    assert.equal((await regPost({ redirect_uris: [CLAUDE] }, '198.51.100.10')).status, 201, `${label} claude unaffected by invalid spam`);

    // 2. Per-IP generic limit (max=3) blocks 4th generic registration from IP A, but NOT IP B or recognized callbacks from IP A.
    for (let i = 0; i < 3; i++) {
      assert.equal((await regPost({ redirect_uris: [`https://ip-a-${i}.example/cb`] }, '198.51.100.10')).status, 201);
    }
    assert.equal((await regPost({ redirect_uris: ['https://ip-a-over.example/cb'] }, '198.51.100.10')).status, 429, `${label} per-IP cap`);
    assert.equal((await regPost({ redirect_uris: [CHATGPT] }, '198.51.100.10')).status, 201, `${label} recognized callback bypasses generic IP cap`);
    assert.equal((await regPost({ redirect_uris: ['https://ip-b-0.example/cb'] }, '198.51.100.11')).status, 201, `${label} other IP unaffected`);
  }

  // 3. Split issuer: 256 approved generic clients are never evicted (257th -> 503), while recognized callbacks still succeed.
  const spFull = await startSplit(t, { clock: { t: Date.parse('2026-12-26T10:00:00Z') }, rateLimit: false });
  const firstApproved = await (
    await spFull.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: ['https://approved-0.example/cb'] }),
    })
  ).json();
  assert.equal((await spFull.approveFlow({ client_id: firstApproved.client_id, redirect_uri: 'https://approved-0.example/cb' })).tokRes.status, 200);

  // Fill remaining 255 slots with unapproved spam + 5 extra: oldest unapproved evicted, approved-0 survives.
  for (let i = 0; i < MAX_CLIENTS + 4; i++) {
    spFull.clock.t += 1;
    const r = await spFull.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [`https://unapproved-${i}.example/cb`] }),
    });
    assert.equal(r.status, 201);
  }
  assert.equal((await spFull.approveFlow({ client_id: firstApproved.client_id, redirect_uri: 'https://approved-0.example/cb' })).tokRes.status, 200);

  // Pre-seed 256 approved clients on disk: 257th generic returns 503, recognized callback still returns 201 and authorizes.
  const fullDir = temp(t);
  const fullClients = {};
  for (let i = 0; i < MAX_CLIENTS; i++) {
    const cid = 'cli_' + String(i).padStart(32, '0');
    fullClients[cid] = {
      redirect_uris: [`https://locked-${i}.example/cb`],
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      client_id: cid,
      approved: true,
      created_at: clock.t,
      expires_at: clock.t + APPROVED_CLIENT_TTL_MS,
    };
  }
  writeFileSync(join(fullDir, 'clients.json'), JSON.stringify(fullClients), { mode: 0o600 });
  const spLocked = await startSplit(t, { clock, issuerDir: fullDir, rateLimit: false });
  const blockedGeneric = await spLocked.ic('/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: ['https://new-generic.example/cb'] }),
  });
  assert.equal(blockedGeneric.status, 503);
  const okChatgpt = await spLocked.ic('/register', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [CHATGPT] }),
  });
  assert.equal(okChatgpt.status, 201);
  const { client_id: chatgptId } = await okChatgpt.json();
  assert.equal((await spLocked.approveFlow({ client_id: chatgptId, redirect_uri: CHATGPT })).tokRes.status, 200);
});

test('audit #3: split issuer concurrent refresh/revoke race (0/60 survive) and legacy predecessor revocation chain (direct & split)', async (t) => {
  const sp = await startSplit(t, { rateLimit: false });
  const uri = 'https://race-client.example/cb';
  const { client_id } = await (
    await sp.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [uri] }),
    })
  ).json();

  let survivors = 0;
  for (let i = 0; i < 60; i++) {
    const flow = await sp.approveFlow({ client_id, redirect_uri: uri });
    assert.equal(flow.tokRes.status, 200);
    const oldRefresh = flow.tokens.refresh_token;

    // Hammer concurrent refresh + revoke on the same connection.
    const [refRes, revRes] = await Promise.all([
      sp.form('/token', { grant_type: 'refresh_token', client_id, refresh_token: oldRefresh }),
      sp.form('/revoke', { client_id, token: oldRefresh }),
    ]);
    assert.equal(revRes.status, 200);

    // After revoke returned 200, neither oldRefresh nor any token returned by the racing refresh may ever refresh.
    const checkOld = await sp.form('/token', { grant_type: 'refresh_token', client_id, refresh_token: oldRefresh });
    if (checkOld.status === 200) survivors++;
    if (refRes.status === 200) {
      const raced = await refRes.json();
      const checkNew = await sp.form('/token', { grant_type: 'refresh_token', client_id, refresh_token: raced.refresh_token });
      if (checkNew.status === 200) survivors++;
    }
  }
  assert.equal(survivors, 0, 'zero revoked connections may survive concurrent refresh/revoke');

  // Legacy refresh predecessor revocation chain (no connection_id) on BOTH split issuer and direct gateway.
  const clock = { t: Date.parse('2026-12-26T10:00:00Z') };
  const dir = temp(t);
  const spDir = join(dir, 'sp-legacy');
  mkdirSync(spDir, { recursive: true, mode: 0o700 });
  const legacyId = digest(CLAUDE);
  const leg1 = 'L'.repeat(43);
  const leg2 = 'M'.repeat(43);
  writeFileSync(
    join(spDir, 'clients.json'),
    JSON.stringify({
      [legacyId]: {
        redirect_uris: [CLAUDE],
        token_endpoint_auth_method: 'none',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        client_id: legacyId,
      },
    }),
    { mode: 0o600 }
  );
  writeFileSync(
    join(spDir, 'refresh.json'),
    JSON.stringify({
      [digest(leg1)]: { actor: 'claude', client_id: legacyId, resource: RESOURCE_A1, scopes: ['a1:read'], until: clock.t + 86_400_000 },
      [digest(leg2)]: { actor: 'claude', client_id: legacyId, resource: RESOURCE_A1, scopes: ['a1:read'], until: clock.t + 86_400_000 },
    }),
    { mode: 0o600 }
  );
  const spLeg = await startSplit(t, { clock, issuerDir: spDir, rateLimit: false });
  // Rotate leg1 -> succ1 (leg1 stays in 60s grace), then revoke succ1 -> leg1 MUST also be revoked!
  const succ1 = await (await spLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: leg1 })).json();
  assert.equal((await spLeg.form('/revoke', { client_id: legacyId, token: succ1.refresh_token })).status, 200);
  assert.equal((await spLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: leg1 })).status, 400);
  // Rotate leg2 -> succ2, then revoke grace predecessor leg2 -> succ2 MUST also be revoked!
  const succ2 = await (await spLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: leg2 })).json();
  assert.equal((await spLeg.form('/revoke', { client_id: legacyId, token: leg2 })).status, 200);
  assert.equal((await spLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: succ2.refresh_token })).status, 400);

  // Same legacy predecessor chain check on built-in direct gateway.
  const gwTokensFile = join(dir, 'gw-legacy.json');
  const gwLeg1 = 'G'.repeat(43);
  writeFileSync(
    gwTokensFile,
    JSON.stringify({
      [digest(gwLeg1)]: { actor: 'claude', client_id: legacyId, kind: 'refresh', until: clock.t + 86_400_000 },
    }),
    { mode: 0o600 }
  );
  const gwLeg = await startBuiltIn(t, { clock, tokensFile: gwTokensFile });
  const gwSucc = await (await gwLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: gwLeg1 })).json();
  assert.equal((await gwLeg.form('/revoke', { client_id: legacyId, token: gwSucc.refresh_token })).status, 200);
  assert.equal((await gwLeg.form('/token', { grant_type: 'refresh_token', client_id: legacyId, refresh_token: gwLeg1 })).status, 400);
  assert.equal((await gwLeg.mcp(gwSucc.access_token, 'tools/list')).status, 401);
});

test('smaller audit fixes: split pre-consent open-redirect blocked, accurate consent permissions/terminal risk, rollback scoped_access guard, and unified worker envelope', async (t) => {
  const gw = await startBuiltIn(t);
  const sp = await startSplit(t);

  // 1. Split issuer: generic DCR client NEVER gets a 302 error redirect before owner consent.
  const phishUri = 'https://phishing.example/land';
  const { client_id: phishId } = await (
    await sp.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [phishUri] }),
    })
  ).json();
  const baseQ = {
    response_type: 'code',
    client_id: phishId,
    redirect_uri: phishUri,
    code_challenge: digest('v'.repeat(44)),
    code_challenge_method: 'S256',
    state: 'st-open',
    resource: RESOURCE_A1,
  };
  for (const badParams of [
    { ...baseQ, scope: 'other:use' },
    { ...baseQ, scope: 'a1:read bogus:scope' },
    { ...baseQ, response_type: 'token' },
    { ...baseQ, resource: 'https://unknown.example/mcp' },
    (() => { const { resource: _drop, ...rest } = baseQ; return rest; })(),
    { ...baseQ, state: '' },
  ]) {
    const r = await sp.ic('/authorize?' + new URLSearchParams(badParams));
    assert.equal(r.status, 400, 'generic client must get direct 400, never pre-consent 302');
    assert.equal(r.headers.get('location'), null);
  }

  // 2. Accurate consent permissions text (direct read-only/generic & split terminal write warning).
  const genUri = 'https://consent-check.example/cb';
  const gwCli = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [genUri] }) })).json();
  const gwRead = await gw.approveFlow({ client_id: gwCli.client_id, redirect_uri: genUri, scope: 'a1:read' });
  assert.match(gwRead.html, /Write actions \(tasks, agent control, permissions, terminals, scripts\) are not granted/);
  assert.match(gwRead.html, /Event webhooks are not enabled/);
  assert.doesNotMatch(gwRead.html, /subscribe to OpenAI event webhooks/);

  const spCli = await (
    await sp.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [genUri] }),
    })
  ).json();
  const spWrite = await sp.approveFlow({ client_id: spCli.client_id, redirect_uri: genUri, scope: 'a1:read a1:write' });
  assert.match(spWrite.html, /creating terminals and sending terminal keystrokes/i);
  const spRead = await sp.approveFlow({ client_id: spCli.client_id, redirect_uri: genUri, scope: 'a1:read' });
  assert.match(spRead.html, /Read-only A1 access/i);
  assert.doesNotMatch(spRead.html, /Warning: a1:write/i);

  // 3. Direct gateway rollback downgrade protection: a1:read tokens stored as scoped_access/scoped_refresh (never plain access/refresh).
  const claudeReg = await (await gw.call('/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [CLAUDE] }) })).json();
  const claudeRead = await gw.approveFlow({ client_id: claudeReg.client_id, redirect_uri: CLAUDE, scope: 'a1:read' });
  const claudeFull = await gw.approveFlow({ client_id: claudeReg.client_id, redirect_uri: CLAUDE, scope: 'paseo' });
  const storedTokens = JSON.parse(readFileSync(gw.file, 'utf8'));
  assert.equal(storedTokens[digest(claudeRead.tokens.access_token)].kind, 'scoped_access');
  assert.equal(storedTokens[digest(claudeRead.tokens.refresh_token)].kind, 'scoped_refresh');
  assert.equal(storedTokens[digest(gwRead.tokens.access_token)].kind, 'scoped_access');
  assert.equal(storedTokens[digest(claudeFull.tokens.access_token)].kind, 'access');
  assert.equal(storedTokens[digest(claudeFull.tokens.refresh_token)].kind, 'refresh');

  // 4. Unified worker envelope contract (Audit #4): rawWorker never receives connectionName/connectionColor or legacy connectionId.
  const dir = temp(t);
  configureTargets({ alpha: 6767 }, ['beta']);
  t.after(() => configureTargets({ alpha: 6767 }));
  const seenPayloads = [];
  const rawWorker = async (payload) => {
    seenPayloads.push(payload);
    return { ok: true };
  };
  const dispatch = gatewayDispatch({ stateDir: dir, local: async () => ({}), worker: rawWorker, workerTarget: 'beta' });
  const cid = 'conn_99999999999999999999999999999999';
  await dispatch({ actor: 'dots', connectionId: cid, connectionName: 'My Dots', connectionColor: 'sky', target: 'beta', method: 'list_projects', args: {} });
  await dispatch({ actor: 'client', connectionId: cid, connectionName: 'My IDE', connectionColor: 'teal', target: 'beta', method: 'list_projects', args: {} });
  assert.deepEqual(Object.keys(seenPayloads[0]).sort(), ['actor', 'args', 'method', 'target']);
  assert.deepEqual(Object.keys(seenPayloads[1]).sort(), ['actor', 'args', 'connectionId', 'method', 'target']);
});

test('actual entry points E2E: bin/a1.js issuer + bin/a1.js gateway (split mode) serve a generic loopback MCP client cleanly', async (t) => {
  const freePort = () =>
    new Promise((ok) => {
      const s = net.createServer().listen(0, '127.0.0.1', () => {
        const { port } = s.address();
        s.close(() => ok(port));
      });
    });

  const dir = mkTempDir(t, 'paseo-oauth-ep-');
  const issuerDir = join(dir, 'issuer-cfg');
  const gwDir = join(dir, 'gw-cfg');
  mkdirSync(issuerDir, { recursive: true, mode: 0o700 });
  mkdirSync(gwDir, { recursive: true, mode: 0o700 });

  const daemon = new FakeDaemon();
  daemon.features.connectedHosts = true;
  daemon.serverId = 'srv-ep-01';
  daemon.projects = [{ projectId: PROJECT, projectDisplayName: 'Entrypoint Proj', projectKind: 'git', projectRootPath: '/tmp/ep' }];
  daemon.availableProviders = [{ provider: 'claude', available: true }];
  await daemon.start();
  t.after(() => daemon.stop());

  const issuerPort = await freePort();
  const gwPort = await freePort();
  const issuerOrigin = 'https://issuer.example.com';
  const localIssuerOrigin = `http://127.0.0.1:${issuerPort}`;
  const resourceUri = `http://127.0.0.1:${gwPort}/mcp`;
  const ownerPass = 'ep-fixture-pass';

  // Run real bin/a1.js issuer + gateway processes (using allow_insecure_issuer for loopback JWKS verification in synthetic test).
  writeFileSync(
    join(issuerDir, 'issuer.json'),
    JSON.stringify({
      issuer: issuerOrigin,
      listen: { host: '127.0.0.1', port: issuerPort },
      resources: [{ uri: resourceUri, name: 'Local A1', scopes: ['a1:read', 'a1:write'] }],
    }),
    { mode: 0o600 }
  );
  writeFileSync(join(issuerDir, 'owner.hash'), digest(ownerPass), { mode: 0o600 });

  const bin = resolve('bin/a1.js');
  const issuerProc = spawn(process.execPath, [bin, 'issuer', '--config-dir', issuerDir], {
    cwd: dir,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  stopAfter(t, issuerProc);
  let issuerUp = false;
  for (let i = 0; i < 60 && !issuerUp; i++) {
    issuerUp = await fetch(`${localIssuerOrigin}/.well-known/jwks.json`).then((r) => r.status === 200, () => false);
    if (!issuerUp) await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(issuerUp, 'a1 issuer entrypoint did not start');

  // Verify direct bin/a1.js gateway (built-in OAuth mode) end-to-end with generic loopback client.
  const directPort = await freePort();
  const directOrigin = 'https://direct.example.com';
  writeFileSync(join(gwDir, 'gateway.json'), JSON.stringify({ issuer: directOrigin, listen: { host: '127.0.0.1', port: directPort } }), { mode: 0o600 });
  writeFileSync(join(gwDir, 'targets.json'), JSON.stringify({ home: { port: daemon.port, server: 'srv-ep-01' } }), { mode: 0o600 });
  writeFileSync(join(gwDir, 'owner.hash'), digest(ownerPass), { mode: 0o600 });

  const gwProc = spawn(process.execPath, [bin, 'gateway', '--config-dir', gwDir], {
    cwd: dir,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  stopAfter(t, gwProc);
  const gwBase = `http://127.0.0.1:${directPort}`;
  let gwUp = false;
  for (let i = 0; i < 60 && !gwUp; i++) {
    gwUp = await fetch(`${gwBase}/mcp`).then((r) => r.status === 401, () => false);
    if (!gwUp) await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(gwUp, 'a1 gateway entrypoint did not start');

  // Exercise generic loopback DCR + owner consent + PKCE + MCP call + /revoke on live spawned entrypoints.
  const loopbackUri = 'http://127.0.0.1:54321/callback';
  const reg = await (
    await fetch(`${gwBase}/register`, {
      method: 'POST',
      body: JSON.stringify({ redirect_uris: [loopbackUri], client_name: 'Local CLI' }),
    })
  ).json();
  assert.ok(reg.client_id);
  const verifier = 'e'.repeat(44);
  const authPage = await fetch(
    `${gwBase}/authorize?` +
      new URLSearchParams({
        response_type: 'code',
        client_id: reg.client_id,
        redirect_uri: loopbackUri,
        code_challenge: digest(verifier),
        code_challenge_method: 'S256',
        state: 'ep-st',
        scope: 'a1:read',
      }),
    { redirect: 'manual' }
  );
  assert.equal(authPage.status, 200);
  const cookie = authPage.headers.get('set-cookie').split(';')[0];
  const ticket = cookie.split('=')[1];
  const approved = await fetch(`${gwBase}/approve`, {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: directOrigin, cookie },
    body: new URLSearchParams({ ticket, password: ownerPass, connection_name: 'My Local CLI', connection_color: 'sky' }),
  });
  assert.equal(approved.status, 303);
  const code = new URL(approved.headers.get('location')).searchParams.get('code');
  const tokens = await (
    await fetch(`${gwBase}/token`, {
      method: 'POST',
      body: new URLSearchParams({ grant_type: 'authorization_code', code, client_id: reg.client_id, redirect_uri: loopbackUri, code_verifier: verifier }),
    })
  ).json();

  const proj = await (
    await fetch(`${gwBase}/mcp`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        authorization: 'Bearer ' + tokens.access_token,
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_projects', arguments: { target: 'home' } } }),
    })
  ).json();
  assert.equal(proj.result.structuredContent.projects[0].id, PROJECT);

  // Also verify live bin/a1.js issuer: CORS preflight (204), safe 413 without paths, pre-consent open redirect blocked, and exact loopback DCR.
  const preflight = await fetch(`${localIssuerOrigin}/register`, {
    method: 'OPTIONS',
    headers: { origin: 'https://web-client.example', 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type' },
  });
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('access-control-allow-origin'), '*');
  const tooLargeIssuer = await fetch(`${localIssuerOrigin}/register`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ redirect_uris: [loopbackUri], pad: 'x'.repeat(20_000) }),
  });
  assert.equal(tooLargeIssuer.status, 413);
  const tooLargeIssuerBody = await tooLargeIssuer.text();
  assert.ok(!tooLargeIssuerBody.includes('node_modules') && !tooLargeIssuerBody.includes('/Users/') && !tooLargeIssuerBody.includes('PayloadTooLargeError'));

  const tooLargeGw = await fetch(`${gwBase}/register`, {
    method: 'POST',
    body: JSON.stringify({ redirect_uris: [loopbackUri], pad: 'x'.repeat(20_000) }),
  });
  assert.equal(tooLargeGw.status, 413);
  const tooLargeGwBody = await tooLargeGw.text();
  assert.ok(!tooLargeGwBody.includes('node_modules') && !tooLargeGwBody.includes('/Users/'));

  const issReg = await (
    await fetch(`${localIssuerOrigin}/register`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [loopbackUri] }),
    })
  ).json();
  assert.ok(issReg.client_id);
  const badAuth = await fetch(
    `${localIssuerOrigin}/authorize?` +
      new URLSearchParams({
        response_type: 'code',
        client_id: issReg.client_id,
        redirect_uri: loopbackUri,
        code_challenge: digest(verifier),
        code_challenge_method: 'S256',
        state: 's',
        resource: resourceUri,
        scope: 'bad:scope',
      }),
    { redirect: 'manual' }
  );
  assert.equal(badAuth.status, 400);
  assert.equal(badAuth.headers.get('location'), null);
});

test('re-audit regressions: all 9 key-value redaction cases, linear JWT scanner stress, split CORS 204, pending-full generic 503 (no 302), and safe 413', async (t) => {
  // 1. All 9 formerly-masked key-value cases + existing mask preservation.
  const secret = 'SecretValue_987654';
  const kvCases = [
    ['value after LF', `token:\n${secret}`],
    ['value after LF + indent', `password=\n  ${secret}`],
    ['LF before =', `token\n=${secret}`],
    ['LF before :', `api_key\n: ${secret}`],
    ['CRLF around :', `token\r\n:\r\n${secret}`],
    ['NBSP around =', `token\u00a0=\u00a0${secret}`],
    ['>64-char key suffix -API-KEY', `${'k'.repeat(80)}-API-KEY=${secret}`],
    ['>64-char key suffix _refresh_token', `${'k'.repeat(80)}_refresh_token: "${secret}"`],
    ['X-Authorization', `X-Authorization: ${secret}`],
    ['Proxy-Authorization', `Proxy-Authorization: ${secret}`],
    ['http-Authorization', `http-Authorization=${secret}`],
    ['prefixed code_verifier', `pkce_code_verifier=${secret}`],
    ['hyphen prefixed code_verifier', `oauth-code_verifier: ${secret}`],
  ];
  for (const [name, input] of kvCases) {
    const out = redact(input);
    assert.ok(!out.includes(secret), `must redact ${name}; got: ${out}`);
    assert.ok(out.includes('[redacted]'), `expected [redacted] for ${name}`);
  }

  // Preserve existing JWT, Bearer (including SD-JWT, JWE, +/slash tails), and token-boundary behaviors.
  assert.equal(redact('Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc'), 'Authorization: Bearer [redacted]');
  assert.equal(redact('Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc~disc1~disc2'), 'Authorization: Bearer [redacted]');
  assert.equal(redact('Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc.dddddddd.eeeeeeee'), 'Authorization: Bearer [redacted]');
  assert.equal(redact('Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc+abc/def=='), 'Authorization: Bearer [redacted]');
  assert.equal(redact('prefix-eyJaaaaaaaa.bbbbbbbb.cccccccc-'), 'prefix-[redacted-jwt]-');
  assert.equal(redact('notboundaryeyJaaaaaaaa.bbbbbbbb.cccccccc'), 'notboundaryeyJaaaaaaaa.bbbbbbbb.cccccccc');
  assert.equal(redact('Authorization: Bearer opaqueToken1234567890'), 'Authorization: Bearer [redacted]');
  assert.equal(redact('password=token=abc'), 'password=[redacted]');
  assert.equal(redact('password=secret:1234'), 'password=[redacted]');
  assert.equal(redact('password=token=secretvalue123'), 'password=[redacted]');
  assert.equal(redact('api_key: "password=12345"'), 'api_key: "[redacted]"');

  // Differential synthetic corpus against exact base (v0.6.0 / 9e9a86b) redaction rules:
  // Every secret masked by base MUST remain masked, plus adjacent/nested/empty sensitive keys,
  // '&' passwords, SD-JWT/JWE/+/slash Bearer tails, CRLF/NBSP, and >64-char key suffixes.
  const baseRules = [
    [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[redacted-private-key]'],
    [/\bBearer\s+[A-Za-z0-9._~+\/=-]{12,}/gi, 'Bearer [redacted]'],
    [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[redacted-jwt]'],
    [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[redacted-key]'],
    [/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, '[redacted-token]'],
    [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[redacted-token]'],
    [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-key]'],
    [/\b((?:api[_-]?key|secret|token|password|passwd|authorization)["']?\s*[:=]\s*["']?)[^\s"',;]{6,}/gi, '$1[redacted]'],
    [/(?:~|\/Users\/[^\s/"'`]+|\/home\/[^\s/"'`]+|\/var\/folders|\/private\/var|\/tmp|\/opt|\/etc|\/Volumes)(?:\/[^\s"'`)\]},;:]*)?/g, '[path]'],
    [/\b[A-Za-z]:\\(?:[^\s"'`\\]+\\?)+/g, '[path]'],
  ];
  const baseRedact = (s) => baseRules.reduce((acc, [re, rep]) => acc.replace(re, rep), String(s));

  const corpus = [
    // Passwords with '&' and punctuation (must match base masking completely)
    ['amp short-prefix password', 'password=ab&cd1234', ['ab&cd1234', 'cd1234']],
    ['amp long-prefix password', 'password=abc123&xyz789', ['abc123', 'xyz789']],
    ['amp multi-part password', 'password=a&b&c&d&e', ['a&b&c&d&e']],
    ['quoted amp password', '"password": "p1&p2&p3!"', ['p1&p2&p3!']],
    ['query string with secret', 'https://example.com/cb?foo=1&token=tokSecret123&bar=2', ['tokSecret123']],
    ['query string refresh_token', 'https://example.com/cb?foo=1&refresh_token=refSecret123&bar=2', ['refSecret123']],
    // Secret values that themselves start with key-like text (must mask ENTIRE value, matching base!)
    ['value starts with token= (short tail)', 'password=token=abc', ['token=abc', 'abc']],
    ['value starts with secret: (short tail)', 'password=secret:1234', ['secret:1234', '1234']],
    ['value starts with token= (long tail)', 'password=token=secretvalue123', ['token=', 'secretvalue123']],
    ['quoted value starts with password=', 'api_key: "password=12345"', ['password=12345', '12345']],
    ['same-line value starts with password=', 'token: password=abcde', ['password=abcde', 'abcde']],
    ['same-line value starts with secret:', 'password: secret:123456', ['secret:', '123456']],
    ['quoted literal key-colon value', 'token: "secret:"', ['secret:']],
    ['quoted literal key-eq value', 'password="token="', ['token=']],
    ['quoted key-colon before next-line user field', 'password="secret:"\nuser=alice', ['secret:']],
    ['unquoted trailing-colon secret at EOF', 'password=secret:', ['secret:']],
    ['unquoted trailing-colon secret before short word', 'password=secret: hi', ['secret:']],
    ['unquoted key-colon before next-line user field', 'password=secret:\nuser=alice', ['secret:']],
    ['unquoted key-eq before next-line user field', 'password=token=\nuser=alice', ['token=']],
    ['unquoted key-colon before retries text', 'password=secret: retry_attempts', ['secret:']],
    ['unquoted key-eq before retries text', 'password=token= retry_attempts', ['token=']],
    ['next-line contiguous short-tail value', 'token:\npassword=abc', ['password=abc']],
    ['quoted short inner key + nested secret', 'token: "token": "realSecret123456"', ['realSecret123456']],
    // Adjacent / nested / empty sensitive keys across lines or explicit boundaries
    ['same-line space-separated nested secret', 'token: secret: realSecret123456', ['realSecret123456']],
    ['same-line quoted-value inner key', 'token: secret="realSecret123456"', ['realSecret123456']],
    ['same-line brace nested secret', 'token: {secret: realSecret123456}', ['realSecret123456']],
    ['same-line quoted nested key', 'token: "secret": "realSecret123456"', ['realSecret123456']],
    ['empty YAML outer + nested secret', 'token:\n  secret: realSecret123456', ['realSecret123456']],
    ['empty outer + next-line password', 'secret:\npassword: realSecret123456', ['realSecret123456']],
    ['chained empty sensitive keys', 'api_key:\n  token:\n    password: ab&cd1234', ['ab&cd1234', 'cd1234']],
    ['quoted nested sensitive key', 'token:\n  "secret": "realSecret123456"', ['realSecret123456']],
    ['brace nested sensitive key', 'token:\n  {secret: realSecret123456}', ['realSecret123456']],
    ['empty quoted outer + next secret', 'secret: ""\npassword: realSecret123456', ['realSecret123456']],
    ['YAML list nested secret', 'token:\n  - secret: realSecret123456', ['realSecret123456']],
    ['CRLF nested secret', 'token:\r\n  password:\r\nab&cd1234', ['ab&cd1234', 'cd1234']],
    ['NBSP nested secret', 'token:\u00a0secret:\u00a0realSecret123456', ['realSecret123456']],
    // Bearer + SD-JWT / JWE / + / slash / base64 padding tails
    ['Bearer SD-JWT', 'Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc~discSecret1~discSecret2', ['bbbbbbbb', 'discSecret1', 'discSecret2']],
    ['Bearer 5-part JWE', 'Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc.dddddddd.eeeeeeee', ['bbbbbbbb', 'dddddddd', 'eeeeeeee']],
    ['Bearer +/slash tail', 'Authorization: Bearer eyJaaaaaaaa.bbbbbbbb.cccccccc+tailPlus/tailSlash==', ['bbbbbbbb', 'tailPlus', 'tailSlash']],
    ['Bearer CRLF token', 'Authorization:\r\nBearer\u00a0opaqueSecretToken123456', ['opaqueSecretToken123456']],
    // Non-Bearer key-value with JWE/SD-JWT & paths & prefixed keys
    ['kv SD-JWT', 'access_token=eyJaaaaaaaa.bbbbbbbb.cccccccc~discSecret1', ['bbbbbbbb', 'discSecret1']],
    ['kv JWE', 'id_token=eyJaaaaaaaa.bbbbbbbb.cccccccc.dddddddd.eeeeeeee', ['bbbbbbbb', 'dddddddd', 'eeeeeeee']],
    ['kv path value precedence', 'token=/Users/alice/mysecretfile', ['alice', 'mysecretfile']],
    ['private key + token', '-----BEGIN EC PRIVATE KEY-----\nabcdef\n-----END EC PRIVATE KEY-----\ntoken=afterKeySecret123', ['abcdef', 'afterKeySecret123']],
    ['provider tokens', 'sk-1234567890abcdef ghp_1234567890abcdef xoxb-1234567890 AKIA1234567890ABCDEF', ['1234567890abcdef', 'xoxb-1234567890', 'AKIA1234567890ABCDEF']],
  ];
  for (const [name, input, secrets] of corpus) {
    const got = redact(input);
    const baseGot = baseRedact(input);
    for (const s of secrets) {
      assert.ok(!got.includes(s), `new redact leaked "${s}" in [${name}]: ${got}`);
      // Whenever base masked it, new MUST also mask it (strict confidentiality superset).
      if (!baseGot.includes(s)) {
        assert.ok(!got.includes(s), `regression vs base for "${s}" in [${name}]`);
      }
    }
  }

  // Benign text preservation: exact match with base (no over-redaction of non-sensitive fields).
  for (const benign of [
    '{"status":"completed","name":"hello world","count":42}',
    'url=https://example.com/path?a=1&b=2&c=3',
    'normal_key: normal_value; other="plain text"',
    'token=plainSecret123\nuser=alice',
    'token: "secret:", user: "alice"',
    'password="secret:"\nuser=alice',
  ]) {
    assert.equal(redact(benign), baseRedact(benign), `benign/unambiguous text mismatch: ${benign}`);
  }

  // 1MB linear stress guard (catches quadratic eyJaaaaa-, nested sensitive keys, and key-run regressions).
  for (const [label, payload, sameLength] of [
    ['1MB eyJaaaaa-', 'eyJaaaaa-'.repeat(116_500), true],
    ['1MB nested empty token:', 'token:\n'.repeat(150_000), false],
    ['1MB aaaaaaaaaaaa.', 'aaaaaaaaaaaa.'.repeat(80_000), true],
    ['1MB random key chars', Array.from({ length: 1_048_576 }, (_, i) => 'abcdefghijklmnopqrstuvwxyz0123456789_-'[(i * 31 + 7) % 38]).join(''), true],
  ]) {
    const start = performance.now();
    const out = redact(payload);
    const ms = performance.now() - start;
    if (sameLength) assert.equal(out.length, payload.length, label);
    else assert.ok(out.length > 0 && !out.includes('\ntoken:'), label);
    assert.ok(ms < 500, `${label} took ${ms.toFixed(1)}ms (expected linear <500ms)`);
  }

  // 2. Split issuer DCR CORS preflight (204) and method guard (405).
  const sp = await startSplit(t, { rateLimit: false });
  const opt = await sp.ic('/register', {
    method: 'OPTIONS',
    headers: { origin: 'https://browser-client.example', 'access-control-request-method': 'POST', 'access-control-request-headers': 'content-type' },
  });
  assert.equal(opt.status, 204);
  assert.equal(opt.headers.get('access-control-allow-origin'), '*');
  assert.equal(opt.headers.get('access-control-allow-methods'), 'POST');
  assert.equal((await sp.ic('/register', { method: 'GET' })).status, 405);

  // 3. Safe 413 handler on split issuer (/register, /approve, /authorize POST) and direct gateway with zero internal paths.
  const oversizeJson = JSON.stringify({ redirect_uris: ['https://big.example/cb'], pad: 'a'.repeat(20_000) });
  const r413Reg = await sp.ic('/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: oversizeJson });
  assert.equal(r413Reg.status, 413);
  const b413Reg = await r413Reg.text();
  assert.equal(JSON.parse(b413Reg).error, 'invalid_request');
  assert.ok(!b413Reg.includes('/Users/') && !b413Reg.includes('node_modules') && !b413Reg.includes('PayloadTooLargeError'));

  const r413App = await sp.ic('/approve', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'ticket=' + 'x'.repeat(20_000),
  });
  assert.equal(r413App.status, 413);
  const b413App = await r413App.text();
  assert.ok(!b413App.includes('/Users/') && !b413App.includes('node_modules'));

  const gw = await startBuiltIn(t);
  const gw413 = await gw.call('/register', { method: 'POST', body: oversizeJson });
  assert.equal(gw413.status, 413);
  assert.equal((await gw413.json()).error, 'invalid_request');

  // 4. Generic client gets direct 503 (NEVER 302 open redirect) even when pending tickets table is full.
  const genUri = 'https://busy-target.example/cb';
  const { client_id } = await (
    await sp.ic('/register', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ redirect_uris: [genUri] }),
    })
  ).json();
  const makeAuthQuery = (i) =>
    '/authorize?' +
    new URLSearchParams({
      response_type: 'code',
      client_id,
      redirect_uri: genUri,
      code_challenge: digest('v'.repeat(44)),
      code_challenge_method: 'S256',
      state: 'st-' + i,
      resource: RESOURCE_A1,
    });
  for (let i = 0; i < MAX_PENDING; i++) {
    const res = await sp.ic(makeAuthQuery(i));
    assert.equal(res.status, 200, `pending ticket #${i}`);
  }
  const overflow = await sp.ic(makeAuthQuery(MAX_PENDING));
  assert.equal(overflow.status, 503, 'full pending table for generic client must return direct 503');
  assert.equal(overflow.headers.get('location'), null, 'must never 302 redirect before owner consent');
});
