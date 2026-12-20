import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { digest } from '../src/gateway/oauth.js';
import { loadSettings } from '../src/gateway/settings.js';
import { configureTargets, ports, targetNames } from '../src/gateway/target.js';

const entry = resolve('src/gateway/server.js');
const freePort = () =>
  new Promise((ok) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });

test('loadSettings: gateway role needs an https issuer and has safe defaults', () => {
  const s = loadSettings({ issuer: 'https://a1.example.com' }, 'gateway');
  assert.deepEqual(s, { issuer: 'https://a1.example.com', listen: { host: '127.0.0.1', port: 9477 } });
  for (const issuer of ['http://a1.example.com', 'https://a1.example.com/path', undefined, 'a1.example.com'])
    assert.throws(() => loadSettings({ issuer }, 'gateway'));
  assert.throws(() => loadSettings({ issuer: 'https://a1.example.com', listen: { host: 'example.com' } }, 'gateway'));
  assert.throws(() => loadSettings({ issuer: 'https://a1.example.com', listen: { port: 70000 } }, 'gateway'));
});

test('loadSettings: worker section is optional for gateway, required for worker', () => {
  const worker = { target: 'workstation', host: '192.0.2.10', servername: 'worker.a1.internal' };
  assert.deepEqual(loadSettings({ issuer: 'https://a1.example.com', worker }, 'gateway').worker, { ...worker, port: 9478 });
  assert.throws(() => loadSettings({ issuer: 'https://a1.example.com', worker: { ...worker, servername: '' } }, 'gateway'));
  assert.throws(() => loadSettings({ issuer: 'https://a1.example.com', worker: { ...worker, host: 'not-an-ip' } }, 'gateway'));
  assert.throws(() => loadSettings({}, 'worker'));
  assert.equal(loadSettings({ worker }, 'worker').worker.port, 9478);
});

test('configureTargets rejects empty, duplicate, malformed names and bad ports; replaces earlier state', () => {
  assert.throws(() => configureTargets({}));
  assert.throws(() => configureTargets({ a: 1 }, ['a']));
  assert.throws(() => configureTargets({ 'A.b': 1 }));
  assert.throws(() => configureTargets({ a: 0 }));
  configureTargets({ one: 6767 }, ['two']);
  assert.deepEqual(targetNames(), ['one', 'two']);
  configureTargets({ three: 6768 });
  assert.deepEqual(Object.keys(ports), ['three']);
  assert.deepEqual(targetNames(), ['three']);
});

test('installed entry point: gateway role starts from config files only and serves OAuth discovery and consent', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-entry-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const port = await freePort();
  writeFileSync(join(dir, 'gateway.json'), JSON.stringify({ issuer: 'https://a1.example.com', listen: { port } }));
  writeFileSync(join(dir, 'targets.json'), JSON.stringify({ alpha: { port: 6767, server: 'srv-alpha' } }));
  writeFileSync(join(dir, 'owner.hash'), digest('fixture'));
  const child = spawn(process.execPath, [entry, 'gateway'], { cwd: dir, stdio: 'ignore' });
  t.after(() => child.kill());
  const base = 'http://127.0.0.1:' + port;
  let up = false;
  for (let i = 0; i < 50 && !up; i++) {
    up = await fetch(base + '/mcp').then((r) => r.status === 401, () => false);
    if (!up) await new Promise((r) => setTimeout(r, 100));
  }
  assert.ok(up, 'gateway did not start');
  const meta = await (await fetch(base + '/.well-known/oauth-authorization-server')).json();
  assert.equal(meta.issuer, 'https://a1.example.com');
  const redirect_uri = 'https://claude.ai/api/mcp/auth_callback';
  const { client_id } = await (
    await fetch(base + '/register', { method: 'POST', body: JSON.stringify({ redirect_uris: [redirect_uri] }) })
  ).json();
  const page = await fetch(
    base +
      '/authorize?' +
      new URLSearchParams({
        response_type: 'code',
        client_id,
        redirect_uri,
        code_challenge: digest('a'.repeat(44)),
        code_challenge_method: 'S256',
        state: 's',
      })
  );
  const html = await page.text();
  assert.equal(page.status, 200);
  assert.match(html, /Paseo daemons behind this gateway \(alpha\)/);
  assert.doesNotMatch(html, /[\u3131-\uD79D]/);
});

test('installed entry point: refuses to start without gateway.json or with an unknown role', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-entry-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const role of ['gateway', 'worker', 'unknown'])
    assert.notEqual(spawnSync(process.execPath, [entry, role], { cwd: dir, stdio: 'ignore' }).status, 0);
});

test('installed entry point: starts (and fails loudly) when launched through a symlinked path', (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'a1-entry-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const link = join(dir, 'server-link.js');
  symlinkSync(entry, link);
  // An unlinked-path guard would exit 0 silently; a working entry rejects the missing config.
  assert.notEqual(spawnSync(process.execPath, [link, 'gateway'], { cwd: dir, stdio: 'ignore' }).status, 0);
});
