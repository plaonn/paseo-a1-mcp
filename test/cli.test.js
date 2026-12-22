import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import https from 'node:https';
import { spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { PassThrough } from 'node:stream';
import { digest } from '../src/gateway/oauth.js';
import { version } from '../src/version.js';
import { defaultConfigDir, resolveConfigDir } from '../src/cli/paths.js';
import { runInit } from '../src/cli/init.js';
import { FakeDaemon } from './fake-daemon.mjs';

const REPO_ROOT = resolve('.');
const BIN = resolve('bin/a1.js');
const SERVER_ENTRY = resolve('src/gateway/server.js');
// Node refuses to spawn npm.cmd without a shell, so run npm's own CLI script on Windows.
const runNpm = (args, opts) =>
  process.platform === 'win32'
    ? spawnSync(process.execPath, [join(dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js'), ...args], opts)
    : spawnSync('npm', args, opts);

const freePort = () =>
  new Promise((ok) => {
    const s = net.createServer().listen(0, '127.0.0.1', () => {
      const { port } = s.address();
      s.close(() => ok(port));
    });
  });

function mkTempDir(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runBin(args, { cwd = tmpdir(), env = {}, input } = {}) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '', ...env },
    input,
    encoding: 'utf8',
    timeout: 20000,
  });
}

function runBinAsync(args, { cwd = tmpdir(), env = {}, input } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(process.execPath, [BIN, ...args], {
      cwd,
      env: { ...process.env, PASEO_A1_CONFIG_DIR: '', ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    child.on('error', rejectPromise);
    child.on('close', (status) => resolvePromise({ status, stdout, stderr }));
    if (input !== undefined) child.stdin.end(input);
    else child.stdin.end();
  });
}

async function waitForGateway(port, child) {
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    if (child.exitCode !== null) return false;
    const up = await fetch(`${base}/mcp`).then((r) => r.status === 401, () => false);
    if (up) return true;
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

async function oauthGetAccessToken(base, issuer, ownerPassword) {
  const redirect_uri = 'https://claude.ai/api/mcp/auth_callback';
  const regRes = await fetch(`${base}/register`, {
    method: 'POST',
    body: JSON.stringify({ redirect_uris: [redirect_uri] }),
  });
  assert.equal(regRes.status, 201);
  const { client_id } = await regRes.json();

  const code_verifier = 'v'.repeat(44);
  const authRes = await fetch(
    `${base}/authorize?` +
      new URLSearchParams({
        response_type: 'code',
        client_id,
        redirect_uri,
        code_challenge: digest(code_verifier),
        code_challenge_method: 'S256',
        state: 'st-1',
      }),
    { redirect: 'manual' }
  );
  assert.equal(authRes.status, 200);
  const consentHtml = await authRes.text();
  const cookie = authRes.headers.get('set-cookie').split(';')[0];
  const ticket = cookie.split('=')[1];

  const wrongRes = await fetch(`${base}/approve`, {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: issuer, cookie },
    body: new URLSearchParams({ ticket, password: 'wrong-password' }),
  });
  assert.equal(wrongRes.status, 403);

  const okRes = await fetch(`${base}/approve`, {
    method: 'POST',
    redirect: 'manual',
    headers: { origin: issuer, cookie },
    body: new URLSearchParams({ ticket, password: ownerPassword }),
  });
  assert.equal(okRes.status, 303);
  const loc = new URL(okRes.headers.get('location'));
  assert.equal(loc.origin + loc.pathname, redirect_uri);

  const tokRes = await fetch(`${base}/token`, {
    method: 'POST',
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code: loc.searchParams.get('code'),
      client_id,
      redirect_uri,
      code_verifier,
    }),
  });
  assert.equal(tokRes.status, 200);
  const tokens = await tokRes.json();
  return { accessToken: tokens.access_token, consentHtml };
}

async function mcpCall(base, accessToken, method, params = {}) {
  const res = await fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${accessToken}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

test('defaultConfigDir and resolveConfigDir honor platform defaults and precedence (never cwd)', () => {
  assert.equal(
    defaultConfigDir({ platform: 'darwin', env: {}, home: '/Users/demo' }),
    '/Users/demo/Library/Application Support/paseo-a1'
  );
  assert.equal(
    defaultConfigDir({ platform: 'linux', env: {}, home: '/home/demo' }),
    '/home/demo/.config/paseo-a1'
  );
  assert.equal(
    defaultConfigDir({ platform: 'linux', env: { XDG_CONFIG_HOME: '/custom/cfg' }, home: '/home/demo' }),
    '/custom/cfg/paseo-a1'
  );
  assert.equal(
    defaultConfigDir({ platform: 'win32', env: { LOCALAPPDATA: 'C:/Users/demo/AppData/Local' }, home: 'C:/Users/demo' }),
    join('C:/Users/demo/AppData/Local', 'paseo-a1')
  );
  assert.equal(
    defaultConfigDir({ platform: 'win32', env: { APPDATA: 'C:/Users/demo/AppData/Roaming' }, home: 'C:/Users/demo' }),
    join('C:/Users/demo/AppData/Roaming', 'paseo-a1')
  );

  assert.deepEqual(
    resolveConfigDir({ flagValue: '/flag/dir', env: { PASEO_A1_CONFIG_DIR: '/env/dir' }, cwd: '/work' }),
    { dir: resolve('/work', '/flag/dir'), source: 'flag' }
  );
  assert.deepEqual(
    resolveConfigDir({ env: { PASEO_A1_CONFIG_DIR: '/env/dir' }, cwd: '/work' }),
    { dir: resolve('/work', '/env/dir'), source: 'env' }
  );
  const def = resolveConfigDir({ env: {}, platform: 'darwin', home: '/Users/demo', cwd: '/work/random' });
  assert.equal(def.source, 'default');
  assert.notEqual(def.dir, '/work/random');
});

test('a1 init safety guards: refuses git repos, repo checkout, non-empty cwd, symlinks, overwrites, and plaintext argv secrets', (t) => {
  const work = mkTempDir(t, 'a1-guards-');
  const fakeGit = join(work, 'repo');
  mkdirSync(join(fakeGit, '.git'), { recursive: true });
  mkdirSync(join(fakeGit, 'sub'), { recursive: true });

  // 1. Refuses inside a Git repo (both root and nested subdir)
  const inGit = runBin(
    ['init', '--config-dir', join(fakeGit, 'sub'), '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: work, input: 'pw-secret\n' }
  );
  assert.notEqual(inGit.status, 0);
  assert.match(inGit.stderr, /Git repository/i);
  assert.equal(existsSync(join(fakeGit, 'sub', 'gateway.json')), false);

  // 2. Refuses inside paseo-a1-mcp repo checkout
  const inCheckout = runBin(
    ['init', '--config-dir', join(REPO_ROOT, 'tmp-a1-init-should-fail'), '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: REPO_ROOT, input: 'pw-secret\n' }
  );
  assert.notEqual(inCheckout.status, 0);
  assert.equal(existsSync(join(REPO_ROOT, 'tmp-a1-init-should-fail')), false);

  // 3. Refuses non-empty cwd when passed --config-dir .
  const nonEmptyCwd = join(work, 'non-empty');
  mkdirSync(nonEmptyCwd, { recursive: true });
  writeFileSync(join(nonEmptyCwd, 'notes.txt'), 'keep me');
  const inCwd = runBin(
    ['init', '--config-dir', '.', '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: nonEmptyCwd, input: 'pw-secret\n' }
  );
  assert.notEqual(inCwd.status, 0);
  assert.match(inCwd.stderr, /current working directory/i);
  assert.equal(existsSync(join(nonEmptyCwd, 'gateway.json')), false);

  // 4. Refuses symlinked config dir
  const realDir = join(work, 'real-cfg');
  mkdirSync(realDir, { recursive: true });
  const linkDir = join(work, 'link-cfg');
  symlinkSync(realDir, linkDir);
  const inLink = runBin(
    ['init', '--config-dir', linkDir, '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: work, input: 'pw-secret\n' }
  );
  assert.notEqual(inLink.status, 0);
  assert.match(inLink.stderr, /symlink/i);

  // 5. Refuses plaintext secret flags without echoing the secret
  const secretLeak = 'do-not-echo-this-secret-999';
  for (const flag of [`--owner-password=${secretLeak}`, `--password=${secretLeak}`, `--daemon-password=${secretLeak}`]) {
    const res = runBin(['init', '--config-dir', join(work, 'p'), flag], { cwd: work });
    assert.notEqual(res.status, 0);
    assert.match(res.stderr, /Refusing plaintext password flag/i);
    assert.ok(!res.stdout.includes(secretLeak));
    assert.ok(!res.stderr.includes(secretLeak));
  }

  // 6. Refuses to overwrite existing gateway.json / targets.json / owner.hash / state
  const existingDir = join(work, 'existing');
  mkdirSync(existingDir, { recursive: true });
  writeFileSync(join(existingDir, 'gateway.json'), '{"sentinel":true}\n', { mode: 0o600 });
  const overwrite = runBin(
    ['init', '--config-dir', existingDir, '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: work, input: 'pw-secret\n' }
  );
  assert.notEqual(overwrite.status, 0);
  assert.match(overwrite.stderr, /Refusing to overwrite/i);
  assert.match(overwrite.stderr, /gateway\.json/);
  assert.equal(readFileSync(join(existingDir, 'gateway.json'), 'utf8'), '{"sentinel":true}\n');
  assert.equal(existsSync(join(existingDir, 'targets.json')), false);
  assert.equal(existsSync(join(existingDir, 'owner.hash')), false);

  // 7. Rejects http:// issuer and bad target names via canonical validators
  const httpIssuer = runBin(
    ['init', '--config-dir', join(work, 'bad-iss'), '--issuer', 'http://a1.example.com', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: work, input: 'pw-secret\n' }
  );
  assert.notEqual(httpIssuer.status, 0);
  assert.match(httpIssuer.stderr, /https origin/i);
  assert.equal(existsSync(join(work, 'bad-iss')), false);

  const badTarget = runBin(
    ['init', '--config-dir', join(work, 'bad-tgt'), '--issuer', 'https://a1.example.com', '--target', 'Bad.Name', '--daemon-server', 'srv-1', '--owner-password-stdin'],
    { cwd: work, input: 'pw-secret\n' }
  );
  assert.notEqual(badTarget.status, 0);
  assert.equal(existsSync(join(work, 'bad-tgt')), false);

  // 8. --dry-run validates without writing any files or leaking secret
  const dryDir = join(work, 'dry-cfg');
  const dry = runBin(
    ['init', '--dry-run', '--config-dir', dryDir, '--issuer', 'https://a1.example.com', '--target', 'home', '--daemon-server', 'srv-dry', '--owner-password-stdin'],
    { cwd: work, input: 'dry-secret-xyz\n' }
  );
  assert.equal(dry.status, 0, dry.stderr);
  assert.match(dry.stdout, /Dry run OK/);
  assert.ok(!dry.stdout.includes('dry-secret-xyz'));
  assert.ok(!dry.stderr.includes('dry-secret-xyz'));
  assert.equal(existsSync(dryDir), false);

  // 9. Never writes to cwd when PASEO_A1_CONFIG_DIR is used instead of --config-dir
  const envDir = join(work, 'env-cfg');
  const isolatedCwd = join(work, 'clean-cwd');
  mkdirSync(isolatedCwd, { recursive: true });
  const envInit = runBin(
    ['init', '--issuer', 'https://a1.example.com', '--daemon-server', 'srv-env', '--owner-password-stdin'],
    { cwd: isolatedCwd, env: { PASEO_A1_CONFIG_DIR: envDir }, input: 'env-secret-123\n' }
  );
  assert.equal(envInit.status, 0, envInit.stderr);
  assert.deepEqual(readdirSync(isolatedCwd), []);
  assert.equal(existsSync(join(envDir, 'gateway.json')), true);
  assert.equal(existsSync(join(envDir, 'targets.json')), true);
  assert.equal(existsSync(join(envDir, 'owner.hash')), true);
  assert.ok(!envInit.stdout.includes('env-secret-123'));
  assert.ok(!envInit.stderr.includes('env-secret-123'));
});

test('single-host E2E: a1 init (auto-detects FakeDaemon serverId) -> a1 gateway --config-dir from unrelated cwd -> OAuth -> list_projects', async (t) => {
  const work = mkTempDir(t, 'a1-e2e-');
  const cfgDir = join(work, 'cfg');
  const unrelatedCwd = join(work, 'unrelated-cwd');
  mkdirSync(unrelatedCwd, { recursive: true });

  const daemon = new FakeDaemon();
  daemon.features.connectedHosts = true;
  daemon.serverId = 'srv-quickstart-01';
  daemon.projects = [
    { projectId: 'prj_demo0001', projectDisplayName: 'Demo Project', projectKind: 'git', projectRootPath: '/tmp/demo' },
  ];
  daemon.availableProviders = [{ provider: 'claude', available: true }];
  await daemon.start();
  t.after(() => daemon.stop());

  const listenPort = await freePort();
  const issuer = 'https://a1.example.com';
  const ownerPassword = 'fixture-owner-secret-value';

  const initRes = await runBinAsync(
    [
      'init',
      '--config-dir', cfgDir,
      '--issuer', issuer,
      '--target', 'home',
      '--daemon-port', String(daemon.port),
      '--listen-port', String(listenPort),
      '--owner-password-stdin',
    ],
    { cwd: unrelatedCwd, input: `${ownerPassword}\n` }
  );
  assert.equal(initRes.status, 0, initRes.stderr);
  assert.deepEqual(readdirSync(unrelatedCwd), [], 'init must not touch unrelated cwd');
  assert.ok(!initRes.stdout.includes(ownerPassword), 'owner password must not appear in stdout');
  assert.ok(!initRes.stderr.includes(ownerPassword), 'owner password must not appear in stderr');

  const gwFile = readFileSync(join(cfgDir, 'gateway.json'), 'utf8');
  const tgFile = readFileSync(join(cfgDir, 'targets.json'), 'utf8');
  const hashFile = readFileSync(join(cfgDir, 'owner.hash'), 'utf8').trim();
  assert.ok(!gwFile.includes(ownerPassword));
  assert.ok(!tgFile.includes(ownerPassword));
  assert.ok(!hashFile.includes(ownerPassword));
  assert.equal(hashFile, digest(ownerPassword));
  assert.deepEqual(JSON.parse(tgFile), {
    home: { port: daemon.port, server: 'srv-quickstart-01' },
  });
  if (process.platform !== 'win32') {
    assert.equal(statSync(cfgDir).mode & 0o777, 0o700);
    for (const f of ['gateway.json', 'targets.json', 'owner.hash']) {
      assert.equal(statSync(join(cfgDir, f)).mode & 0o777, 0o600);
    }
  }

  // Launch a1 gateway from unrelatedCwd (different cwd from cfgDir and repo root)
  const child = spawn(process.execPath, [BIN, 'gateway', '--config-dir', cfgDir], {
    cwd: unrelatedCwd,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child.kill());

  let stderrBuf = '';
  child.stderr.on('data', (d) => { stderrBuf += d.toString('utf8'); });

  const up = await waitForGateway(listenPort, child);
  assert.ok(up, `a1 gateway did not start; stderr: ${stderrBuf}`);
  assert.match(stderrBuf, /paseo-a1 gateway listening on http:\/\/127\.0\.0\.1:/);

  const base = `http://127.0.0.1:${listenPort}`;
  const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json();
  assert.equal(meta.issuer, issuer);

  const { accessToken, consentHtml } = await oauthGetAccessToken(base, issuer, ownerPassword);
  assert.match(consentHtml, /Paseo daemons behind this gateway \(home\)/);

  const toolsResp = await mcpCall(base, accessToken, 'tools/list');
  assert.ok(toolsResp.result.tools.some((tool) => tool.name === 'list_projects'));

  const projResp = await mcpCall(base, accessToken, 'tools/call', {
    name: 'list_projects',
    arguments: { target: 'home' },
  });
  assert.equal(projResp.result.isError, undefined);
  assert.equal(projResp.result.structuredContent.target, 'home');
  assert.deepEqual(projResp.result.structuredContent.providers, ['claude']);
  assert.equal(projResp.result.structuredContent.projects.length, 1);
  assert.equal(projResp.result.structuredContent.projects[0].id, 'prj_demo0001');
  assert.equal(projResp.result.structuredContent.projects[0].name, 'Demo Project');

  // State and tokens must live in cfgDir, never in unrelatedCwd
  assert.equal(existsSync(join(cfgDir, 'tokens.json')), true);
  assert.equal(existsSync(join(cfgDir, 'state')), true);
  assert.deepEqual(readdirSync(unrelatedCwd), []);
});

test('a1 init with --owner-password-file and --daemon-password-file connects to password-protected FakeDaemon without leaking secrets', async (t) => {
  const work = mkTempDir(t, 'a1-pw-');
  const cfgDir = join(work, 'cfg');
  const secretDir = join(work, 'secrets');
  const unrelatedCwd = join(work, 'cwd');
  mkdirSync(secretDir, { recursive: true, mode: 0o700 });
  mkdirSync(unrelatedCwd, { recursive: true });

  const daemonSecret = 'daemon-fixture-secret-42';
  const ownerSecret = 'owner-fixture-secret-84';
  const daemonPwFile = join(secretDir, 'daemon.password');
  const ownerPwFile = join(secretDir, 'owner.password');
  writeFileSync(daemonPwFile, `${daemonSecret}\n`, { mode: 0o600 });
  writeFileSync(ownerPwFile, `${ownerSecret}\n`, { mode: 0o600 });

  // Insecure permissions must be rejected before writing anything
  if (process.platform !== 'win32') {
    chmodSync(ownerPwFile, 0o644);
    const badPerm = runBin(
      ['init', '--config-dir', cfgDir, '--issuer', 'https://a1.example.com', '--daemon-server', 's1', '--owner-password-file', ownerPwFile],
      { cwd: unrelatedCwd }
    );
    assert.notEqual(badPerm.status, 0);
    assert.ok(!badPerm.stderr.includes(ownerSecret));
    assert.equal(existsSync(cfgDir), false);
    chmodSync(ownerPwFile, 0o600);
  }

  const daemon = new FakeDaemon();
  daemon.features.connectedHosts = true;
  daemon.serverId = 'srv-auth-01';
  daemon.password = daemonSecret;
  daemon.projects = [{ projectId: 'prj_sec00001', projectDisplayName: 'Secured', projectKind: 'git', projectRootPath: '/tmp/s' }];
  daemon.availableProviders = [{ provider: 'claude', available: true }];
  await daemon.start();
  t.after(() => daemon.stop());

  const listenPort = await freePort();
  const issuer = 'https://a1.example.com';

  const initRes = await runBinAsync(
    [
      'init',
      '--config-dir', cfgDir,
      '--issuer', issuer,
      '--target', 'secured',
      '--daemon-port', String(daemon.port),
      '--daemon-password-file', daemonPwFile,
      '--owner-password-file', ownerPwFile,
      '--listen-port', String(listenPort),
    ],
    { cwd: unrelatedCwd }
  );
  assert.equal(initRes.status, 0, initRes.stderr);
  for (const s of [daemonSecret, ownerSecret]) {
    assert.ok(!initRes.stdout.includes(s));
    assert.ok(!initRes.stderr.includes(s));
    assert.ok(!readFileSync(join(cfgDir, 'targets.json'), 'utf8').includes(s));
    assert.ok(!readFileSync(join(cfgDir, 'owner.hash'), 'utf8').includes(s));
  }

  const child = spawn(process.execPath, [BIN, 'gateway', '--config-dir', cfgDir], {
    cwd: unrelatedCwd,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: 'ignore',
  });
  t.after(() => child.kill());
  assert.ok(await waitForGateway(listenPort, child), 'gateway did not start');

  const base = `http://127.0.0.1:${listenPort}`;
  const { accessToken } = await oauthGetAccessToken(base, issuer, ownerSecret);
  const projResp = await mcpCall(base, accessToken, 'tools/call', {
    name: 'list_projects',
    arguments: { target: 'secured' },
  });
  assert.equal(projResp.result.structuredContent.projects[0].id, 'prj_sec00001');
});

test('a1 gateway and a1 worker fail cleanly on missing config, and direct node server.js --config-dir works from unrelated cwd', async (t) => {
  const work = mkTempDir(t, 'a1-roles-');
  const missingDir = join(work, 'does-not-exist');
  const gwMissing = runBin(['gateway', '--config-dir', missingDir], { cwd: work });
  assert.notEqual(gwMissing.status, 0);
  assert.match(gwMissing.stderr, /Config directory does not exist/);

  const emptyDir = join(work, 'empty-worker');
  mkdirSync(emptyDir, { recursive: true });
  const wkMissing = runBin(['worker', '--config-dir', emptyDir], { cwd: work });
  assert.notEqual(wkMissing.status, 0);
  assert.match(wkMissing.stderr, /Missing required file\(s\)/);
  assert.match(wkMissing.stderr, /local\.key/);

  // Existing direct `node src/gateway/server.js gateway --config-dir ...` from unrelated cwd
  const cfgDir = join(work, 'direct-cfg');
  const otherCwd = join(work, 'other-cwd');
  mkdirSync(cfgDir, { recursive: true });
  mkdirSync(otherCwd, { recursive: true });
  const port = await freePort();
  writeFileSync(join(cfgDir, 'gateway.json'), JSON.stringify({ issuer: 'https://a1.example.com', listen: { port } }));
  writeFileSync(join(cfgDir, 'targets.json'), JSON.stringify({ alpha: { port: 6767, server: 'srv-a' } }));
  writeFileSync(join(cfgDir, 'owner.hash'), digest('fixture'));

  const direct = spawn(process.execPath, [SERVER_ENTRY, 'gateway', '--config-dir', cfgDir], {
    cwd: otherCwd,
    stdio: 'ignore',
  });
  t.after(() => direct.kill());
  assert.ok(await waitForGateway(port, direct), 'direct server.js --config-dir did not start');
  assert.deepEqual(readdirSync(otherCwd), []);
});

test('a1 worker --config-dir starts from unrelated cwd and serves mTLS calls when certs exist', async (t) => {
  const hasOpenssl = spawnSync('openssl', ['version'], { encoding: 'utf8' });
  if (hasOpenssl.status !== 0) {
    t.skip('openssl not available');
    return;
  }

  const work = mkTempDir(t, 'a1-worker-');
  const workerDir = join(work, 'worker-cfg');
  const clientDir = join(work, 'client-cfg');
  const unrelatedCwd = join(work, 'cwd');
  mkdirSync(workerDir, { recursive: true, mode: 0o700 });
  mkdirSync(clientDir, { recursive: true, mode: 0o700 });
  mkdirSync(unrelatedCwd, { recursive: true });

  const genCert = (dir, cn) =>
    spawnSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
        '-keyout', join(dir, 'local.key'),
        '-out', join(dir, 'local.crt'),
        '-days', '1',
        '-subj', `/CN=${cn}`,
        '-addext', `subjectAltName=DNS:${cn}`,
        '-addext', 'extendedKeyUsage=serverAuth,clientAuth',
      ],
      { encoding: 'utf8' }
    );
  const wCert = genCert(workerDir, 'worker.a1.internal');
  const cCert = genCert(clientDir, 'gateway.a1.internal');
  if (wCert.status !== 0 || cCert.status !== 0) {
    t.skip('openssl req -addext unsupported on this host (LibreSSL)');
    return;
  }
  writeFileSync(join(workerDir, 'peer.crt'), readFileSync(join(clientDir, 'local.crt')));
  writeFileSync(join(clientDir, 'peer.crt'), readFileSync(join(workerDir, 'local.crt')));

  const daemon = new FakeDaemon();
  daemon.features.connectedHosts = true;
  daemon.serverId = 'srv-worker-01';
  daemon.projects = [{ projectId: 'prj_wk000001', projectDisplayName: 'Worker Project', projectKind: 'git', projectRootPath: '/tmp/wk' }];
  daemon.availableProviders = [{ provider: 'claude', available: true }];
  await daemon.start();
  t.after(() => daemon.stop());

  const workerPort = await freePort();
  writeFileSync(
    join(workerDir, 'gateway.json'),
    JSON.stringify({ worker: { target: 'workstation', host: '127.0.0.1', port: workerPort } })
  );
  writeFileSync(
    join(workerDir, 'targets.json'),
    JSON.stringify({ workstation: { port: daemon.port, server: 'srv-worker-01' } })
  );

  const child = spawn(process.execPath, [BIN, 'worker', '--config-dir', workerDir], {
    cwd: unrelatedCwd,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child.kill());

  let stderrBuf = '';
  child.stderr.on('data', (d) => { stderrBuf += d.toString('utf8'); });

  const callWorker = () =>
    new Promise((resolvePromise, rejectPromise) => {
      const req = https.request(
        {
          host: '127.0.0.1',
          port: workerPort,
          servername: 'worker.a1.internal',
          path: '/call',
          method: 'POST',
          key: readFileSync(join(clientDir, 'local.key')),
          cert: readFileSync(join(clientDir, 'local.crt')),
          ca: readFileSync(join(clientDir, 'peer.crt')),
          minVersion: 'TLSv1.3',
          rejectUnauthorized: true,
        },
        (res) => {
          let out = '';
          res.setEncoding('utf8');
          res.on('data', (c) => { out += c; });
          res.on('end', () => resolvePromise({ status: res.statusCode, body: out }));
        }
      );
      req.on('error', rejectPromise);
      req.end(JSON.stringify({ actor: 'claude', target: 'workstation', method: 'list_projects', args: {} }));
    });

  let resp = null;
  for (let i = 0; i < 50; i++) {
    try {
      resp = await callWorker();
      break;
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  assert.ok(resp, `a1 worker did not respond; stderr: ${stderrBuf}`);
  assert.equal(resp.status, 200);
  const parsed = JSON.parse(resp.body);
  assert.equal(parsed.error, undefined, `worker returned error: ${resp.body}`);
  assert.equal(parsed.value.projects[0].id, 'prj_wk000001');
  assert.deepEqual(readdirSync(unrelatedCwd), []);
});

test('package.json bin install refuses to overwrite an existing a1 command, while clean isolated prefix and npm exec work', async (t) => {
  const work = mkTempDir(t, 'a1-bin-');

  // 1. Local npm exec works inside repo checkout without global install
  const execRes = runNpm(['exec', '--no', '--', 'a1', '--version'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: 20000,
  });
  assert.equal(execRes.status, 0, execRes.stderr);
  assert.equal(execRes.stdout.trim(), `paseo-a1-mcp ${version}`);

  // 2. Collision prefix: existing `a1` binary must NOT be overwritten when installing without --force
  const collidePrefix = join(work, 'collide-prefix');
  const collideBinDir = process.platform === 'win32' ? collidePrefix : join(collidePrefix, 'bin');
  mkdirSync(collideBinDir, { recursive: true });
  const existingBin = join(collideBinDir, 'a1');
  const sentinel = '#!/bin/sh\necho EXISTING_A1_PROGRAM\n';
  writeFileSync(existingBin, sentinel, { mode: 0o755 });

  const collideInstall = runNpm(
    ['install', '-g', '--ignore-scripts', '--prefix', collidePrefix, REPO_ROOT],
    { cwd: work, encoding: 'utf8', timeout: 30000 }
  );
  assert.notEqual(collideInstall.status, 0, 'npm install -g without --force must fail on existing a1');
  assert.equal(readFileSync(existingBin, 'utf8'), sentinel, 'existing a1 binary must remain untouched');
  if (process.platform !== 'win32') {
    const sentinelRun = spawnSync(existingBin, [], { encoding: 'utf8' });
    assert.equal(sentinelRun.stdout.trim(), 'EXISTING_A1_PROGRAM');
  }

  // 3. Clean isolated prefix installs `a1` bin cleanly and launches gateway from an unrelated cwd
  const cleanPrefix = join(work, 'clean-prefix');
  mkdirSync(cleanPrefix, { recursive: true });
  const cleanInstall = runNpm(
    ['install', '-g', '--ignore-scripts', '--prefix', cleanPrefix, REPO_ROOT],
    { cwd: work, encoding: 'utf8', timeout: 30000 }
  );
  assert.equal(cleanInstall.status, 0, cleanInstall.stderr);
  const installedA1 = process.platform === 'win32' ? join(cleanPrefix, 'a1.cmd') : join(cleanPrefix, 'bin', 'a1');
  const ver =
    process.platform === 'win32'
      ? spawnSync(`"${installedA1}" --version`, { cwd: work, encoding: 'utf8', timeout: 20000, shell: true })
      : spawnSync(installedA1, ['--version'], { cwd: work, encoding: 'utf8', timeout: 20000 });
  assert.equal(ver.status, 0, ver.stderr);
  assert.equal(ver.stdout.trim(), `paseo-a1-mcp ${version}`);

  // Verify installed symlinked `a1` still works for `gateway --config-dir` from unrelated cwd
  const cfgDir = join(work, 'gw-cfg');
  const unrelatedCwd = join(work, 'unrelated');
  mkdirSync(cfgDir, { recursive: true });
  mkdirSync(unrelatedCwd, { recursive: true });
  const port = await freePort();
  writeFileSync(join(cfgDir, 'gateway.json'), JSON.stringify({ issuer: 'https://a1.example.com', listen: { port } }));
  writeFileSync(join(cfgDir, 'targets.json'), JSON.stringify({ alpha: { port: 6767, server: 'srv-a' } }));
  writeFileSync(join(cfgDir, 'owner.hash'), digest('fixture'));

  // On Windows the .cmd shim needs a shell, and killing that shell would orphan the gateway: run the installed script.
  const [cmd, ...pre] =
    process.platform === 'win32'
      ? [process.execPath, join(cleanPrefix, 'node_modules', 'paseo-a1-mcp', 'bin', 'a1.js')]
      : [installedA1];
  const child = spawn(cmd, [...pre, 'gateway', '--config-dir', cfgDir], {
    cwd: unrelatedCwd,
    env: { ...process.env, PASEO_A1_CONFIG_DIR: '' },
    stdio: 'ignore',
  });
  t.after(() => child.kill());
  assert.ok(await waitForGateway(port, child), 'installed prefix a1 gateway did not start');
  assert.deepEqual(readdirSync(unrelatedCwd), []);
});

test('a1 init interactive TTY hidden prompt does not echo secret, rejects mismatches, and fails cleanly when daemon is unreachable', async (t) => {
  const work = mkTempDir(t, 'a1-tty-');
  const unrelatedCwd = join(work, 'cwd');
  mkdirSync(unrelatedCwd, { recursive: true });

  // 1. Daemon unreachable without --daemon-server creates zero files
  const deadPort = await freePort();
  const unreachableDir = join(work, 'unreachable-cfg');
  const unreachable = await runBinAsync(
    [
      'init',
      '--config-dir', unreachableDir,
      '--issuer', 'https://a1.example.com',
      '--daemon-port', String(deadPort),
      '--owner-password-stdin',
    ],
    { cwd: unrelatedCwd, input: 'pw-123\n' }
  );
  assert.notEqual(unreachable.status, 0);
  assert.match(unreachable.stderr, /Could not auto-detect daemon serverId/);
  assert.equal(existsSync(unreachableDir), false);

  // 2. Existing runtime state dir (`state/`) prevents init
  const stateConflictDir = join(work, 'state-conflict');
  mkdirSync(join(stateConflictDir, 'state'), { recursive: true });
  const conflict = await runBinAsync(
    [
      'init',
      '--config-dir', stateConflictDir,
      '--issuer', 'https://a1.example.com',
      '--daemon-server', 'srv-1',
      '--owner-password-stdin',
    ],
    { cwd: unrelatedCwd, input: 'pw-123\n' }
  );
  assert.notEqual(conflict.status, 0);
  assert.match(conflict.stderr, /state/);
  assert.equal(existsSync(join(stateConflictDir, 'gateway.json')), false);

  // Helper for simulated TTY streams
  const makeTty = () => {
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    stdin.isTTY = true;
    stdin.isRaw = false;
    const rawModes = [];
    stdin.setRawMode = (v) => { stdin.isRaw = v; rawModes.push(v); };
    stderr.isTTY = true;
    let outStr = '';
    let errStr = '';
    stdout.setEncoding('utf8');
    stderr.setEncoding('utf8');
    stdout.on('data', (c) => { outStr += c; });
    stderr.on('data', (c) => { errStr += c; });
    return { stdin, stdout, stderr, rawModes, getOut: () => outStr, getErr: () => errStr };
  };

  // 3. Interactive TTY with mismatched owner password writes nothing and never echoes secret
  const mismatchDir = join(work, 'tty-mismatch');
  const tty1 = makeTty();
  const mismatchSecret = 'interactive-secret-alpha';
  const p1 = runInit(
    ['--config-dir', mismatchDir, '--issuer', 'https://a1.example.com', '--target', 'home', '--daemon-port', '6767'],
    {
      stdin: tty1.stdin,
      stdout: tty1.stdout,
      stderr: tty1.stderr,
      cwd: unrelatedCwd,
      probeDaemon: async () => 'srv-tty-1',
    }
  );
  // Wait briefly for promptHidden to attach listener, then feed password + wrong confirm
  setTimeout(() => tty1.stdin.write(`${mismatchSecret}\r`), 20);
  setTimeout(() => tty1.stdin.write('different-password\r'), 50);
  await assert.rejects(p1, /did not match/i);
  assert.equal(existsSync(mismatchDir), false);
  assert.ok(!tty1.getOut().includes(mismatchSecret));
  assert.ok(!tty1.getErr().includes(mismatchSecret));
  assert.ok(tty1.rawModes.includes(true) && tty1.rawModes.includes(false));

  // 4. Interactive TTY with matching password + backspace editing succeeds cleanly without echoing secret
  const okDir = join(work, 'tty-ok');
  const tty2 = makeTty();
  const okSecret = 'interactive-secret-beta';
  const p2 = runInit(
    ['--config-dir', okDir, '--issuer', 'https://a1.example.com', '--target', 'home', '--daemon-port', '6767'],
    {
      stdin: tty2.stdin,
      stdout: tty2.stdout,
      stderr: tty2.stderr,
      cwd: unrelatedCwd,
      probeDaemon: async () => 'srv-tty-2',
    }
  );
  setTimeout(() => tty2.stdin.write(`${okSecret}X\u007f\r`), 20);
  setTimeout(() => tty2.stdin.write(`${okSecret}\r`), 50);
  const code = await p2;
  assert.equal(code, 0);
  assert.ok(!tty2.getOut().includes(okSecret));
  assert.ok(!tty2.getErr().includes(okSecret));
  assert.equal(readFileSync(join(okDir, 'owner.hash'), 'utf8').trim(), digest(okSecret));
  assert.deepEqual(JSON.parse(readFileSync(join(okDir, 'targets.json'), 'utf8')), {
    home: { port: 6767, server: 'srv-tty-2' },
  });
});
