import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';

test('private optional password and redacted rejection', (t) => {
  const d = mkdtempSync(join(tmpdir(), 'paseo-pass-fixture-'));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  const path = join(d, 'password'), value = 'synthetic-secret';
  const env = { PASEO_BRIDGE_DAEMON_PASSWORD_FILE: path };
  assert.equal(loadConfig({}).daemonPassword, undefined);
  writeFileSync(path, value + '\n', { mode: 0o600 });
  const config = loadConfig(env);
  assert.equal(config.daemonPassword, value);
  assert.ok(!JSON.stringify(config).includes(value));
  if (process.platform !== 'win32') {
    chmodSync(path, 0o644);
    assert.throws(() => loadConfig(env), (e) => !e.message.includes(value) && e.message.includes('owner-only'));
    chmodSync(path, 0o600);
  }
  const symlink = join(d, 'link');
  symlinkSync(path, symlink);
  assert.throws(() => loadConfig({ PASEO_BRIDGE_DAEMON_PASSWORD_FILE: symlink }));
  writeFileSync(path, value + '\nextra');
  assert.throws(() => loadConfig(env));
});
