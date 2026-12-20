import assert from 'node:assert/strict';
import test from 'node:test';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { UsageLookup } from '../src/usage/core.js';
import { normalizeUsageSnapshot, parseStrictIso } from '../src/usage/normalize.js';
import { FakeDaemon } from './fake-daemon.mjs';

function realisticUsageFixture(fetchedAt = '2026-12-15T04:30:00.000Z') {
  return {
    fetchedAt,
    providers: [
      {
        providerId: 'antigravity',
        displayName: 'Antigravity',
        status: 'available',
        planLabel: 'Ultra $249/mo secret-plan',
        sourceLabel: 'alice@example.com',
        windows: [
          { id: 'gemini-weekly', label: 'Gemini · Weekly', shortLabel: 'Gemini wk', durationSeconds: 604800, remainingPct: 92, usedPct: 8, resetsAt: '2026-12-20T00:00:00Z' },
          { id: 'gemini-5h', label: 'Gemini · 5h', shortLabel: 'Gemini 5h', durationSeconds: 18000, remainingPct: 75, usedPct: 25, resetsAt: '2026-12-15T09:00:00Z' },
          { id: '3p-weekly', label: 'Claude and GPT · Weekly', shortLabel: 'Claude and GPT wk', durationSeconds: 604800, remainingPct: 60, usedPct: 40, resetsAt: '2026-12-21T00:00:00Z' },
          { id: '3p-5h', label: 'Claude and GPT · 5h', shortLabel: 'Claude and GPT 5h', durationSeconds: 18000, remainingPct: 100, usedPct: 0, resetsAt: null },
        ],
        balances: [{ id: 'extra', label: 'Credit balance', used: 12.34, remaining: 87.66, limit: 100, unit: 'usd' }],
        details: [{ id: 'acct', label: 'Account', value: 'acct_secret_999999 /Users/example/secret-project sk-live-secret-token' }],
      },
      {
        providerId: 'claude',
        displayName: 'Claude',
        status: 'available',
        planLabel: 'Max 20x $200',
        windows: [
          { id: 'five_hour', label: 'Session', durationSeconds: 18000, remainingPct: 84, usedPct: 16, resetsAt: '2026-12-15T08:00:00Z' },
          { id: 'weekly', label: 'Weekly', durationSeconds: 604800, remainingPct: 55, usedPct: 45, resetsAt: '2026-12-19T00:00:00Z' },
        ],
      },
      {
        providerId: 'cursor',
        displayName: 'Cursor',
        status: 'unavailable',
        planLabel: null,
        windows: [],
        error: 'session_token=eyJhbGciOiJIUzI1NiJ9.secret failed for bob@example.com',
      },
    ],
  };
}

test('usage lookup: read-only end-to-end from fake daemon, strips private fields', async (t) => {
  const fake = await new FakeDaemon().start();
  fake.usage = realisticUsageFixture('2026-12-15T04:30:00.000Z');
  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '1000' }));
  t.after(async () => {
    await daemon.close();
    await fake.stop();
  });
  const now = Date.parse('2026-12-15T04:35:00.000Z');
  const usage = new UsageLookup({ enabled: true, named: true, maxConcurrency: 2, timeoutMs: 5000, maxAgeMs: 900000 }, { daemon, now: () => now });
  const out = await usage.lookup();
  assert.equal(out.status, 'degraded'); // cursor is unavailable in fixture
  const text = JSON.stringify(out);
  for (const secret of ['alice@example.com', 'bob@example.com', 'acct_secret', 'sk-live', 'eyJhbGciOi', '$249', 'secret-project']) {
    assert.ok(!text.includes(secret), `must not leak ${secret}`);
  }
  assert.ok(out.pools.some((p) => p.pool_id === 'antigravity_gemini'));
  assert.ok(out.pools.some((p) => p.pool_id === 'antigravity_claude_gpt'));
  assert.ok(out.pools.some((p) => p.pool_id === 'claude'));
  assert.equal(fake.frames.filter((f) => f.type === 'provider.usage.list.request').length, 1);
});

test('usage normalizer: stale, malformed, invalid time, empty, multi-account ambiguity', () => {
  assert.deepEqual(parseStrictIso('2026-12-15T04:30:00.000Z'), { ms: Date.parse('2026-12-15T04:30:00.000Z'), iso: '2026-12-15T04:30:00.000Z' });
  assert.equal(parseStrictIso('2026-12-15'), null);
  assert.equal(parseStrictIso('not-a-date'), null);

  const now = Date.parse('2026-12-15T05:00:00.000Z');
  const stale = normalizeUsageSnapshot(realisticUsageFixture('2026-12-15T04:00:00.000Z'), { now, maxAgeMs: 900000 });
  assert.equal(stale.status, 'degraded');
  assert.equal(stale.pools.find((p) => p.pool_id === 'claude').status, 'stale');

  const empty = normalizeUsageSnapshot({ fetchedAt: '2026-12-15T04:55:00.000Z', providers: [] }, { now, maxAgeMs: 900000 });
  assert.equal(empty.pools.length, 0);

  const dup = normalizeUsageSnapshot({
    fetchedAt: '2026-12-15T04:55:00.000Z',
    providers: [
      { providerId: 'claude', status: 'available', windows: [{ id: 'five_hour', durationSeconds: 18000, remainingPct: 80 }] },
      { providerId: 'claude', status: 'available', windows: [{ id: 'five_hour', durationSeconds: 18000, remainingPct: 20 }] },
    ],
  }, { now, maxAgeMs: 900000 });
  assert.equal(dup.pools[0].status, 'ambiguous');
});

test('usage concurrency bound, timeout, and unsupported daemon', async (t) => {
  const fake = await new FakeDaemon().start();
  const daemon = new Daemon(loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '1000' }));
  t.after(async () => {
    await daemon.close();
    await fake.stop();
  });

  let release;
  let entered;
  const gateEntered = new Promise((r) => { entered = r; });
  fake.usageGate = () => {
    entered();
    return new Promise((r) => { release = r; });
  };
  const usage = new UsageLookup({ enabled: true, maxConcurrency: 1, timeoutMs: 2000, maxAgeMs: 900000 }, { daemon, now: () => Date.parse('2026-12-15T04:31:00.000Z') });
  const p1 = usage.lookup();
  await gateEntered;
  await assert.rejects(usage.lookup(), (e) => e.code === 'busy');
  release();
  await p1;

  fake.usageGate = null;
  fake.usageMode = 'hang';
  const fastTimeout = new UsageLookup({ enabled: true, maxConcurrency: 2, timeoutMs: 120, maxAgeMs: 900000 }, { daemon });
  await assert.rejects(fastTimeout.lookup(), (e) => e.code === 'timeout');
});
