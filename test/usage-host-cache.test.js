import assert from 'node:assert/strict';
import test from 'node:test';
import { readHostCache, mapHostCache } from '../src/usage/host-cache.js';
import { normalizeUsageSnapshot } from '../src/usage/normalize.js';

const fmt = (t) => `2026-12-15T${t}:00.000Z`;
const now = Date.parse(fmt('10:00'));
const windows = [{ id: 'five_hour', remainingPct: 70 }, { id: 'weekly', remainingPct: 95 }];
const row = (sourceId, time) => ({
  sourceId, account: { email: 'private@example.invalid' }, successfulAt: time,
  fetchedAt: fmt('09:59'), report: { status: 'available', windows },
});
test('fixed local cache read uses per-account success time, without forcing refresh or leaking private fields', async () => {
  const cache = await readHostCache('/fixed/paseo', 1000, async (exe, args, opts) => {
    assert.equal(exe, '/fixed/paseo');
    assert.deepEqual(args, ['usage', 'ls', '--host', '127.0.0.1:6767', '--json']);
    assert.equal(opts.shell, false);
    assert.equal(opts.timeout, 1000);
    return { stdout: JSON.stringify([row('codex', fmt('09:56')), row('claude', fmt('09:30')), row('cursor', undefined)]) };
  });
  const result = normalizeUsageSnapshot(cache, { now, maxAgeMs: 900000 });
  assert.deepEqual(result.pools.map(p => [p.pool_id, p.status, p.last_successful_at]), [
    ['claude','stale',fmt('09:30')], ['codex','available',fmt('09:56')], ['cursor','invalid',null],
  ]);
  assert.ok(!JSON.stringify(result).includes('private@example.invalid'));
});
test('duplicates stay ambiguous; failed CLI never echoes stdout or stderr', async () => {
  const result = normalizeUsageSnapshot(mapHostCache([row('codex',fmt('09:57')),row('codex',fmt('09:57'))]), { now, maxAgeMs:900000 });
  assert.equal(result.pools[0].status, 'ambiguous');
  await assert.rejects(readHostCache('/fixed/paseo', 1000, async () => { throw Error('private@example.invalid'); }), /^Error: host usage cache read failed$/);
});
