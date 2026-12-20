import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadConfig } from '../src/config.js';
import { Daemon } from '../src/daemon.js';
import { Store } from '../src/store.js';
import { Tools } from '../src/tools.js';
import { agentSnapshot, assistantMsg, FakeDaemon, userMsg } from './fake-daemon.mjs';

const W1 = 'wks_allowed00000001';
const W2 = 'wks_other000000002';
const A1 = 'agent-aaaa-000000001'; // W1 running
const A2 = 'agent-aaaa-000000002'; // W1 idle
const B1 = 'agent-bbbb-000000001'; // W2 idle
const REQ = (n) => `req-${String(n).padStart(8, '0')}`;

async function setup(t, { allowAll = true, env = {} } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'pmb-tools-'));
  const fake = await new FakeDaemon().start();
  fake.agents = [agentSnapshot(A1, W1, 'running'), agentSnapshot(A2, W1, 'idle'), agentSnapshot(B1, W2, 'idle')];
  fake.timelines = {
    [A1]: [userMsg('u0', 'm0'), assistantMsg('a1', 'm1'), userMsg('u2', 'm2'), assistantMsg('a3 partial', 'm3')],
    [A2]: [
      userMsg('hello', 'x0'),
      { type: 'reasoning', text: 'SECRET-REASONING' },
      { type: 'tool_call', callId: 'c1', name: 'Shell', detail: { type: 'unknown', input: { command: 'cat /Users/secret/.ssh/id_rsa' }, output: null }, status: 'completed', error: null },
      assistantMsg('see /Users/secret/proj/file.txt token=sk-abcdefghijklmnopqrstuv and ghp_abcdefghijklmnopqrstuvwxyz0123', 'x1'),
    ],
    [B1]: [userMsg('private B', 'b0')],
  };
  const stateFile = join(dir, 'deliveries.json');
  const config = {
    ...loadConfig({ PASEO_BRIDGE_DAEMON_URL: fake.url, PASEO_BRIDGE_STATE_FILE: stateFile, PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '3000', ...env }),
    allowAll,
  };
  const daemon = new Daemon(config);
  const store = new Store(stateFile);
  const tools = new Tools(config, store, daemon);
  t.after(async () => {
    await daemon.close();
    await fake.stop();
    rmSync(dir, { recursive: true, force: true });
  });
  return { fake, daemon, store, tools, stateFile, config };
}

test('config: daemon URL must be loopback ws://…/ws', () => {
  for (const bad of ['ws://example.com:6767/ws', 'wss://127.0.0.1:6767/ws', 'ws://127.0.0.1:6767/other', 'ws://user:pw@127.0.0.1:6767/ws', 'ws://127.0.0.1:6767/ws?token=x', 'not a url']) {
    assert.throws(() => loadConfig({ PASEO_BRIDGE_DAEMON_URL: bad }), bad);
  }
  assert.equal(loadConfig({}).daemonUrl, 'ws://127.0.0.1:6767/ws');
});

test('reads include full messages (>4000 chars not truncated), pending permission details, and archived agents', async (t) => {
  const { fake, tools } = await setup(t);
  const longText = 'L'.repeat(12000);
  fake.timelines[A2].push(assistantMsg(longText, 'x2'));
  fake.agents.find((a) => a.id === A2).pendingPermissions = [
    { id: 'perm_1', provider: 'claude', name: 'Bash', kind: 'tool', title: 'Run command', input: { command: 'ls -la' } },
  ];
  fake.agents.find((a) => a.id === A2).archivedAt = '2026-12-17T00:00:00Z';

  // Archived agent hidden by default, shown when include_archived=true
  assert.deepEqual((await tools.list_threads()).threads.map((x) => x.id).sort(), [A1, B1]);
  assert.deepEqual((await tools.list_threads({ include_archived: true })).threads.map((x) => x.id).sort(), [A1, A2, B1]);

  // Archived agent can still be read, full >4000 char text preserved, pending permissions exposed
  const r = await tools.read_thread({ agent_id: A2 });
  assert.equal(r.messages.at(-1).text, longText);
  assert.equal(r.messages.at(-1).truncated, false);
  assert.equal(r.thread.pending_approval, true);
  assert.equal(r.thread.archived_at, '2026-12-17T00:00:00Z');
  assert.equal(r.pending_permissions.length, 1);
  assert.equal(r.pending_permissions[0].id, 'perm_1');
  assert.deepEqual(r.pending_permissions[0].input, { command: 'ls -la' });

  // Redaction still scrubs secrets and reasoning/tool_call entries are excluded
  const s = JSON.stringify(r.messages);
  for (const bad of ['SECRET-REASONING', 'id_rsa', 'sk-abcdefghijklmnop', 'ghp_abcdef']) assert.ok(!s.includes(bad), bad);
});

test('long history (>5000 entries) reads cleanly from tail and pages backward/forward without too_large', async (t) => {
  const { fake, tools } = await setup(t);
  fake.timelines[A2] = Array.from({ length: 5500 }, (_, i) => (i % 2 ? assistantMsg(`m${i}`, `id${i}`) : userMsg(`m${i}`, `id${i}`)));
  const tail = await tools.read_thread({ agent_id: A2, limit: 3 });
  assert.deepEqual(tail.messages.map((m) => m.text), ['m5497', 'm5498', 'm5499']);
  assert.equal(tail.has_earlier, true);
  assert.equal(tail.has_more, false);
  assert.ok(tail.prev_cursor);
  // Only fetched 1 tail page instead of walking all 5500 entries!
  assert.equal(fake.frames.filter((f) => f.type === 'fetch_agent_timeline_request').length, 1);

  // Page backward with prev_cursor
  const earlier = await tools.read_thread({ agent_id: A2, before: tail.prev_cursor, limit: 3 });
  assert.deepEqual(earlier.messages.map((m) => m.text), ['m5494', 'm5495', 'm5496']);
  assert.equal(earlier.has_more, true);

  // Append and page forward with next_cursor
  fake.timelines[A2].push(userMsg('m5500', 'id5500'), assistantMsg('m5501', 'id5501'));
  const newer = await tools.read_thread({ agent_id: A2, after: tail.next_cursor, limit: 1 });
  assert.deepEqual(newer.messages.map((m) => m.text), ['m5500']);
  assert.equal(newer.has_more, true);
  const newest = await tools.read_thread({ agent_id: A2, after: newer.next_cursor });
  assert.deepEqual(newest.messages.map((m) => m.text), ['m5501']);
  assert.equal(newest.has_more, false);

  // Rewrite or wrong agent invalidates cursor
  await assert.rejects(tools.read_thread({ agent_id: A1, after: tail.next_cursor }), (e) => e.code === 'cursor_invalid');
  fake.timelines[A2].splice(5490, 1);
  await assert.rejects(tools.read_thread({ agent_id: A2, after: tail.next_cursor }), (e) => e.code === 'cursor_invalid');
});

test('running agent: trailing assistant message IS shown, and next_cursor safely re-reads it until done', async (t) => {
  const { fake, tools } = await setup(t);
  const r1 = await tools.read_thread({ agent_id: A1 });
  assert.deepEqual(r1.messages.map((m) => m.text), ['u0', 'a1', 'u2', 'a3 partial']);
  assert.equal(r1.partial_assistant_message_withheld, false);
  assert.equal(r1.running_assistant_message_partial, true);
  assert.ok(r1.next_cursor);

  // Assistant finishes growing its reply and stops running
  fake.timelines[A1][3] = assistantMsg('a3 full completed answer', 'm3');
  fake.agents.find((a) => a.id === A1).status = 'idle';
  const r2 = await tools.read_thread({ agent_id: A1, after: r1.next_cursor });
  assert.deepEqual(r2.messages.map((m) => m.text), ['a3 full completed answer']);
  assert.equal(r2.running_assistant_message_partial, false);

  // Now next_cursor is past m3, so next poll returns empty
  const r3 = await tools.read_thread({ agent_id: A1, after: r2.next_cursor });
  assert.deepEqual(r3.messages, []);
});

test('send_followup: identity-before-send, deduplication, conflict, large prompt (>8000 chars), exact-ID reconciliation', async (t) => {
  const { fake, tools, stateFile } = await setup(t);
  const bigPrompt = 'P'.repeat(20000);
  const first = await tools.send_followup({ agent_id: A2, request_id: REQ(1), text: bigPrompt });
  assert.equal(first.delivery_state, 'accepted_queued');
  assert.equal(first.deduplicated, false);
  assert.equal(fake.sends.length, 1);

  // Exact retry deduplicates without second send
  const retry = await tools.send_followup({ agent_id: A2, request_id: REQ(1), text: bigPrompt });
  assert.equal(retry.deduplicated, true);
  assert.equal(fake.sends.length, 1);

  // Conflict on different text
  await assert.rejects(tools.send_followup({ agent_id: A2, request_id: REQ(1), text: 'other' }), (e) => e.code === 'request_id_conflict');

  // Reconcile via queue then timeline
  assert.equal((await tools.get_delivery({ request_id: REQ(1) })).evidence, 'queue');
  fake.deliver(A2, first.message_id);
  const delivered = await tools.get_delivery({ request_id: REQ(1) });
  assert.equal(delivered.delivery_state, 'delivered_confirmed');
  assert.equal(delivered.evidence, 'timeline');

  // Ledger never stores raw prompt text
  assert.ok(!readFileSync(stateFile, 'utf8').includes(bigPrompt));
});
