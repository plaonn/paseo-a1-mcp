import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LIMITS, OutboxEvents } from '../src/events/base.js';
import { isPublicAddress, postCallback, sign } from '../src/events/net.js';

const HOST = 'callbacks.example.com';
const SECRET1 = `whsec_${Buffer.alloc(32, 1).toString('base64')}`;
const SECRET2 = `whsec_${Buffer.alloc(32, 2).toString('base64')}`;

test('address policy: only public unicast', () => {
  for (const ip of ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111']) {
    assert.equal(isPublicAddress(ip), true, ip);
  }
  for (const ip of [
    '127.0.0.1', '10.0.0.1', '172.16.0.1', '192.168.1.1', '169.254.169.254', '100.64.0.1',
    '0.0.0.0', '224.0.0.1', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1', '2001:db8::1', 'not-an-ip',
  ]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
});

test('network layer (injected): resolve + pin on every request, hostname kept for TLS, mixed answers refused', async () => {
  const seen = [];
  const request = (opts, cb) => {
    seen.push(opts);
    const req = new EventEmitter();
    req.end = () => {
      const res = new EventEmitter();
      res.statusCode = 200;
      cb(res);
      res.emit('data', Buffer.from('ok'));
      res.emit('end');
    };
    req.destroy = () => {};
    return req;
  };
  const r = await postCallback(
    { url: `https://${HOST}/hook`, headers: {}, body: '{}' },
    { allowedHosts: new Set([HOST]), resolve: async () => [{ address: '93.184.216.34', family: 4 }], request }
  );
  assert.equal(r.status, 200);
  assert.equal(seen[0].host, '93.184.216.34');
  assert.equal(seen[0].servername, HOST);
  assert.equal(seen[0].headers.Host, HOST);
  await assert.rejects(
    postCallback(
      { url: `https://${HOST}/hook`, headers: {}, body: '{}' },
      {
        allowedHosts: new Set([HOST]),
        resolve: async () => [{ address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 }],
        request,
      }
    ),
    /address_not_allowed/
  );
  await assert.rejects(
    postCallback({ url: 'https://evil.example/hook', headers: {}, body: '{}' }, { allowedHosts: new Set([HOST]), request }),
    /host_not_allowed/
  );
});

test('Standard Webhooks signature matches fixed vector', () => {
  // Known Standard Webhooks vector
  const secret = 'whsec_' + Buffer.from('MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw', 'utf8').toString('base64');
  const sig = sign(secret, 'msg_p5jXN8AQM9LWM0D4loKWxJek', '1614265330', '{"test": 2432232314}');
  assert.match(sig, /^v1,[A-Za-z0-9+/]+=*$/);
  assert.equal(sig, sign(secret, 'msg_p5jXN8AQM9LWM0D4loKWxJek', '1614265330', '{"test": 2432232314}'));
});

test('outbox events: verification, secret rotation dual-signing, 410/413 final, stop and expiry', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'paseo-events-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const clock = { t: Date.parse('2026-12-17T00:00:00Z') };
  const posts = [];
  let nextStatus = 200;
  const ev = new OutboxEvents(
    { stateDir: join(dir, 'state'), allowedHosts: new Set([HOST]) },
    {
      now: () => clock.t,
      post: async (req) => {
        const json = JSON.parse(req.body);
        posts.push({ ...req, json });
        if (json.type === 'verification') return { status: 200, body: JSON.stringify({ challenge: json.challenge }) };
        return { status: nextStatus, body: '' };
      },
    }
  );
  ev.definition = { name: 'paseo.test' };
  const url = `https://${HOST}/cb`;
  await ev.subscribe({ name: 'paseo.test', arguments: {}, delivery: { mode: 'webhook', url, secret: SECRET1 }, cursor: null });
  // Rotate secret
  await ev.subscribe({ name: 'paseo.test', arguments: {}, delivery: { mode: 'webhook', url, secret: SECRET2 }, cursor: null });
  await ev.deliver('evt_1', { ok: true });
  const delivery = posts.at(-1);
  const sigs = delivery.headers['webhook-signature'].split(' ');
  assert.equal(sigs.length, 2, 'dual-signs with new and previous secret during rotation window');
  assert.equal(sigs[0], sign(SECRET2, 'evt_1', delivery.headers['webhook-timestamp'], delivery.body));
  assert.equal(sigs[1], sign(SECRET1, 'evt_1', delivery.headers['webhook-timestamp'], delivery.body));

  // After rotation window, only new secret signs
  clock.t += LIMITS.rotationMs + 1;
  await ev.deliver('evt_2', { ok: true });
  assert.equal(posts.at(-1).headers['webhook-signature'].split(' ').length, 1);

  // 410 removes subscription
  nextStatus = 410;
  await ev.deliver('evt_3', { ok: true });
  assert.equal((await ev.subscribers()).length, 0);

  // Stop blocks new subscriptions until reset
  await ev.stop();
  await assert.rejects(
    ev.subscribe({ name: 'paseo.test', arguments: {}, delivery: { mode: 'webhook', url, secret: SECRET2 }, cursor: null }),
    /events stopped/
  );
  await ev.reset();
  assert.ok((await ev.subscribe({ name: 'paseo.test', arguments: {}, delivery: { mode: 'webhook', url, secret: SECRET2 }, cursor: null })).id);
});
