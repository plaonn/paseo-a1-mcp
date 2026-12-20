import { createHmac } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import https from 'node:https';
import { BlockList, isIP } from 'node:net';

/** `reason` is a fixed category; messages never contain the URL, host, address or secret. */
export class CallbackError extends Error {
  constructor(reason) {
    super(`callback refused or failed: ${reason}`);
    this.reason = reason;
  }
}

const blocked4 = new BlockList();
for (const [a, p] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]]) blocked4.addSubnet(a, p, 'ipv4');
// IPv6 is allow-by-range: only global unicast (2000::/3), minus special-purpose blocks inside it.
const global6 = new BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const blocked6 = new BlockList();
for (const [a, p] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]) blocked6.addSubnet(a, p, 'ipv6');

export function isPublicAddress(address) {
  const family = isIP(address);
  if (family === 4) return !blocked4.check(address, 'ipv4');
  if (family === 6) return !address.includes('%') && global6.check(address, 'ipv6') && !blocked6.check(address, 'ipv6');
  return false;
}

export function parseCallback(raw, allowedHosts) {
  let u;
  try {
    if (typeof raw !== 'string' || raw.length > 2048) throw new Error();
    u = new URL(raw);
  } catch {
    throw new CallbackError('invalid_url');
  }
  if (u.protocol !== 'https:' || u.username || u.password || u.port || u.hash) throw new CallbackError('invalid_url');
  if (!allowedHosts.has(u.hostname)) throw new CallbackError('host_not_allowed');
  return u;
}

/** Standard Webhooks signature over the exact body bytes. */
export function sign(secret, id, timestamp, body) {
  const key = Buffer.from(secret.slice('whsec_'.length), 'base64');
  return `v1,${createHmac('sha256', key).update(`${id}.${timestamp}.`).update(body).digest('base64')}`;
}

export function signedHeaders({ id, secrets, body, subscriptionId, now }) {
  const timestamp = String(Math.floor(now / 1000));
  return {
    'Content-Type': 'application/json',
    'webhook-id': id,
    'webhook-timestamp': timestamp,
    'webhook-signature': secrets.map((s) => sign(s, id, timestamp, body)).join(' '),
    'X-MCP-Subscription-Id': subscriptionId,
  };
}

/**
 * One POST. Each call re-validates the URL, resolves the name, refuses if ANY answer is non-public,
 * then connects to the validated address itself (no second lookup) while TLS still verifies the
 * original hostname. No pooling, no proxy agent, no redirect following. `resolve`/`request` are
 * injectable so tests never touch the network.
 */
export async function postCallback({ url, headers, body }, { allowedHosts, resolve = (h) => lookup(h, { all: true, verbatim: true }), request = https.request, timeoutMs = 10_000 }) {
  const u = parseCallback(url, allowedHosts);
  let req;
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => { req?.destroy(); reject(new CallbackError('timeout')); }, timeoutMs);
  });
  const attempt = async () => {
    let answers;
    try {
      answers = await resolve(u.hostname);
    } catch {
      throw new CallbackError('dns_failed');
    }
    if (!answers?.length || !answers.every((a) => isPublicAddress(a.address))) throw new CallbackError('address_not_allowed');
    const { address } = answers[0];
    return new Promise((done, reject) => {
      const fail = () => reject(new CallbackError('connection_failed'));
      req = request({
        protocol: 'https:', host: address, family: isIP(address), port: 443, servername: u.hostname, rejectUnauthorized: true, agent: false,
        method: 'POST', path: `${u.pathname}${u.search}`, headers: { ...headers, Host: u.hostname, 'Content-Length': Buffer.byteLength(body) },
      }, (res) => {
        const chunks = [];
        let size = 0;
        const finish = () => { done({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }); res.destroy(); };
        res.on('data', (c) => { size += c.length; if (size > 4096) finish(); else chunks.push(c); });
        res.on('end', finish);
        res.on('error', fail);
      });
      req.on('error', fail);
      req.end(body);
    });
  };
  try {
    return await Promise.race([attempt(), deadline]);
  } finally {
    clearTimeout(timer);
  }
}
