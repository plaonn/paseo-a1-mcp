import { isIPv4 } from 'node:net';
import { TARGET_RE } from './target.js';
import { loadExternalSettings } from './external-auth.js';
import { loadLabelSettings } from './labels.js';

const port = (v, fallback) => {
  const p = v ?? fallback;
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw Error('Invalid gateway.json: port');
  return p;
};

// gateway.json describes one deployment. Nothing here defaults to a real host:
// the issuer and the optional worker must be supplied by the operator.
//
//   {
//     "issuer": "https://a1.example.com",
//     "listen": { "host": "127.0.0.1", "port": 9477 },     // gateway only, optional
//     "worker": {                                           // optional second machine
//       "target": "workstation",                            // not a local target on the gateway
//       "host": "192.0.2.10", "port": 9478,                 // gateway connects here; worker listens here
//       "servername": "worker.a1.internal"                  // DNS SAN of the worker certificate
//     }
//   }
// The gateway may add "workspaceLabels" (see labels.js) as initial actor defaults.
// Workers use snapshots from the gateway and do not choose their own defaults.
export function loadSettings(raw, role) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw Error('Invalid gateway.json');
  const out = {};
  if (raw.workspaceLabels !== undefined) out.workspaceLabels = loadLabelSettings(raw.workspaceLabels);
  if (role === 'gateway') {
    const l = raw.listen ?? {};
    out.listen = { host: l.host ?? '127.0.0.1', port: port(l.port, 9477) };
    if (raw.auth !== undefined) {
      // Split deployment: a separate issuer signs tokens, this gateway only verifies them.
      if (raw.auth?.mode !== 'external') throw Error('Invalid gateway.json: auth.mode must be external');
      out.external = loadExternalSettings(raw.auth, { port: out.listen.port });
      out.issuer = out.external.issuer;
    } else {
      if (typeof raw.issuer !== 'string' || !/^https:\/\/[a-z0-9.-]+$/.test(raw.issuer))
        throw Error('Invalid gateway.json: issuer must be an https origin without a path');
      out.issuer = raw.issuer;
    }
    if (typeof out.listen.host !== 'string' || !isIPv4(out.listen.host))
      throw Error('Invalid gateway.json: listen.host must be an IPv4 address');
  }
  if (raw.worker !== undefined || role === 'worker') {
    const w = raw.worker;
    if (!w || typeof w !== 'object' || !TARGET_RE.test(w.target) || !isIPv4(w.host))
      throw Error('Invalid gateway.json: worker.target and worker.host (IPv4) are required');
    if (role === 'gateway' && !/^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/.test(w.servername ?? ''))
      throw Error('Invalid gateway.json: worker.servername is required');
    out.worker = { target: w.target, host: w.host, port: port(w.port, 9478), servername: w.servername };
  }
  return out;
}
