# Install and configure

This guide sets up the gateway on one machine, then optionally adds a worker on a second machine. All hostnames, addresses, ports and names below are placeholders: `a1.example.com`, `192.0.2.10` (a documentation-reserved address), `server-a`, `workstation`.

Requirements: Node.js 22 or newer, at least one Paseo daemon reachable on loopback (`127.0.0.1`) from the process that will talk to it, and a public HTTPS hostname for the connector.

## 1. Get the code and check it

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify
```

`npm run verify` uses a fake daemon (`test/fake-daemon.mjs`). It does not contact a real Paseo daemon, network service or your OAuth provider.

## 2. Create a runtime directory

The process reads its configuration from the **current working directory** and writes its state (`state/`, `tokens.json`) there. Create a private directory, for example `/opt/paseo-a1` on Linux or `~/Library/Application Support/paseo-a1` on macOS, with mode `0700`. The code can live anywhere, including behind a symlink.

| File | Role | Purpose |
|---|---|---|
| `gateway.json` | gateway, worker | Deployment settings. See below. |
| `targets.json` | gateway, worker | Daemons this process reaches on loopback. |
| `owner.hash` | gateway | Verifier of the owner password (SHA-256, base64url). |
| `local.key`, `local.crt`, `peer.crt` | gateway and worker, only with a worker | mTLS material. |
| `tokens.json`, `state/` | gateway, worker | Created at runtime. Keep `state/` across restarts so retries stay de-duplicated. |

### gateway.json

```json
{
  "issuer": "https://a1.example.com",
  "listen": { "host": "127.0.0.1", "port": 9477 }
}
```

- `issuer` (required for the gateway): the public HTTPS origin, with no path. The connector URL is `<issuer>/mcp`. OAuth metadata is derived from it.
- `listen` (optional): defaults to `127.0.0.1:9477`. Keep it on loopback and put a TLS reverse proxy in front.
- `worker` (optional): see [Optional worker](#optional-worker-on-a-second-machine).

Templates: [`examples/gateway.json`](../examples/gateway.json), [`examples/gateway.with-worker.json`](../examples/gateway.with-worker.json).

### targets.json

Each key is a **target name** that assistants pass as the `target` argument (lowercase letters, digits, `-` or `_`, up to 32 characters, no dots).

```json
{
  "server-a": { "port": 6767, "server": "<serverId reported by this daemon>" }
}
```

- `port`: the daemon's loopback port. The gateway connects to `ws://127.0.0.1:<port>/ws`.
- `server`: the daemon's server ID. Before every call the gateway checks that the daemon on that port reports this ID, so a restarted daemon on a different port or a wrong daemon is refused (`wrong_daemon`).
- `password` (optional): path to a file holding that daemon's password, when the daemon requires one.
- `hostCacheBinary` (optional): path to the Paseo CLI binary used by `get_usage_pools` to read its local usage cache.

Template: [`examples/targets.json`](../examples/targets.json). The Paseo daemon API itself is not documented here; check your daemon's own documentation for how to read its server ID.

### Owner password

The OAuth consent page asks for one owner password. Only its hash is stored by the gateway.

```sh
cd /path/to/runtime-dir
openssl rand -hex 32 | tee owner.password | node /path/to/paseo-a1-mcp/scripts/hash-owner-password.mjs > owner.hash
chmod 600 owner.password owner.hash
```

Keep `owner.password` in your password manager and remove the copy from the server if you do not need it there. Do not put passwords, tokens or keys in Git, logs or chat.

## 3. Run the gateway

```sh
cd /path/to/runtime-dir
node /path/to/paseo-a1-mcp/src/gateway/server.js gateway
```

Roles are `gateway` and `worker`; any other argument exits with an error. The process exits with an error if `gateway.json`, `targets.json` or `owner.hash` is missing or invalid.

For a service, use the examples as a starting point: [`deploy/gateway/paseo-a1-gateway.service.example`](../deploy/gateway/paseo-a1-gateway.service.example) (systemd) and [`deploy/gateway/Caddyfile.example`](../deploy/gateway/Caddyfile.example) (TLS reverse proxy to `127.0.0.1:9477`; use any proxy that terminates TLS and allows request bodies up to 4 MB).

## 4. Verify, then connect an assistant

- An anonymous `GET <issuer>/mcp` returns `401`.
- `<issuer>/.well-known/oauth-protected-resource` and `<issuer>/.well-known/oauth-authorization-server` return `200` JSON that names your issuer.
- Add `<issuer>/mcp` as a custom connector in a supported assistant (Claude or ChatGPT/OpenAI). Start the connection from that app, check the host list on the consent page, and approve with the owner password. The approval request expires after 5 minutes.
- After connecting, `tools/list` shows the tools and `list_projects` with a `target` returns that daemon's projects.

## Optional worker on a second machine

Use a worker when a daemon runs on a machine that the gateway should not reach directly over loopback. The worker serves its local daemon(s) to the gateway over mutual TLS (TLS 1.3, each side pins the other's certificate).

On the **worker** machine, in its runtime directory:

`gateway.json`
```json
{ "worker": { "target": "workstation", "host": "192.0.2.10", "port": 9478 } }
```

`targets.json`
```json
{ "workstation": { "port": 6767, "server": "<serverId reported by the worker's daemon>" } }
```

- `worker.host` must be an IPv4 address of the worker machine (the address it listens on). `worker.target` is the name assistants use and must have an entry in the worker's `targets.json`.
- On the **gateway**, add the same `worker` object plus `servername`, the DNS name in the worker certificate's subject alternative name. Do not list the worker target in the gateway's `targets.json`. The gateway then offers `server-a` and `workstation`.

Create one self-signed certificate on each machine (OpenSSL 1.1.1 or newer; the commands were tested with OpenSSL 3, not with the older LibreSSL shipped with macOS), then copy only the **public** certificates across:

```sh
# worker machine
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout local.key -out local.crt -days 365 -subj "/CN=worker.a1.internal" \
  -addext "subjectAltName=DNS:worker.a1.internal" -addext "extendedKeyUsage=serverAuth,clientAuth"
# gateway machine
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout local.key -out local.crt -days 365 -subj "/CN=gateway.a1.internal" \
  -addext "subjectAltName=DNS:gateway.a1.internal" -addext "extendedKeyUsage=serverAuth,clientAuth"
```

Save the worker's `local.crt` as the gateway's `peer.crt`, and the gateway's `local.crt` as the worker's `peer.crt`. Never copy a `local.key` off its machine. Renew both certificates before they expire and check both sides together.

Start the worker, then the gateway:

```sh
node /path/to/paseo-a1-mcp/src/gateway/server.js worker    # on the worker machine
node /path/to/paseo-a1-mcp/src/gateway/server.js gateway   # on the gateway machine
```

If the worker is asleep or its address changes, only calls to the worker target fail, with `unavailable` ("Worker unavailable; verify exact request before retry"). Local targets keep working. Update `worker.host` on both machines when the address changes. A macOS LaunchAgent example for the worker is in [`deploy/worker/`](../deploy/worker).

Both machines must run the same commit of this repository and Node 22 or newer.

## What was checked

The steps above were exercised on a clean copy of the file list with fake daemons only: `npm ci`, `npm run verify`, the owner-password helper, a gateway plus a worker over mTLS on loopback, the OAuth flow (consent, wrong and correct password, token), `tools/list`, calls to a local and a worker target, rejection of an unknown target, and behavior when the worker is stopped. Real Paseo daemons, a public hostname, the reverse proxy examples, systemd and LaunchAgent were not exercised.
