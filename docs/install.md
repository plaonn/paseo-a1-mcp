# Install and configure

This guide sets up the gateway on one machine with the `a1` CLI (or manual config files), covers TLS reverse proxy and service deployment, and optionally adds a worker on a second machine. All hostnames, addresses, ports and names below are placeholders: `a1.example.com`, `192.0.2.10` (a documentation-reserved address), `server-a`, `workstation`.

Requirements: Node.js 22 or newer, at least one Paseo daemon reachable on loopback (`127.0.0.1`) from the process that will talk to it, and a **public HTTPS origin** for remote OAuth connectors (Claude, ChatGPT/OpenAI).

## 1. Get the code and check it

If a release is listed on npm as [`paseo-a1-mcp`](https://www.npmjs.com/package/paseo-a1-mcp), `npm install -g --ignore-scripts paseo-a1-mcp` installs the `a1` command; the collision rules below apply to it too. To install from a local checkout instead:

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify
```

`npm run verify` uses a fake daemon (`test/fake-daemon.mjs`). It does not contact a real Paseo daemon, network service or your OAuth provider.

### Safe local execution and optional `a1` bin install

`package.json` defines `"bin": { "a1": "./bin/a1.js" }`.

- **Run locally without installing into a global `PATH`:**
  - Inside the checkout: `npx --no-install a1 …` or `npm exec --no -- a1 …`
  - From any working directory: `/path/to/paseo-a1-mcp/bin/a1.js …`
- **Optional global `a1` install (check for command-name collisions first):**
  ```sh
  command -v a1   # macOS/Linux (Windows PowerShell: Get-Command a1)
  ```
  - If no `a1` command exists, install from the local checkout without lifecycle scripts and without `--force`:
    ```sh
    npm install -g --ignore-scripts .
    ```
  - If another `a1` binary already exists on your system, **never use `--force`**. npm will refuse (`EEXIST`) rather than overwrite it. Instead, run `/path/to/paseo-a1-mcp/bin/a1.js`, install into an isolated prefix (`npm install -g --ignore-scripts --prefix "$HOME/.local/share/paseo-a1" .` and call `"$HOME/.local/share/paseo-a1/bin/a1"`), or create a shell alias under a different name.

## 2. Initialize a private config directory

### Quick path: `a1 init` (single host)

`a1 init` uses the same runtime validators (`loadSettings`, `validateTargets`, private password file checks, SHA-256 `digest`) to create a private config directory (`0700`) with `gateway.json`, `targets.json`, and `owner.hash` (`0600`):

```sh
a1 init
```

Default config directory when `--config-dir` and `PASEO_A1_CONFIG_DIR` are omitted (never the current working directory):

- macOS: `~/Library/Application Support/paseo-a1`
- Linux: `${XDG_CONFIG_HOME:-~/.config}/paseo-a1`
- Windows: `%LOCALAPPDATA%\paseo-a1` (or `%APPDATA%\paseo-a1`)

What `a1 init` decides vs. asks you to decide:

- **Auto-detected when possible:** connects to `ws://127.0.0.1:<daemon-port>/ws` (default `6767`) to read your daemon's `serverId`. If the daemon is stopped or needs a password, `a1 init` stops without writing a placeholder so you can start Paseo, pass `--daemon-password-file <path>`, or pass `--daemon-server <serverId>`.
- **Requires your choice:**
  - `--issuer <https://host>`: the public HTTPS origin your TLS reverse proxy will serve (remote OAuth requires HTTPS; `http://` and paths are rejected).
  - `--target <name>`: target name assistants pass in tool calls (default `local`).
  - Owner password: entered via hidden prompt with confirmation, `--owner-password-stdin`, or `--owner-password-file <0600-file>`. Plaintext password CLI flags are rejected, and secrets are never printed to stdout/stderr or written in plaintext.
- **Safety checks (fail closed, no silent overwrites):**
  - Refuses to write inside any Git repository or the `paseo-a1-mcp` checkout.
  - Refuses filesystem root, `$HOME`, system temp root, symlinks, non-empty current working directory, or directories not owned by the current user.
  - Refuses to overwrite existing `gateway.json`, `targets.json`, `owner.hash`, `tokens.json`, or `state/`.
  - Supports `--dry-run` to validate inputs and inspect the planned paths without writing.

Non-interactive example (owner password piped on stdin, never in argv):

```sh
# Read password from your password manager or a private file instead of shell history
printf '%s\n' "$YOUR_OWNER_PASSWORD" | a1 init \
  --config-dir /path/to/runtime-dir \
  --issuer https://a1.example.com \
  --target server-a \
  --daemon-port 6767 \
  --owner-password-stdin
```

#### Windows

- Windows has no POSIX mode bits, so the `0600`/`0700` checks described in this guide are not performed there. `a1` does not inspect ACLs. Keep the config directory and password files inside your user profile (the default `%LOCALAPPDATA%\paseo-a1` is) and do not share those folders with other accounts.
- `hostCacheBinary` must point to a real executable; `.cmd` and `.bat` shims are not supported.
- The automated tests run on Windows against a fake daemon only. A real Paseo daemon on Windows has not been checked.

### Runtime directory layout (and manual setup)

You can also create or edit the runtime directory manually. Keep it outside Git with mode `0700`.

| File | Role | Purpose |
|---|---|---|
| `gateway.json` | gateway, worker | Deployment settings. See below. |
| `targets.json` | gateway, worker | Daemons this process reaches on loopback. |
| `owner.hash` | gateway | Verifier of the owner password (SHA-256, base64url). |
| `local.key`, `local.crt`, `peer.crt` | gateway and worker, only with a worker | mTLS material. |
| `tokens.json`, `state/` | gateway, worker | Created at runtime. Keep `state/` across restarts so retries stay de-duplicated. |

#### gateway.json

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

#### targets.json

Each key is a **target name** that assistants pass as the `target` argument (lowercase letters, digits, `-` or `_`, up to 32 characters, no dots).

```json
{
  "server-a": { "port": 6767, "server": "<serverId reported by this daemon>" }
}
```

- `port`: the daemon's loopback port. The gateway connects to `ws://127.0.0.1:<port>/ws`.
- `server`: the daemon's server ID. Before every call the gateway checks that the daemon on that port reports this ID, so a restarted daemon on a different port or a wrong daemon is refused (`wrong_daemon`).
- `password` (optional): path to a private (`0600`) owner-only file holding that daemon's password, when the daemon requires one.
- `hostCacheBinary` (optional): path to the Paseo CLI binary used by `get_usage_pools` to read its local usage cache.

Template: [`examples/targets.json`](../examples/targets.json).

#### Manual owner password hashing

The OAuth consent page asks for one owner password. Only its hash is stored by the gateway.

```sh
cd /path/to/runtime-dir
openssl rand -hex 32 | tee owner.password | node /path/to/paseo-a1-mcp/scripts/hash-owner-password.mjs > owner.hash
chmod 600 owner.password owner.hash
```

Keep `owner.password` in your password manager and remove the copy from the server if you do not need it there. Do not put passwords, tokens or keys in Git, logs or chat.

## 3. Run the gateway and add TLS

With the `a1` CLI, you can run from **any working directory**:

```sh
a1 gateway                                  # uses default OS config dir (or PASEO_A1_CONFIG_DIR)
a1 gateway --config-dir /path/to/runtime-dir
```

The existing direct Node entry point remains supported (reads from the current working directory by default, or from `--config-dir <dir>`):

```sh
cd /path/to/runtime-dir
node /path/to/paseo-a1-mcp/src/gateway/server.js gateway
```

Roles are `gateway` and `worker`; any other argument exits with an error. The process exits with an error if `gateway.json`, `targets.json` or `owner.hash` is missing or invalid.

**TLS reverse proxy (required for remote OAuth):** the gateway binds to loopback HTTP (`127.0.0.1:9477` by default). Put a TLS reverse proxy in front of it for your configured `issuer` (allowing request bodies up to 4 MB). Starting points:

- [`deploy/gateway/Caddyfile.example`](../deploy/gateway/Caddyfile.example) (TLS reverse proxy to `127.0.0.1:9477`)
- [`deploy/gateway/paseo-a1-gateway.service.example`](../deploy/gateway/paseo-a1-gateway.service.example) (systemd service)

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

Start the worker, then the gateway (either via `a1` from any directory, or directly with `node`):

```sh
a1 worker --config-dir /path/to/worker-dir      # on the worker machine
a1 gateway --config-dir /path/to/gateway-dir    # on the gateway machine
```

Or with the direct Node entry point:

```sh
node /path/to/paseo-a1-mcp/src/gateway/server.js worker    # on the worker machine
node /path/to/paseo-a1-mcp/src/gateway/server.js gateway   # on the gateway machine
```

If the worker is asleep or its address changes, only calls to the worker target fail, with `unavailable` ("Worker unavailable; verify exact request before retry"). Local targets keep working. Update `worker.host` on both machines when the address changes. A macOS LaunchAgent example for the worker is in [`deploy/worker/`](../deploy/worker).

Both machines must run the same commit of this repository and Node 22 or newer.

## What was checked

The steps above were exercised in isolated temporary directories with fake daemons only: `npm ci --ignore-scripts`, `npm run verify`, `a1 init` (auto-detecting `serverId`, safe directory/git/overwrite/secret guards), `a1 gateway --config-dir …` and `a1 worker --config-dir …` from unrelated working directories, safe `package.json` `bin` installation and `a1` name-collision non-overwrite behavior, the owner-password helper, the OAuth flow (consent, wrong and correct password, token), `tools/list`, and `list_projects`. Real Paseo daemons, a public HTTPS hostname, the reverse proxy examples, systemd and LaunchAgent were not exercised. CI (`.github/workflows/ci.yml`) runs the same test suite on Linux, macOS and Windows, and installs the packed npm tarball on each.
