# Paseo A1 MCP

<p align="center">
  <img src="assets/logo/A1-hybrid-bookman.svg" width="128" alt="A1 for Paseo logo: a cream A1 with a red Bookman subtitle on a dark rounded square. Unofficial community mark, not an official Paseo logo.">
</p>

English | [한국어](README.ko.md)

Paseo A1 MCP is an **unofficial, agent-first MCP gateway for Paseo**. It is not affiliated with or endorsed by the Paseo project, and it is separate from the MCP server built into Paseo.

**Agent first** means the primary user is an AI assistant (an OAuth-connected connector such as Claude or ChatGPT), not a person at a terminal. One connector reaches one or more Paseo hosts, and the tools are shaped for an assistant that hands off work and has to find out reliably what happened:

- One HTTPS endpoint, one owner-approved OAuth 2.1 connection (dynamic client registration, PKCE S256) for your Paseo daemon(s). Each tool takes a `target` naming the host.
- Hand off work with `create_task` and `send_followup`. Retries are idempotent by `request_id`, and delivery is reported separately from task success.
- Exact-turn tracking: `watch_turn`, `get_watch`, `get_turn` and, for the ChatGPT/OpenAI actor, webhook events (`paseo.turn_finished.<target>`, `paseo.attention_required.<target>`, `paseo.thread_event.<target>`). An outcome is `completed` only when the exact turn's live completion was observed; otherwise it is reported as `unknown`. See [turn result recovery limits](docs/turn-receipt.md).
- Pull request and CI state that Paseo already tracks for a workspace (`get_change_request`), with opt-in `paseo.change_request.<target>` events for the OpenAI actor. No separate forge poller; see [limits](docs/gateway.md#pull-request-and-ci-state).
- Read-only discovery of projects, workspaces, threads, models, agent profiles and usage, plus terminal and workspace-script control and permission responses.
- Optional separate OAuth issuer: sign in on a small public host while each gateway only verifies short-lived, audience-bound tokens ([split deployment](docs/split-issuer.md)).
- Optional second machine: a worker process on another host can be connected over mutual TLS ([setup guide](docs/install.md#optional-worker-on-a-second-machine)).

> **Security note.** The tools can start agents, run terminals and scripts, answer permission prompts and kill agents on every configured daemon. Anyone who can approve the OAuth consent page can use them. There is no per-project allow-list. Expose the gateway only behind TLS, keep the owner password secret, and read [Gateway reference](docs/gateway.md) before deploying.

## Requirements

- Node.js 22 or newer.
- A local Paseo daemon compatible with the pinned `@getpaseo/client` 0.21.6, reachable on loopback (`127.0.0.1`).
- **For remote OAuth connectors (Claude, ChatGPT/OpenAI): a public HTTPS origin** (e.g. `https://a1.example.com`) that terminates TLS and proxies to the gateway's loopback address (`127.0.0.1:9477`). The gateway itself listens on loopback HTTP only; remote OAuth requires HTTPS.

## Single-host quickstart

If a release is listed on npm as [`paseo-a1-mcp`](https://www.npmjs.com/package/paseo-a1-mcp), you can install the `a1` command directly (check `command -v a1` for a name collision first, and never pass `--force`), then go to [step 2](#2-initialize-one-host-and-start-the-gateway):

```sh
npm install -g --ignore-scripts paseo-a1-mcp
```

Otherwise, or to run the current source, clone the repository and install dependencies locally:

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify   # runs against a fake daemon; no real Paseo daemon or service is touched
```

### 1. Run `a1` locally (or install the `a1` bin safely)

`package.json` exposes the `a1` CLI via `"bin": { "a1": "bin/a1.js" }`.

- **Safest local run (no global install, never touches your `PATH`):**
  - From inside the checkout: `npx --no-install a1 …` (or `npm exec --no -- a1 …`), or
  - From any directory: `/path/to/paseo-a1-mcp/bin/a1.js …`
- **Optional `a1` command on `PATH` (check for name collisions first):**
  ```sh
  command -v a1   # macOS/Linux (Windows PowerShell: Get-Command a1)
  ```
  - If `a1` is not already taken, install from this local checkout without scripts or `--force`:
    ```sh
    npm install -g --ignore-scripts .
    ```
  - If another `a1` program already exists, **do not pass `--force`** (never overwrite an existing command). Run `/path/to/paseo-a1-mcp/bin/a1.js`, install into a separate prefix (`npm install -g --ignore-scripts --prefix "$HOME/.local/share/paseo-a1" .`), or define a differently named shell alias.

### 2. Initialize one host and start the gateway

With your local Paseo daemon running on `127.0.0.1:6767`:

```sh
a1 init
a1 gateway
```

(`npx --no-install a1 init` and `npx --no-install a1 gateway` work identically from inside the checkout.)

- `a1 init` auto-detects the local daemon's `serverId`, asks for your public HTTPS `issuer` and owner password (hidden prompt; never printed or written in plaintext), and writes `gateway.json`, `targets.json`, and `owner.hash` (`0600`) to a private OS config directory (`0700`) outside Git—never into the current working directory and never overwriting existing files.
- `a1 gateway` runs from **any working directory** using that default config directory, or pass `--config-dir <dir>` (or `PASEO_A1_CONFIG_DIR`) to pick an explicit directory.
- **Next step for remote assistants:** put a TLS reverse proxy in front of `http://127.0.0.1:9477` for your HTTPS `issuer`, then add `<issuer>/mcp` as a custom connector and approve with your owner password.

For TLS reverse proxy setup, daemon services (`systemd` / `LaunchAgent`), manual `node src/gateway/server.js gateway|worker` usage, and adding a second machine over mTLS (`a1 worker`), see [Install and configure](docs/install.md).

### Optional: separate OAuth issuer

By default the gateway signs you in and issues its own tokens; nothing changes if you keep that. If you want sign-in on a different host, or one sign-in service for several gateways, run `a1 issuer` there and set `auth.mode` to `"external"` in the gateway's `gateway.json`:

- The issuer holds the owner password hash and the signing key, and never talks to a Paseo daemon.
- The gateway holds neither. On every request it checks the token's signature, issuer, audience (its own `/mcp` URL), expiry and scope (`a1:read`, `a1:write`).
- The gateway can be published directly at `https://a1.example.com/mcp` through a reverse proxy or a named tunnel, or reached through an outbound-only tunnel.

Setup, example files and checks are in [Split deployment](docs/split-issuer.md).

## Documentation

- [Install and configure](docs/install.md): CLI options, safe local install and collision handling, TLS reverse proxy, daemon services, manual config files, optional worker on a second machine, verification.
- [Gateway reference](docs/gateway.md): authentication, tools, thread watching, stopping the service.
- [Split deployment](docs/split-issuer.md): standalone OAuth issuer (`a1 issuer`), verifying gateway, direct HTTPS or tunnel exposure, scopes, checks and revocation.
- [Turn result recovery limits](docs/turn-receipt.md): what turn monitoring and delivery receipts can and cannot confirm.
- Deployment examples live in [`deploy/`](deploy) and [`examples/`](examples). They use placeholder names and documentation-reserved addresses only.

## Status

Pre-1.0. Tool names, configuration files and state layout can still change between minor versions. Keep deployment configuration, certificates, passwords and tokens outside the repository; `.gitignore` already excludes the usual file names.

## License

[MIT](LICENSE). Third-party dependencies keep their own licenses.

### Workspace labels

When a daemon supports workspace labels, creation lifecycle and entity metadata, `create_task` attempts to label a newly created worktree workspace with the authenticated actor's default. The gateway verifies a reserved workspace ID and an operation-specific creation marker before assigning; existing workspaces, directory workspaces and unverified results are not labeled. `workspace_label` reports the separate outcome (`applied`, `failed`, `unknown`, `skipped`, or `unsupported`). If an existing catalog name has another color, the catalog color wins and the result reports the conflict. Labels are display metadata and do not grant permissions.

`list_workspaces` includes labels; its optional `label` filter matches the complete normalized name case-insensitively and reports `truncated` if its bounded scan cannot include all results. Labels are `null` when unsupported.

`get_workspace_label_default` reads the authenticated actor's gateway-wide default (a target is not required). `set_workspace_label_default` requires `name`, a supported `color`, a unique `request_id`, and the `expected_revision` returned by the read. A stale revision is rejected; retry an uncertain request with exactly the same inputs and request ID. Defaults are scoped to the authenticated actor and shared across local and remote worker targets, persist across process restarts, and affect future workspace creation only. `gateway.json` may supply initial defaults in `workspaceLabels` keyed by `dots` and `claude`; persisted settings take precedence. A lock left by an interrupted process blocks changes until the operator verifies no writer is running and removes that actor's `.lock` directory. The two actor families identify the authenticated integration, not individual assistants within that family.

The gateway passes a private, validated default snapshot to a compatible worker over mTLS. When connected to an older pre-label worker (such as A1 0.5.0), remote task creation and delivery continue without automatic labels and report `workspace_label` as `unsupported` (`worker_unsupported_protocol`), while `list_workspaces` returns `labels: null` and `label` filtering returns `unsupported`. Incompatible intermediate workers with unrecognized label protocols are refused before submission, and any unexpected label payload from a non-snapshot worker is reported as `unknown` (`worker_protocol_mismatch`) rather than `applied`. Older gateway-to-new-worker requests continue without automatic labels (`skipped`, `unsupported_protocol`). Legacy per-target default files are not merged into the new gateway-wide setting; configure the gateway default once.
