# Paseo A1 MCP

English | [한국어](README.ko.md)

Paseo A1 MCP is an **unofficial, agent-first MCP gateway for Paseo**. It is not affiliated with or endorsed by the Paseo project, and it is separate from the MCP server built into Paseo.

**Agent first** means the primary user is an AI assistant (an OAuth-connected connector such as Claude or ChatGPT), not a person at a terminal. One connector reaches several Paseo hosts, and the tools are shaped for an assistant that hands off work and has to find out reliably what happened:

- One HTTPS endpoint, one owner-approved OAuth 2.1 connection (dynamic client registration, PKCE S256) for all your Paseo daemons. Each tool takes a `target` naming the host.
- Hand off work with `create_task` and `send_followup`. Retries are idempotent by `request_id`, and delivery is reported separately from task success.
- Exact-turn tracking: `watch_turn`, `get_watch`, `get_turn` and, for the ChatGPT/OpenAI actor, webhook events (`paseo.turn_finished.<target>`, `paseo.attention_required.<target>`, `paseo.thread_event.<target>`). An outcome is `completed` only when the exact turn's live completion was observed; otherwise it is reported as `unknown`. See [turn result recovery limits](docs/turn-receipt.md).
- Read-only discovery of projects, workspaces, threads, models, agent profiles and usage, plus terminal and workspace-script control and permission responses.
- Optional second machine: a worker process on another host is reached over mutual TLS, so one gateway can front daemons that are not on the gateway machine.

> **Security note.** The tools can start agents, run terminals and scripts, answer permission prompts and kill agents on every configured daemon. Anyone who can approve the OAuth consent page can use them. There is no per-project allow-list. Expose the gateway only behind TLS, keep the owner password secret, and read [Gateway reference](docs/gateway.md) before deploying.

## Requirements

- Node.js 22 or newer.
- At least one Paseo daemon compatible with the pinned `@getpaseo/client` 0.21.6, reachable on loopback from the machine that runs the process.
- For the connector: a public HTTPS hostname that proxies to the gateway (a reverse proxy example is included).

## Install

```sh
git clone https://github.com/plaonn/paseo-a1-mcp.git
cd paseo-a1-mcp
npm ci --ignore-scripts
npm run verify   # runs against a fake daemon; no real Paseo daemon or service is touched
```

Then follow [Install and configure](docs/install.md). In short, create a private runtime directory containing `gateway.json`, `targets.json` and `owner.hash` (templates are in [`examples/`](examples)), and run:

```sh
node src/gateway/server.js gateway   # OAuth gateway: reaches local daemons, optionally a worker
node src/gateway/server.js worker    # optional: serves one daemon to the gateway over mTLS
```

## Documentation

- [Install and configure](docs/install.md): runtime files, owner password, reverse proxy, optional worker with mTLS, verification.
- [Gateway reference](docs/gateway.md): authentication, tools, thread watching, stopping the service.
- [Turn result recovery limits](docs/turn-receipt.md): what turn monitoring and delivery receipts can and cannot confirm.
- Deployment examples live in [`deploy/`](deploy) and [`examples/`](examples). They use placeholder names and documentation-reserved addresses only.

## Status

Pre-1.0. Tool names, configuration files and state layout can still change between minor versions. Keep deployment configuration, certificates, passwords and tokens outside the repository; `.gitignore` already excludes the usual file names.

## License

[MIT](LICENSE). Third-party dependencies keep their own licenses.
