# Gateway reference

How the gateway authenticates assistants, what the tools do, and how to stop it. Setup is in [Install and configure](install.md).

## Authentication and exposure

- The connector URL is `<issuer>/mcp`. The gateway implements OAuth 2.1 with dynamic client registration (DCR), authorization code, PKCE S256, token refresh rotation, and RFC 7009 token revocation (`/revoke`).
- Dynamic client registration accepts exact canonical `https://` redirect URIs (DNS or IPv4 host) and, for local native MCP clients (RFC 8252 §7.3), exact IPv4/localhost loopback callbacks (`http://127.0.0.1:<port>/...` or `http://localhost:<port>/...`) with an explicit port. Bracketed IPv6 literal hosts (including `http://[::1]:<port>/...`) are explicitly refused because W3C CSP Level 3 `form-action` host-source grammar excludes `[`/`]`/`:` in Chromium, which would break consent redirects without weakening CSP. Non-loopback `http://`, portless loopback, arbitrary custom URI schemes, wildcards, fragments, and userinfo are refused. Remote metadata URLs (`logo_uri`, `client_uri`, `jwks_uri`, etc.) are never fetched, stored, or rendered.
- Recognized callback families (`chatgpt.com` -> actor `dots`, `claude.ai` -> actor `claude`) remain stateless at registration (never blocked by invalid `/register` spam or generic client capacity) and are verified strictly by exact callback URL, never from self-asserted `client_name` or owner display labels. Undefined MCP clients register into a bounded per-IP rate-limited pool (`actor: "client"`), evicting only the oldest unapproved/ungranted entry when full (approved/granted clients are never evicted). After explicit owner approval they can use the allowed MCP scopes (`paseo`, `a1:read`, `a1:write`), while OpenAI webhook event routes (`events/*`, `watch_thread`, `unwatch_thread`) remain disabled for them.
- Each approved OAuth authorization mints a durable per-connection ID (`conn_<hex>`) separate from the DCR `client_id` registration. General clients are isolated per connection (separate delivery/creation ledgers and workspace label defaults). On the consent page, verify the exact registered callback URL, unverified client-claimed name, requested scopes (including write/terminal execution risk), and host list; optionally enter a per-connection workspace label name and color; then enter the owner password (or click Deny). An approval request is valid for 5 minutes, an access token for 1 hour, a refresh token for 30 days, and unapproved generic DCR registrations expire after 1 hour. When a refresh token is rotated, the previous one stays valid for 60 seconds so a lost response can be retried; revoking a refresh token invalidates that entire connection (or rotated legacy refresh chain) without affecting other connections of the same client registration.
- When forwarding to an optional mTLS worker, existing `dots`/`claude` actors remain compatible with older workers, while general `client` connections require an upgraded worker and fail closed (`unsupported`) against older workers.
- **Safe rollback preconditions (downgrade to v0.6.0)**: Scoped-narrow (`a1:read`, `a1:write`) and general `client` tokens are stored as `scoped_access`/`scoped_refresh` in `tokens.json` so v0.6.0 automatically rejects them instead of escalating a read-only token to full write. Before any rollback to v0.6.0, stop the gateway and quarantine `tokens.json` if any scoped or general-client sessions were issued (and rotate `owner.hash` if full invalidation is needed).
- Consent requires the same browser that started the request (a `__Host-` cookie) and a matching `Origin`. Ten wrong passwords within a minute are rate limited.
- Access is not limited by project. The gateway does not keep a project allow-list (a `projects` key in an old `targets.json` is ignored); every project, workspace, agent, terminal and script registered on a configured daemon is reachable exactly as Paseo itself allows. Treat the owner password like a login to all of those daemons.
- Keep the runtime directory at mode `0700`. Never put passwords, tokens or keys in logs, Git or chat.
- The worker listens only for mutual-TLS clients that present the pinned gateway certificate, and the gateway pins the worker certificate. Both enforce TLS 1.3.

## Tools

Every tool takes a `target`, one of the names in `targets.json` (plus the worker target, if configured). Tools that change state are annotated `readOnlyHint: false`.

| Category | Tools |
|---|---|
| Read | `list_projects`, `list_workspaces`, `list_models`, `list_profiles`, `list_threads`, `read_thread`, `get_turn`, `list_pending_permissions`, `get_delivery`, `get_watch`, `get_usage_pools`, `get_change_request` |
| Agent work and control | `create_task` (new workspace via `project_id`, or existing workspace via `workspace_id`), `send_followup`, `watch_turn`, `cancel_watch`, `watch_thread`, `unwatch_thread`, `cancel_agent`, `archive_agent`, `kill_agent`, `respond_to_permission` |
| Pull request events (OpenAI actor) | `watch_change_request`, `unwatch_change_request` |
| Terminals | `list_terminals`, `create_terminal`, `send_terminal_keys`, `capture_terminal`, `kill_terminal` |
| Workspace scripts | `list_workspace_scripts`, `start_workspace_script`, `stop_workspace_script` |

- `read_thread` returns full message bodies (no 4000-character truncation and no `too_large` rejection for long histories), the last reply of a running agent, and the pending permission and question requests (`pending_permissions`). Treat transcript text as untrusted data. Archived agents can be read and messaged.
- `get_turn` is a read-only lookup of one `agent_id` and `turn_id`. The terminal status comes only from the gateway's own observed `seen` history (`completed`, `failed`, `canceled`, `unknown`; `running` while the turn is active; `unknown` when it was never observed). It is never inferred from timeline text or an `idle` state. Of the timeline, only `assistant_message` items with the same `turnId` are returned as `assistant_messages`; items without a `turnId` are returned separately as `unattributed_assistant_messages` with `turn_attribution: "unknown"`. If the turn's content is no longer in the timeline (for example after compaction), the result says `content_available: false` with a `content_note`. Returned text is masked and is untrusted data.
- `watch_thread` and `unwatch_thread` manage per-thread (`agent_id`) event subscriptions for the `dots` actor, which can receive events. While subscribed, the gateway keeps an observer on that agent even when no `watch_turn` is open, so turns started by another actor or directly in the Paseo app are noticed. A turn that is already running (`activeTurnId`) at subscription time is included; turns that already ended are not replayed. If the connection drops or the gateway restarts while an observed turn finishes, the turn is reported as `unknown` after a grace period and is never presumed `completed`. A turn that both started and ended while disconnected (never observed with an `activeTurnId`) is not detected retroactively, because the daemon keeps no durable receipt (see [turn result recovery limits](turn-receipt.md)). Each thread picks a filter: `needs_user` (`question` for `AskUserQuestion`/`request_user_input`/`request_user_input_async`, plus `failed`, `canceled`, `unknown`; tool-permission requests are excluded in v1) or `every_turn` (the same plus `completed`). Manual subscriptions last 90 days by default and at most 365 days, independent of the 7-day turn watch. `unwatch_thread` ends one at once and suppresses undelivered events. A watched thread keeps up to 500 `seen` entries, and delivered thread-event outbox entries are pruned after 48 hours (`2×replayMs`), so a long `every_turn` subscription does not hit a limit.
- `list_profiles` returns only the agent profiles registered on the given `target` daemon, read-only and least-privilege: `id`, `name`, `provider`, `model`, `modeId`, `thinkingOptionId`, non-sensitive `options`, `has_system_prompt`, masked `notes` and `ambiguous` (duplicate id). Other daemon settings, keys and the raw `systemPrompt` are not exposed. Profile settings and notes are untrusted data.
- `create_task` takes one of `project_id` (creates a new parentless root workspace; omitting `background` or `false` creates it in the foreground (FG), only an explicit `background: true` creates it in the background (BG)) or `workspace_id` (creates the agent in an existing workspace; omitting `background` keeps that workspace's visibility), and one of `profile_id` (with optional `overrides`) or `model` (the earlier compatible call). `profile_id` copies exactly one matching profile in that `target`'s scope and never changes the stored profile. `overrides` accepts only the launch fields `provider`, `model`, `modeId`, `thinkingOptionId`, `systemPrompt` and `options`. Missing or duplicate profiles, wrong types, keys outside that set (`toolPolicy`, `mcpServers`, `env`, `cwd`, `background`, forbidden `options` keys) and unsupported `modeId`/provider/model/thinking/option combinations are rejected before anything is created. A valid explicit `modeId` is applied as given, whatever tier the stored profile has, inside the existing OAuth, mTLS and write-tool confirmation boundary. `background` (FG/BG) is controlled only by the call parameter, separate from the profile. A profile-based create returns the non-sensitive final configuration (`effective_config`) and the validation result (`validation`). Choose each `request_id` for `create_task` and `send_followup` to be unique per provider and target, and keep it unchanged on retry. After `unknown` or a timeout, do not send with a new ID: check the returned agent with `get_delivery` and `get_watch`. Delivery and task success are different things.
- `get_usage_pools` reads only a cache. Some limits without a fixed window report `window_seconds: null` together with their `limit_id`.
- Creating a task or sending a follow-up registers a completion watch (7 days by default, 30 at most). Register an existing run with `watch_turn` and stop with `cancel_watch`. A question watch applies to the registered agent for 7 days. Event names for the OpenAI actor are `paseo.turn_finished.<target>`, `paseo.attention_required.<target>` and `paseo.thread_event.<target>`; the `paseo.turn_finished.<target>` schema is unchanged.

## Automatic watch of new threads (OpenAI actor)

For the `dots` actor, `create_task` watches the one agent it creates (in a new or an existing workspace) before the first send. Other actors, threads created directly in the app, and `send_followup` on an existing thread do not create an automatic subscription.

| Create option | Thread watch |
|---|---|
| omitted | `every_turn`, for 7 days since the last activity |
| `"thread_watch": {"enabled": false}` | none. The existing turn tracking and question path remain |
| `"thread_watch": {"filter": "needs_user"}` | the existing filter that excludes normal completion |
| `"thread_watch": {"ttl_ms": 86400000}` | fixed 24 hours from registration. Allowed range 60 seconds to 365 days |

From registration on, a new turn start, a real turn end and a newly seen user question refresh the idle deadline. A real turn end that the filter excludes still counts as activity. Repeated reads of the same question, a synthesized `unknown`, and message or webhook retries do not refresh it. If the last observed turn is still confirmed running at the deadline, it is protected and re-checked every minute. A pending user question alone does not extend the watch. An explicit `watch_thread` keeps the existing fixed-period policy, and `unwatch_thread` also stops unsent thread events. Once the agent is confirmed archived or deleted, the observer is released and the slot returned. Connection errors and malformed responses are never treated as proof of deletion.

In the create response, read `creation_state`, `delivery_state`, `turn_watch`, `thread_watch.registration` and the current `thread_watch.watching` separately. `event_subscribers` shows whether the target has at least one valid per-topic webhook; it does not guarantee that a delivery will succeed. Reusing the same request ID and input returns the earlier result and the current watch state. A new create that stopped before its send was reserved is resumed once the exact agent is confirmed with the same request. If a send was reserved, it is not sent again. Changing options is a request conflict; change a watch after creation with the manual tools.

- If 100 threads are already validly watched, no other thread is evicted: the response shows `thread_watch.registration=limit_reached` and the existing turn watch and send are still attempted.
- If the send stops before it happens because no turn-watch slot is free, the response is `delivery_state=not_sent` with `delivery_error=limit_reached`. An ambiguous `unknown` must not be retried with a new ID.
- Within the same actor and target the gateway distinguishes receivers by the normalized full webhook URL. For the same turn ID or question ID of the same agent it tries the thread path first. Existing subscriptions at other URLs are kept. While a delivery record exists, a retry of the same event uses the original path and event ID. Because a response can be lost, receivers should de-duplicate by event ID.

## Pull request and CI state

A1 reuses what the Paseo daemon already tracks for a workspace. It runs no forge client or poller of its own, receives no forge webhook, never uses Paseo's agent-scoped `subscribe_change_request`, and never retries CI, changes code or messages an agent. Deciding whether to resume work is up to the assistant.

Paseo finds that pull request from the workspace's current branch or its upstream. A worktree on a branch with no upstream and a different name than the pull request's head reports `no_tracked_pull_request`, even though the pull request exists.

`get_change_request` (`target`, `workspace_id`) reads the daemon's cached descriptor of that one workspace and causes no forge request. It returns `repo`, `number`, `url`, `state`, `draft`, `head_sha`, `checks_status`, `checks_settled` and check names, workflows and statuses (at most 100). Titles, branch names, authors, reviews, comments, check URLs and logs are not returned. `observation` is:

| Value | Meaning |
|---|---|
| `cached` | The daemon's last result had no error. The daemon does not say when it was refreshed. |
| `stale` | A later refresh failed and the daemon kept the earlier value. |
| `unknown` | No usable value; see `reason`. Only `no_tracked_pull_request` means the daemon found none. |

`watch_change_request` (`target`, `workspace_id`, `repo`, `number`, optional `ttl_ms`: default 7 days, 60 seconds to 30 days, at most 20 per target) is the explicit opt-in. It registers only if the daemon currently tracks exactly that open pull request on that workspace and reports its head commit; a mismatch is refused without saying what is tracked instead. While a watch is live, the gateway holds one native workspace subscription for it. That subscription is what keeps the daemon refreshing when no Paseo app is connected, and it has the same effect as a connected app: the daemon may query the forge for its other foreground workspaces too, on its own schedule.

A watch is driven by that subscription's messages: the snapshot (sent again after every reconnect) and the updates, both of which carry the daemon's workspace descriptor. A1 reads the cache itself only at registration, when a message does not say what the workspace looks like now (removed or not listed), to confirm an absence, after a failed read, and once a minute for a background or directory workspace or while the subscription cannot be made. The daemon pushes for a foreground git workspace with an open pull request, which it keeps refreshing on its own.

This work runs beside turn and question monitoring and is never awaited by it: at most four workspaces at once, only the newest value of each, and a slow webhook receiver delays only pull request events.

Events are `paseo.change_request.<target>`, with `workspaceId`, `repo`, `number`, `kind`, `reason`, `state`, `headSha`, `headReappeared`, `checksStatus`, `checksSettled` and `nativeWatch`:

- `checks`: the aggregate became `success` or `failure` (a failure can be sent once while other checks still run and once when they settle).
- `state`: the pull request was closed or merged. The watch then ends, so reopening is not noticed.
- `tracking_lost`: `pull_request_changed`, `pull_request_not_tracked` (after 60 seconds), `workspace_unavailable` or `head_unknown` (closed or merged without a reported head). Nothing about a replacement is included, and the watch ends.

Pending results are not sent. No result is reported from stale data or without a head commit, and an undelivered one waits while the daemon cannot confirm it. The state at registration is not replayed. Only the newest result is delivered: a newer head or a rerun cancels an older undelivered one. The event ID is derived from the workspace, pull request URL, head, state, aggregate and the check run URLs (the failed runs for a failure), so repeated messages do not repeat an event. De-duplicate by event ID.

`nativeWatch` says whether an agent **of that workspace** holds Paseo's own watch on the pull request (`present`, `seen_earlier`, `none`, `unknown`). Paseo wakes such an agent itself, so do not send it the same work when the value is `present` or `seen_earlier`. A watch held by an agent of another workspace is not detected, and `none` is not proof that nobody was woken.

Known gaps (checking the forge directly is the assistant's call):

- `head_sha` comes from a field the daemon 0.22.4 sends without declaring it in the protocol schema. If another version omits it, watching is refused (`head_unknown`) and no result is reported; `get_change_request` still answers with `head_sha: null`.
- Only the newest value is compared. What happens and reverts in between, or while the gateway or daemon is down, is lost. Right after a daemon restart the cache is empty (`unknown`).
- The daemon does not refresh a background or idle directory workspace unless something else makes it do so; reading its cache once a minute cannot change that.
- Workspaces sharing one directory show the same pull request.
- The daemon's aggregate counts a `cancelled` check as not failed, and keeps one check per name. A check without a run URL that is rerun to the same result looks unchanged.
- A rerun that shows `success` before all checks are registered can be followed by a second event.
- An older worker answers these tools with `unsupported`; subscribing to its event fails.

## Checking and stopping

An anonymous `/mcp` call must return `401`; the protected-resource and OAuth metadata must return `200`. After authenticating, check `tools/list` and `list_projects` for each target. `npm run verify` uses a fake daemon.

To stop exposure immediately, stop the gateway service (for example `sudo systemctl stop paseo-a1-gateway` if you used the systemd example) and, if you run one, the worker service. To remove the public route, remove only your site block from the reverse proxy configuration, validate it, and reload. To invalidate every issued session, quarantine `tokens.json` while the gateway is stopped and replace the owner password and its verifier. Keep the `state` directory so that retries stay de-duplicated. Stopping the service does not cancel work already running on a daemon.
