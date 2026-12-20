# Exact turn outcome: findings and proposed durable receipt

Status: proposal and synthetic proof only. Base: SDK `@getpaseo/client`
/ `@getpaseo/protocol` 0.21.1 (lockfile-pinned). Nothing here changes the daemon, the running service,
subscriptions or any real thread.

## Question

Can the bridge, after missing a live terminal event (reconnect, service restart), ask the daemon for the
immutable outcome of one exact turn?

## Answer: no, not in 0.21.1

Evidence from the pinned packages (`test/turn-receipt.test.js` › *pinned 0.21.1 evidence*, a tripwire
that fails if an SDK bump adds a turn lookup):

| Surface | What it gives | Why it is not an exact outcome |
|---|---|---|
| `timeline.subscribe` (`agent_stream`) | `turn_completed/failed/canceled` with `turnId` | SDK doc: "Delivers live events only … History may have been missed". No replay |
| `timeline.refetch` (`fetch_agent_timeline_request`) | Timeline items with `turnId` | `AgentTimelineItem` has no terminal turn type. An `error` item is not a terminal outcome |
| `waitForFinish` (`wait_for_finish_request`) | Agent-level `idle/error/permission/timeout` + snapshot + `lastMessage` | No `turnId`. It is agent state, which could come from any turn |
| Agent snapshot | `status`, `activeTurn`, `lastError`, `lastUsage` | Current state only. `lastError` is generic, not tied to a turn |
| Inbound request list | ~80 `*_request` types | None mentions a turn |

So the bridge's rule stays: **success = the live `turn_completed` for the bound `turnId`, and nothing else**.
If that event is lost and the turn is over, the outcome is `unknown`.

### Typed failure reason: not added

`turn_failed` carries `code?: string`, `error: string`, `diagnostic?: string`. `code` is a free optional
string with no documented values, and the other two are free text. Nothing in 0.21.1 qualifies as a trusted
documented code, so the bridge keeps reporting plain `failed`. It exposes and stores no code or text, and
the tests assert that.

### Quota

The only `no_quota` in 0.21.1 is a `UsageReport` *unavailable* kind: usage information is missing. It
has nothing to do with turns. Zero token/cost usage, `usage_updated`, an `error` status or a quota-sounding
`lastError` never end a watch as `failed`. A completion that reports zero usage is still `completed`.

## Synthetic proof (`npm test`, file `test/turn-receipt.test.js`)

Wire-level fake daemon, isolated temp state, injected callback. There is no real daemon or network.

- **Reconnect gap.** The connection drops (the daemon stays up), the terminal event fires with no
  subscriber, and the SDK restores the subscription. Misleading signals are present: an AI "completed
  successfully" message, `idle`, zero usage. After the grace period the watch is `unknown` and never
  `completed`. Only snapshot, timeline, subscription, queue and the single send cross the wire.
- **Reconnect before the event:** the exact event after restoration still gives `completed`.
- **Typed reason:** a `turn_failed` with a `code` gives `failed`. The event data is exactly
  `{agentId, requestId, status}`, and no code, error, diagnostic, `lastError` or task text is exposed or
  persisted.
- **Zero quota / generic error:** covered as described in the Quota section above.
- **Turn identity:**
  - A re-emitted earlier turn does not resolve the watch.
  - The same `turnId` on another agent is not even observed.
  - A request whose message the daemon never annotates with a `turnId` stays unbound. A completion
    elsewhere cannot resolve it, and it ends as `unknown`.
- **Dedup:** for one turn, completed, then failed, then (after a restart) canceled. The first exact
  outcome wins, one webhook with a stable `eventId` goes out, and a repeated `handoff_task` does not
  send again.
- **Authorization:** missing, wrong-case, altered or extended bearer → `unauthorized` and nothing is sent.
  Reads never send. A reused `request_id` with different text gives `request_id_conflict`.

A mutation check showed that the tests detect a regression: making "turn over without event" resolve as
`completed` fails 3 of them.

## Proposal: daemon-side durable terminal receipt (v1)

This is the minimal boundary that would turn `unknown` into an exact answer. It belongs to the Paseo
daemon owner and is not implemented here.

**Record:** written once, at the same point the daemon emits the terminal stream event, and persisted with
the agent:

```
TurnReceiptV1 {
  v: 1, agentId, turnId,
  outcome: "completed" | "failed" | "canceled",   // first terminal wins; never rewritten
  endedAt: ISO-8601,
  messageIds: string[],        // caller messageIds dispatched into this turn (exact binding)
  failure?: { code: FailureCodeV1 }   // only when outcome = failed; no free text
}
FailureCodeV1 = "provider_auth" | "provider_rate_limited" | "provider_quota_exhausted"
              | "provider_unavailable" | "context_limit" | "internal" | "unspecified"
```

`provider_quota_exhausted` only means that the provider itself failed this turn. Usage or quota display
state never creates or changes a receipt.

**Retention:** the last N receipts per agent (≥ 200) or ≥ 7 days. Receipts survive daemon restart and are
removed with the agent.

**API:** one read-only request, advertised as `server_info.features.turnReceipts = 1`:

```
agent.turn_receipt.get.request  { agentId, turnId? , messageId? }   // exactly one key
→ { status: "final", receipt } | { status: "not_final" } | { status: "unknown_turn" } | { status: "expired" }
```

The same authorization and agent scope apply as for timeline reads. `not_final` means the turn is still
running or queued. `unknown_turn` and `expired` are never success. The live terminal event should also
carry `receiptV: 1`, so that a client knows the receipt exists.

## Bridge fallback (compatible, after an SDK bump that exposes it)

- **Feature absent** (any 0.21.x daemon): behavior is exactly today's: the live event, otherwise
  `unknown` after the grace period.
- **Feature present:** the bridge calls `get` when it would otherwise start the grace period. That is
  when the turn is over with no stored event, after `subscription_restored`, or after a service restart.
  It also calls `get` for unbound requests, by `messageId`.
  - `final` with a matching `agentId` and `turnId`, or with the `messageId` listed: finish with that
    outcome.
  - `not_final`: keep watching.
  - `unknown_turn`, `expired`, or an error: grace, then `unknown`, as today.
- A live-observed outcome is never replaced. If a receipt disagrees with it, the first one stays and the
  bridge logs `receipt_mismatch`.
- The event payload stays `{agentId, requestId, status}`. A `reason` (FailureCodeV1) would be a new,
  separately versioned payload field. It is added only once the daemon documents the enum.
- The SDK bump keeps the lockfile and integrity pinning. The tripwire test will fail on purpose and must
  be updated together with this note.

## Next step

Decide whether to propose `TurnReceiptV1` upstream to the Paseo daemon owner. Filing it is an external
write and needs explicit approval. Until a daemon ships it, nothing more can be gained locally without
guessing. The current `unknown` is the correct ceiling.
