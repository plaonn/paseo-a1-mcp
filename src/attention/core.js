import { createHash } from 'node:crypto';
import { LIMITS, OutboxEvents, RETRY } from '../events/base.js';

export { RETRY };

export const ATTENTION_EVENT = {
  name: 'paseo.attention_required',
  description: 'An allowlisted Paseo agent is waiting for the user to answer an interactive question. Carries no question text.',
  delivery: ['webhook'],
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  payloadSchema: { type: 'object', properties: { agentId: { type: 'string' }, kind: { type: 'string', enum: ['question'] } }, required: ['agentId', 'kind'], additionalProperties: false },
};

// The exact (provider, tool name) pairs that Paseo 0.21.1 raises with kind "question".
const QUESTION_SOURCES = new Set(['claude/AskUserQuestion', 'codex/request_user_input', 'codex/request_user_input_async']);
export const isUserQuestion = (r) => r?.kind === 'question' && QUESTION_SOURCES.has(`${r.provider}/${r.name}`) && typeof r.id === 'string' && r.id.length > 0;
/** Stable across restarts and even across loss of local state. */
export const eventIdFor = (agentId, requestId) => `evt_att_${createHash('sha256').update(JSON.stringify([agentId, requestId])).digest('hex').slice(0, 32)}`;

/**
 * Subscribe/verify/unsubscribe/stop are inherited from the canary. This adds observation of the
 * allowlisted agents and a durable per-(subscription, event) outbox. An entry is sent only while
 * its request is observed as still pending, so answered questions are never announced late.
 */
export class Attention extends OutboxEvents {
  constructor(config, { daemon, ...deps } = {}) {
    super(config, deps);
    this.definition = ATTENTION_EVENT;
    this.daemon = daemon;
    this.ticking = null;
  }

  /** One observe-then-deliver pass. Never overlaps itself. */
  tick() {
    this.ticking ??= this.#tick().finally(() => { this.ticking = null; });
    return this.ticking;
  }

  async #tick() {
    if (!this.config.enabled) return;
    // With nobody subscribed (or stopped) Paseo is not read at all.
    if (!(await this.subscribers()).length) return;
    const pending = [];
    for (const agentId of this.config.allowAgents) {
      let found = null;
      let result;
      try {
        found = await this.daemon.pendingRequests(agentId);
        result = !found ? 'not_found' : found.archived ? 'archived' : 'ok';
      } catch {
        result = 'unavailable'; // unverified: send nothing, consume no attempts
      }
      const requests = result === 'ok' ? found.requests : [];
      const questions = requests.filter(isUserQuestion);
      await this.#noteObservation(agentId, result, questions.length, requests.length - questions.length);
      for (const q of questions) pending.push({ agentId, id: q.id });
    }
    if (pending.length) {
      await this.keepOutboxAlive(pending.map((q) => eventIdFor(q.agentId, q.id)));
      for (const q of pending) await this.deliver(eventIdFor(q.agentId, q.id), { agentId: q.agentId, kind: 'question' }, { occurrence: ['question', q.id] });
    }
  }

  /** Recorded only when it changes, so polling does not flood the evidence log. */
  async #noteObservation(agentId, result, questions, ignored) {
    const agent = agentId.slice(0, 8);
    const line = `${result}:${questions}:${ignored}`;
    const changed = await this.state.update((s) => {
      s.observed ??= {};
      if (s.observed[agentId] === line) return false;
      s.observed[agentId] = line;
      s.evidence.push({ at: new Date(this.now()).toISOString(), kind: 'observe', outcome: result, agent, questions, ignored_requests: ignored });
      s.evidence.splice(0, s.evidence.length - LIMITS.maxEvidence);
      return true;
    });
    if (changed) this.log({ kind: 'observe', outcome: result, agent, questions, ignored_requests: ignored });
  }
}
