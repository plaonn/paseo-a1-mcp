import { mkdirSync, readFileSync, renameSync, writeFileSync, openSync, fsyncSync, closeSync } from 'node:fs';
import { dirname } from 'node:path';

/**
 * Durable delivery ledger (single bridge process per state file). Records hold only a payload
 * hash, never the message text. A record (with its daemon message ID) is written ("sending")
 * BEFORE the SDK send. A record still "sending" when the process (re)starts means the outcome is
 * unknown -> "unknown" (it keeps its message ID, so exact-ID evidence can still resolve it).
 * Records without origin "sdk" are legacy CLI-era records (version 1 ledgers): they are never
 * re-sent. No code path ever re-sends an existing record.
 */
export class Store {
  constructor(file) {
    this.file = file;
    this.records = {};
    this.chain = Promise.resolve();
    mkdirSync(dirname(file), { recursive: true });
    try {
      const data = JSON.parse(readFileSync(file, 'utf8'));
      this.records = data.records ?? {};
    } catch (e) {
      if (e.code !== 'ENOENT') throw new Error('delivery ledger unreadable; refusing to start (fail closed)');
    }
    let changed = false;
    for (const r of Object.values(this.records)) {
      if (r.state === 'sending') {
        r.state = 'unknown';
        r.reason = 'bridge restarted while send was in flight; outcome unknown until exact-ID evidence is found';
        r.updatedAt = new Date().toISOString();
        changed = true;
      }
    }
    if (changed) this.#persist();
  }

  #persist() {
    const tmp = `${this.file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify({ version: 2, records: this.records }, null, 1), { mode: 0o600 });
    const fd = openSync(tmp, 'r+'); // Windows refuses fsync on a read-only handle
    fsyncSync(fd);
    closeSync(fd);
    renameSync(tmp, this.file);
  }

  /** Serialise critical sections. */
  #locked(fn) {
    const run = this.chain.then(fn);
    this.chain = run.catch(() => {});
    return run;
  }

  get(requestId) {
    const r = this.records[requestId];
    return r ? { ...r } : null;
  }

  reserve(requestId, fields) {
    return this.#locked(() => {
      const ex = this.records[requestId];
      if (ex) {
        return ex.payloadHash === fields.payloadHash && ex.agentId === fields.agentId ? { kind: 'existing', record: { ...ex } } : { kind: 'conflict' };
      }
      const now = new Date().toISOString();
      // origin 'sdk' + messageId are fixed here, in the same durable write that precedes any send.
      const rec = { requestId, origin: 'sdk', messageId: null, ...fields, state: 'sending', reason: null, createdAt: now, updatedAt: now };
      this.records[requestId] = rec;
      this.#persist();
      return { kind: 'new', record: { ...rec } };
    });
  }

  update(requestId, patch) {
    return this.#locked(() => {
      const rec = this.records[requestId];
      Object.assign(rec, patch, { updatedAt: new Date().toISOString() });
      this.#persist();
      return { ...rec };
    });
  }
}
