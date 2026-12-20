import { createHash, timingSafeEqual } from 'node:crypto';
import { RpcError } from '../events/base.js';
import { DaemonError } from '../daemon.js';
import { ToolError } from '../tools.js';
import { readHostCache } from './host-cache.js';
import { normalizeUsageSnapshot, UsageFormatError } from './normalize.js';

/**
 * Read-only usage pool lookup service.
 *
 * - Opt-in, default deny (`PASEO_USAGE_ENABLED=1` + dedicated owner-only `PASEO_USAGE_AUTH_FILE`).
 * - Never triggers a provider refresh or side effect; reads cached usage from the local Paseo
 *   daemon through the configured fixed host-cache reader or the pinned SDK.
 * - Bounded concurrency and hard timeout; never exposes raw data, emails, account IDs, tokens,
 *   projects, terminal logs, config, or pricing.
 */
export class UsageLookup {
  constructor(config, { daemon, now = () => Date.now() } = {}) {
    this.config = config;
    this.daemon = daemon;
    this.now = now;
    this.inFlight = 0;
  }

  /** True only when usage lookup is enabled and the exact configured Authorization header matches. */
  authorizes(header) {
    const want = this.config.authorization;
    if (!this.config.enabled || !want || typeof header !== 'string') return false;
    const digest = (v) => createHash('sha256').update(v).digest();
    return timingSafeEqual(digest(header), digest(want));
  }

  async lookup() {
    if (!this.config.enabled) throw new ToolError('disabled', 'usage lookup is off');
    if (this.inFlight >= this.config.maxConcurrency) {
      throw new ToolError('busy', 'too many concurrent usage lookups');
    }
    this.inFlight += 1;
    try {
      const raw = this.config.hostCacheBinary
        ? await readHostCache(this.config.hostCacheBinary, this.config.timeoutMs)
        : await this.daemon.listUsage(this.config.timeoutMs);
      return normalizeUsageSnapshot(raw, { now: this.now(), maxAgeMs: this.config.maxAgeMs, named: this.config.named === true });
    } catch (e) {
      if (e instanceof ToolError) throw e;
      if (e instanceof UsageFormatError) throw new ToolError('invalid_response', 'daemon returned malformed usage data');
      if (e instanceof DaemonError) {
        if (e.kind === 'unsupported') throw new ToolError('unsupported', 'daemon does not support usage lookup');
        if (e.kind === 'timeout') throw new ToolError('timeout', 'usage lookup timed out');
        throw new ToolError('backend_error', 'paseo daemon unavailable');
      }
      throw new ToolError('backend_error', 'usage lookup failed');
    } finally {
      this.inFlight -= 1;
    }
  }

  /** Returns the read-only MCP tool when enabled, or an empty list when disabled. */
  mcpTools() {
    if (!this.config.enabled) return [];
    const inputSchema = { type: 'object', properties: {}, required: [], additionalProperties: false };
    return [{
      name: 'get_usage_pools',
      description: 'Read-only lookup of normalized provider usage pools from the local Paseo daemon cache. Does not refresh providers or expose account identifiers.',
      inputSchema,
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
      handler: async (args, context) => {
        let out;
        try {
          if (context?.usageAuthorized !== true) {
            throw new ToolError('unauthorized', 'this request is not authorized for usage lookup');
          }
          if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length > 0) {
            throw new ToolError('invalid_argument', 'get_usage_pools takes no arguments');
          }
          out = await this.lookup();
        } catch (e) {
          if (e instanceof RpcError) throw e;
          const error = e instanceof ToolError
            ? { code: e.code, message: e.message }
            : { code: 'internal_error', message: 'internal error' };
          return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error }) }], structuredContent: { error } };
        }
        return { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out };
      },
    }];
  }
}
