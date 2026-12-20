// Strict, allowlist-only normalizer for Paseo daemon cached usage responses.
// Never copies raw objects, emails, account IDs, session tokens, error strings, pricing/balances,
// projects, terminal logs, or configuration. Never invents defaults for invalid time, stale,
// empty, missing percentage/duration, or ambiguous pools.

export const USAGE_LIMITS = {
  maxProviders: 64,
  maxWindowsPerProvider: 32,
  maxFutureSkewMs: 60_000,
  maxWindowSeconds: 366 * 86_400,
};

const ISO_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|([+-])(\d{2}):(\d{2}))$/;
const PROVIDER_SLUG_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const AGY_GEMINI_RE = /^gemini(?:[-_]|$)/i;
const AGY_CLAUDE_GPT_RE = /^(?:3p|claude[_-]?gpt)(?:[-_]|$)/i;

const KNOWN_DURATION_SECONDS = [
  { re: /(?:^|[-_])(?:five_hour|5h)$/i, seconds: 18_000 },
  { re: /(?:^|[-_])(?:weekly|7d|wk)$/i, seconds: 604_800 },
  { re: /(?:^|[-_])(?:daily|24h|1d)$/i, seconds: 86_400 },
];

export class UsageFormatError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageFormatError';
  }
}

/**
 * Strictly parse an ISO-8601 timestamp with explicit timezone offset or Z, rejecting rolled-over
 * calendar dates (such as 2026-02-30). Returns `{ ms, iso }` or `null`.
 */
export function parseStrictIso(value) {
  if (typeof value !== 'string') return null;
  const m = ISO_RE.exec(value);
  if (!m) return null;
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;
  if (m[8] !== 'Z') {
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    if (offH > 23 || offM > 59) return null;
  }
  // Verify the calendar date did not roll over (e.g., Feb 30 -> Mar 2).
  const cal = new Date(Date.UTC(year, month - 1, day));
  if (cal.getUTCFullYear() !== year || cal.getUTCMonth() !== month - 1 || cal.getUTCDate() !== day) return null;
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  return { ms, iso: new Date(ms).toISOString() };
}

function parseCollectionTimestamp(providerFetchedAt, topFetchedAt, now) {
  let chosen;
  if (providerFetchedAt !== undefined && providerFetchedAt !== null && providerFetchedAt !== '') {
    chosen = parseStrictIso(providerFetchedAt);
  } else if (topFetchedAt !== undefined && topFetchedAt !== null && topFetchedAt !== '') {
    chosen = parseStrictIso(topFetchedAt);
  } else {
    return null;
  }
  if (!chosen) return null;
  if (chosen.ms > now + USAGE_LIMITS.maxFutureSkewMs) return null;
  return chosen;
}

function resolveWindowSeconds(w) {
  if (w.durationSeconds !== undefined && w.durationSeconds !== null) {
    if (typeof w.durationSeconds !== 'number' || !Number.isInteger(w.durationSeconds)) return null;
    if (w.durationSeconds <= 0 || w.durationSeconds > USAGE_LIMITS.maxWindowSeconds) return null;
    return w.durationSeconds;
  }
  if (typeof w.id !== 'string') return null;
  for (const { re, seconds } of KNOWN_DURATION_SECONDS) {
    if (re.test(w.id)) return seconds;
  }
  return null;
}

function resolveRemainingPct(w) {
  const hasRem = w.remainingPct !== undefined && w.remainingPct !== null;
  const hasUsed = w.usedPct !== undefined && w.usedPct !== null;
  if (!hasRem && !hasUsed) return null;
  let rem = null;
  if (hasRem) {
    if (typeof w.remainingPct !== 'number' || !Number.isFinite(w.remainingPct) || w.remainingPct < 0 || w.remainingPct > 100) return null;
    rem = Math.round(w.remainingPct * 100) / 100;
  }
  if (hasUsed) {
    if (typeof w.usedPct !== 'number' || !Number.isFinite(w.usedPct) || w.usedPct < 0 || w.usedPct > 100) return null;
    const derived = Math.round((100 - w.usedPct) * 100) / 100;
    if (rem !== null && Math.abs(rem - derived) > 1.5) return null;
    if (rem === null) rem = derived;
  }
  return rem;
}

function resolveResetsAt(w) {
  if (w.resetsAt === undefined || w.resetsAt === null || w.resetsAt === '') return { ok: true, value: null };
  const parsed = parseStrictIso(w.resetsAt);
  if (!parsed) return { ok: false, value: null };
  return { ok: true, value: parsed.iso };
}

// These source identifiers describe quotas with no fixed time span. Only the
// multi-host gateway opts in. Do not invent a duration or forward arbitrary ids.
const namedLimits = new Set(['extra_usage_monthly', 'individual_limit', 'premium_interactions', 'codex_individual_limit']);
function normalizeWindows(rawWindows, named = false) {
  if (!Array.isArray(rawWindows) || rawWindows.length > USAGE_LIMITS.maxWindowsPerProvider) {
    return { status: 'invalid', windows: [] };
  }
  if (rawWindows.length === 0) {
    return { status: 'empty', windows: [] };
  }
  const seenLengths = new Set();
  const normalized = [];
  for (const w of rawWindows) {
    if (!w || typeof w !== 'object' || Array.isArray(w)) return { status: 'invalid', windows: [] };
    const window_seconds = resolveWindowSeconds(w);
    const remaining_pct = resolveRemainingPct(w);
    const reset = resolveResetsAt(w);
    if (named && w.durationSeconds == null && namedLimits.has(w.id) && remaining_pct !== null && reset.ok) {
      if (seenLengths.has(w.id)) return { status: 'ambiguous', windows: [] };
      seenLengths.add(w.id);
      normalized.push({ limit_id: w.id, window_seconds: null, remaining_pct, resets_at: reset.value });
      continue;
    }
    if (window_seconds === null || remaining_pct === null || !reset.ok) {
      return { status: 'invalid', windows: [] };
    }
    if (seenLengths.has(window_seconds)) {
      return { status: 'ambiguous', windows: [] };
    }
    seenLengths.add(window_seconds);
    normalized.push({ window_seconds, remaining_pct, resets_at: reset.value });
  }
  normalized.sort((a, b) => a.window_seconds - b.window_seconds);
  return { status: 'ok', windows: normalized };
}

function poolEntry(pool_id, provider, status, last_successful_at, windows) {
  return { pool_id, provider, status, last_successful_at, windows };
}

function normalizeBucket(poolId, provider, rawWindows, ts, now, maxAgeMs, named) {
  const res = normalizeWindows(rawWindows, named);
  if (res.status === 'invalid') return poolEntry(poolId, provider, 'invalid', null, []);
  if (res.status === 'ambiguous') return poolEntry(poolId, provider, 'ambiguous', null, []);
  if (res.status === 'empty') return poolEntry(poolId, provider, 'empty', ts.iso, []);
  const stale = (now - ts.ms) > maxAgeMs;
  return poolEntry(poolId, provider, stale ? 'stale' : 'available', ts.iso, res.windows);
}

function expandProviderPools(providerId, entries, topFetchedAt, now, maxAgeMs, named) {
  const poolIds = providerId === 'antigravity'
    ? ['antigravity_gemini', 'antigravity_claude_gpt']
    : [providerId];

  // Multi-account or duplicate provider entries: never silently pick one, merge, or leak account IDs.
  if (entries.length > 1) {
    return poolIds.map((id) => poolEntry(id, providerId, 'ambiguous', null, []));
  }

  const entry = entries[0];
  if (entry.status === 'unavailable' || entry.status === 'error') {
    return poolIds.map((id) => poolEntry(id, providerId, 'unavailable', null, []));
  }
  if (entry.status !== 'available') {
    return poolIds.map((id) => poolEntry(id, providerId, 'invalid', null, []));
  }

  const ts = parseCollectionTimestamp(entry.fetchedAt, topFetchedAt, now);
  if (!ts) {
    return poolIds.map((id) => poolEntry(id, providerId, 'invalid', null, []));
  }

  if (!Array.isArray(entry.windows) || entry.windows.length > USAGE_LIMITS.maxWindowsPerProvider) {
    return poolIds.map((id) => poolEntry(id, providerId, 'invalid', null, []));
  }

  if (providerId === 'antigravity') {
    const gemini = [];
    const claudeGpt = [];
    for (const w of entry.windows) {
      if (!w || typeof w !== 'object' || Array.isArray(w) || typeof w.id !== 'string') {
        return poolIds.map((id) => poolEntry(id, providerId, 'invalid', null, []));
      }
      if (AGY_GEMINI_RE.test(w.id)) gemini.push(w);
      else if (AGY_CLAUDE_GPT_RE.test(w.id)) claudeGpt.push(w);
      else return poolIds.map((id) => poolEntry(id, providerId, 'ambiguous', null, []));
    }
    return [
      normalizeBucket('antigravity_gemini', 'antigravity', gemini, ts, now, maxAgeMs),
      normalizeBucket('antigravity_claude_gpt', 'antigravity', claudeGpt, ts, now, maxAgeMs),
    ];
  }

  return [normalizeBucket(providerId, providerId, entry.windows, ts, now, maxAgeMs, named)];
}

/**
 * Normalize a raw `provider.usage.list.response` payload into a minimal, strictly allowlisted
 * read-only snapshot. Throws `UsageFormatError` if the top-level structure or provider IDs are
 * malformed or exceed size bounds.
 */
export function normalizeUsageSnapshot(raw, { now = Date.now(), maxAgeMs, named = false }) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new UsageFormatError('usage response must be an object');
  }
  if (!Array.isArray(raw.providers)) {
    throw new UsageFormatError('usage response missing providers list');
  }
  if (raw.providers.length > USAGE_LIMITS.maxProviders) {
    throw new UsageFormatError('usage response exceeds maximum provider count');
  }

  const checked_at = new Date(now).toISOString();
  const stale_after_seconds = Math.round(maxAgeMs / 1000);

  if (raw.providers.length === 0) {
    return { checked_at, status: 'empty', stale_after_seconds, pools: [] };
  }

  const grouped = new Map();
  for (const entry of raw.providers) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry) || typeof entry.providerId !== 'string') {
      throw new UsageFormatError('malformed provider entry');
    }
    const providerId = entry.providerId.trim().toLowerCase();
    if (!PROVIDER_SLUG_RE.test(providerId)) {
      throw new UsageFormatError('invalid provider identifier');
    }
    const list = grouped.get(providerId) ?? [];
    list.push(entry);
    grouped.set(providerId, list);
  }

  const pools = [];
  for (const [providerId, entries] of grouped) {
    pools.push(...expandProviderPools(providerId, entries, raw.fetchedAt, now, maxAgeMs, named));
  }
  pools.sort((a, b) => a.pool_id.localeCompare(b.pool_id));

  const status = pools.length === 0
    ? 'empty'
    : pools.every((p) => p.status === 'available')
      ? 'ok'
      : 'degraded';

  return { checked_at, status, stale_after_seconds, pools };
}
