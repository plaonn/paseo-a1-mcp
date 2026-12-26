// Minimal, read-only projection of the pull request a Paseo daemon already tracks for one
// workspace. Pure: it reads a workspace descriptor the daemon sent and never asks a forge.
import { createHash } from 'node:crypto';
import { clip, redact } from '../redact.js';

export const MAX_CHECKS = 100;
const CHECK_STATUSES = new Set(['success', 'failure', 'pending', 'skipped', 'cancelled']);
const AGGREGATES = new Set(['none', 'pending', 'success', 'failure']);
// `headSha` is sent by the daemon but is not part of the declared wire schema, so it may
// be missing on another daemon version. Anything that is not a full object ID is unknown.
const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const REPO_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+$/;

export const hash = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 32);
const label = (text) => clip(redact(String(text)), 200).text;

function pullRequestUrl(raw) {
  if (typeof raw !== 'string' || raw.length > 2048 || !URL.canParse(raw)) return null;
  const url = new URL(raw);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return null;
  return url.href;
}

function checksOf(pr) {
  const all = (Array.isArray(pr.checks) ? pr.checks : [])
    .filter((c) => typeof c?.name === 'string')
    .map((c) => ({
      name: label(c.name),
      ...(typeof c.workflow === 'string' ? { workflow: label(c.workflow) } : {}),
      status: CHECK_STATUSES.has(c.status) ? c.status : 'unknown',
      // Identifies one run (a rerun has a new URL). Hashed into event identity, never returned.
      run: typeof c.url === 'string' ? c.url : '',
    }))
    .sort((a, b) => a.name.localeCompare(b.name) || a.run.localeCompare(b.run));
  return all;
}

const unknown = (reason) => ({ observation: 'unknown', reason, pullRequest: null });

/**
 * observation: `cached` = the daemon's last result without an error (the daemon does not say
 * how old it is), `stale` = the daemon kept an earlier value after a failed refresh,
 * `unknown` = no usable value. An absent value is never read as "no pull request".
 */
export function changeRequestView(workspace) {
  const runtime = workspace?.githubRuntime;
  if (!runtime) return unknown('no_daemon_data');
  const pr = runtime.pullRequest;
  const failed = Boolean(runtime.error) || runtime.featuresEnabled !== true;
  if (!pr) {
    if (runtime.error) return unknown('forge_error');
    return unknown(runtime.featuresEnabled !== true ? 'forge_unavailable' : 'no_tracked_pull_request');
  }
  const url = pullRequestUrl(pr.url);
  const repo = typeof pr.projectPath === 'string' && pr.projectPath ? pr.projectPath : `${pr.repoOwner ?? ''}/${pr.repoName ?? ''}`;
  if (!url || !REPO_RE.test(repo) || !Number.isInteger(pr.number) || pr.number <= 0) return unknown('unidentified_pull_request');

  const state = pr.isMerged === true ? 'merged' : ['open', 'closed', 'merged'].includes(pr.state) ? pr.state : pr.state === 'opened' ? 'open' : 'unknown';
  const checksStatus = AGGREGATES.has(pr.checksStatus) ? pr.checksStatus : 'unknown';
  const checks = checksOf(pr);
  return {
    observation: failed ? 'stale' : 'cached',
    reason: failed ? 'forge_refresh_failed' : null,
    pullRequest: {
      repo,
      number: pr.number,
      url,
      state,
      draft: pr.isDraft === true,
      headSha: SHA_RE.test(pr.headSha ?? '') ? pr.headSha.toLowerCase() : null,
      checksStatus,
      checksSettled: checksStatus !== 'unknown' && checksStatus !== 'pending' && !checks.some((c) => c.status === 'pending' || c.status === 'unknown'),
      checks,
    },
  };
}

/**
 * Content identity of one reportable state. A closed or merged pull request is identified by
 * its state alone; open results by head, aggregate and the runs that produced it (only the
 * failed runs for a failure, so unrelated checks finishing do not repeat it).
 */
export function identityOf(pr) {
  if (pr.state !== 'open') return hash([pr.url.toLowerCase(), pr.headSha, pr.state]);
  const relevant = pr.checksStatus === 'failure' ? pr.checks.filter((c) => c.status === 'failure') : pr.checks;
  return hash([pr.url.toLowerCase(), pr.headSha, pr.state, pr.checksStatus, pr.checksSettled, relevant.map((c) => [c.name, c.workflow ?? null, c.run])]);
}

/** Public tool shape. Titles, branch names, authors, reviews and check URLs are left out. */
export function publicPullRequest(pr) {
  if (!pr) return null;
  return {
    repo: pr.repo,
    number: pr.number,
    url: pr.url,
    state: pr.state,
    draft: pr.draft,
    head_sha: pr.headSha,
    checks_status: pr.checksStatus,
    checks_settled: pr.checksSettled,
    checks: pr.checks.slice(0, MAX_CHECKS).map(({ run, ...c }) => c),
    checks_truncated: pr.checks.length > MAX_CHECKS,
  };
}
