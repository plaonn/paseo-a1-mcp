import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { DaemonError } from '../daemon.js';
import { UsageFormatError, USAGE_LIMITS } from './normalize.js';

const run = promisify(execFile);

export function mapHostCache(raw) {
  if (!Array.isArray(raw) || raw.length > USAGE_LIMITS.maxProviders) {
    throw new UsageFormatError('invalid host usage cache');
  }
  return { providers: raw.map((entry) => {
    if (!entry || typeof entry !== 'object' || typeof entry.sourceId !== 'string') {
      throw new UsageFormatError('invalid host usage account');
    }
    return {
      providerId: entry.sourceId,
      status: entry.report?.status,
      fetchedAt: entry.successfulAt,
      windows: entry.report?.windows,
    };
  }) };
}

export async function readHostCache(binary, timeoutMs, exec = run) {
  let stdout;
  try {
    ({ stdout } = await exec(binary, ['usage', 'ls', '--host', '127.0.0.1:6767', '--json'], {
      timeout: timeoutMs, maxBuffer: 512 * 1024, encoding: 'utf8', shell: false,
    }));
  } catch (e) {
    // Never return child stderr, command details, or stdout from a failing CLI.
    throw new DaemonError(e.killed ? 'timeout' : 'rpc', 'host usage cache read failed');
  }
  let raw;
  try { raw = JSON.parse(stdout); } catch { throw new UsageFormatError('invalid host usage cache JSON'); }
  return mapHostCache(raw);
}
