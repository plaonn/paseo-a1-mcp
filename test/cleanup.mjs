import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// After-hooks run in registration order, and Windows cannot delete the working directory of a live
// process. So the temp-dir hook first stops every child registered for the same test.
const children = new WeakMap();

const stop = (child) =>
  child.exitCode !== null || child.signalCode !== null
    ? undefined
    : new Promise((ok) => {
        child.once('exit', ok);
        child.kill();
      });

export function stopAfter(t, child) {
  if (!children.has(t)) children.set(t, []);
  children.get(t).push(child);
}

export function mkTempDir(t, prefix) {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  t.after(async () => {
    await Promise.all((children.get(t) ?? []).map(stop));
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  return dir;
}
