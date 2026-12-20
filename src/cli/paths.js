import { existsSync, lstatSync, readdirSync, realpathSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, parse, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const PKG_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

export const MANAGED_CONFIG_FILES = ['gateway.json', 'targets.json', 'owner.hash'];
export const RUNTIME_CONFLICT_ENTRIES = [...MANAGED_CONFIG_FILES, 'tokens.json', 'state'];

export function defaultConfigDir({ platform = process.platform, env = process.env, home = homedir() } = {}) {
  if (platform === 'darwin') {
    return join(home, 'Library', 'Application Support', 'paseo-a1');
  }
  if (platform === 'win32') {
    const base = env.LOCALAPPDATA || env.APPDATA || join(home, 'AppData', 'Local');
    return join(base, 'paseo-a1');
  }
  const base = env.XDG_CONFIG_HOME || join(home, '.config');
  return join(base, 'paseo-a1');
}

export function resolveConfigDir({
  flagValue,
  env = process.env,
  platform = process.platform,
  home = homedir(),
  cwd = process.cwd(),
} = {}) {
  if (typeof flagValue === 'string' && flagValue.trim().length > 0) {
    return { dir: resolve(cwd, flagValue), source: 'flag' };
  }
  if (typeof env.PASEO_A1_CONFIG_DIR === 'string' && env.PASEO_A1_CONFIG_DIR.trim().length > 0) {
    return { dir: resolve(cwd, env.PASEO_A1_CONFIG_DIR), source: 'env' };
  }
  return { dir: defaultConfigDir({ platform, env, home }), source: 'default' };
}

export function canonicalizePath(targetPath) {
  const abs = resolve(targetPath);
  const tail = [];
  let cur = abs;
  while (!existsSync(cur)) {
    const parent = dirname(cur);
    if (parent === cur) return abs;
    tail.unshift(relative(parent, cur));
    cur = parent;
  }
  let base;
  try {
    base = realpathSync(cur);
  } catch {
    base = cur;
  }
  return tail.length ? join(base, ...tail) : base;
}

export function isSubpath(parent, child) {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

export function findGitRoot(targetPath) {
  let cur = canonicalizePath(targetPath);
  while (!existsSync(cur)) {
    const parent = dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
  for (;;) {
    if (existsSync(join(cur, '.git'))) return cur;
    const parent = dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

function lstatOrNull(p) {
  try {
    return lstatSync(p);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}

export function quoteArg(p) {
  return /[\s"'$`\\]/.test(p) ? JSON.stringify(p) : p;
}

export function validateInitDir(
  targetDir,
  {
    cwd = process.cwd(),
    home = homedir(),
    tmp = tmpdir(),
    pkgRoot = PKG_ROOT,
    platform = process.platform,
    env = process.env,
    allowedFiles = [],
  } = {}
) {
  const resolved = resolve(cwd, targetDir);
  if (parse(resolved).root === resolved) {
    throw new Error(`Refusing to initialize in filesystem root (${resolved}). Choose a dedicated subdirectory.`);
  }

  const canonicalTarget = canonicalizePath(resolved);
  const canonicalHome = canonicalizePath(home);
  const canonicalTmp = canonicalizePath(tmp);
  const canonicalPkg = canonicalizePath(pkgRoot);
  const canonicalCwd = canonicalizePath(cwd);
  const fallbackHint = defaultConfigDir({ platform, env, home });

  if (canonicalTarget === canonicalHome) {
    throw new Error(
      `Refusing to initialize directly in your home directory (${resolved}). Use a dedicated subdirectory such as ${fallbackHint}.`
    );
  }
  if (canonicalTarget === canonicalTmp) {
    throw new Error(
      `Refusing to initialize directly in the system temp directory (${resolved}). Choose a dedicated subdirectory.`
    );
  }
  if (isSubpath(canonicalPkg, canonicalTarget)) {
    throw new Error(
      `Refusing to initialize inside the paseo-a1-mcp checkout (${canonicalPkg}). Runtime config and credentials must live outside the repository; use ${fallbackHint} or pass --config-dir <dir> outside the checkout.`
    );
  }
  const gitRoot = findGitRoot(resolved);
  if (gitRoot) {
    throw new Error(
      `Refusing to initialize inside a Git repository (${gitRoot}). Runtime config, tokens, and owner.hash must stay outside Git; use ${fallbackHint} or pass --config-dir <dir> outside the repository.`
    );
  }

  const stat = lstatOrNull(resolved);
  let existed = false;
  if (stat) {
    existed = true;
    if (stat.isSymbolicLink()) {
      throw new Error(`Refusing to initialize through a symlinked config directory (${resolved}).`);
    }
    if (!stat.isDirectory()) {
      throw new Error(`Config path already exists and is not a directory: ${resolved}`);
    }
    if (platform !== 'win32' && typeof process.getuid === 'function' && stat.uid !== process.getuid()) {
      throw new Error(`Refusing to initialize in a directory not owned by the current user: ${resolved}`);
    }

    const conflicts = [];
    for (const entry of RUNTIME_CONFLICT_ENTRIES) {
      if (lstatOrNull(join(resolved, entry))) conflicts.push(entry);
    }
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite existing configuration or state in ${resolved}: ${conflicts.join(', ')}. Back up or move those files first, or choose a different --config-dir.`
      );
    }

    const allowedSet = new Set(allowedFiles.map((f) => canonicalizePath(resolve(cwd, f))));
    const unexpected = readdirSync(resolved).filter((name) => !allowedSet.has(canonicalizePath(join(resolved, name))));
    if (canonicalTarget === canonicalCwd && unexpected.length > 0) {
      throw new Error(
        `Refusing to initialize in non-empty current working directory (${resolved}). Use the default directory (${fallbackHint}) or pass a dedicated --config-dir.`
      );
    }
  }

  return { dir: resolved, existed };
}
