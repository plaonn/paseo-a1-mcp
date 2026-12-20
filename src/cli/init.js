import { chmodSync, mkdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { loadConfig, readPrivatePasswordFile } from '../config.js';
import { Daemon } from '../daemon.js';
import { digest } from '../gateway/oauth.js';
import { loadSettings } from '../gateway/settings.js';
import { TARGET_RE, validateTargets } from '../gateway/target.js';
import { PKG_ROOT, quoteArg, resolveConfigDir, validateInitDir } from './paths.js';

const FORBIDDEN_SECRET_FLAGS = new Set(['--owner-password', '--password', '--daemon-password']);

function loadExampleDefaults() {
  try {
    const gw = JSON.parse(readFileSync(join(PKG_ROOT, 'examples', 'gateway.json'), 'utf8'));
    return {
      listenHost: gw?.listen?.host ?? '127.0.0.1',
      listenPort: gw?.listen?.port ?? 9477,
    };
  } catch {
    return { listenHost: '127.0.0.1', listenPort: 9477 };
  }
}

export function initHelpText() {
  return `Usage: a1 init [options]

Initialize a private config directory for a single Paseo host.
Uses existing gateway/target validation and writes gateway.json, targets.json,
and owner.hash (0600) into a private directory (0700) outside Git. Never
overwrites existing files and never prints secrets.

Options:
  -c, --config-dir <dir>         Target config directory (default: OS user config dir)
      --issuer <https://host>    Public HTTPS origin for OAuth connector (no path)
      --target <name>            Target name for this Paseo host (default: local)
      --daemon-port <port>       Local Paseo daemon loopback port (default: 6767)
      --daemon-server <id>       Daemon serverId (auto-detected from local daemon if omitted)
      --daemon-password-file <p> Optional private (0600) file with daemon password
      --listen-host <ipv4>       Gateway listen IPv4 address (default: 127.0.0.1)
      --listen-port <port>       Gateway listen port (default: 9477)
      --owner-password-stdin     Read owner password from stdin (1 line, not echoed)
      --owner-password-file <p>  Read owner password from a private (0600) file
      --dry-run                  Validate inputs and show planned files without writing
  -h, --help                     Show this help

Notes:
  - Remote OAuth connectors (Claude, ChatGPT) require a public HTTPS origin
    proxying to the gateway's loopback listen address.
  - Plaintext password flags are rejected so secrets do not enter shell history
    or process arguments.
`;
}

function rejectPlaintextSecretFlags(argv) {
  for (const arg of argv) {
    if (arg === '--') break;
    const name = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;
    if (FORBIDDEN_SECRET_FLAGS.has(name)) {
      throw new Error(
        `Refusing plaintext password flag (${name}). Use the interactive hidden prompt, --owner-password-stdin, or --owner-password-file / --daemon-password-file.`
      );
    }
  }
}

function parsePort(raw, label) {
  if (raw === undefined) return undefined;
  if (!/^\d+$/.test(String(raw))) {
    throw new Error(`Invalid ${label}: must be an integer between 1 and 65535`);
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${label}: must be an integer between 1 and 65535`);
  }
  return n;
}

function validateOwnerPassword(value) {
  if (typeof value !== 'string' || !value || !value.trim()) {
    throw new Error('Owner password must be non-empty.');
  }
  if (Buffer.byteLength(value, 'utf8') > 4096) {
    throw new Error('Owner password is too long (maximum 4096 bytes).');
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error('Owner password must be a single line without control characters.');
  }
  return value;
}

function validateServerId(value) {
  if (typeof value !== 'string' || !value.trim() || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error('Daemon serverId must be a non-empty single-line string.');
  }
  return value.trim();
}

async function readStreamPassword(stdin) {
  let input = '';
  stdin.setEncoding('utf8');
  for await (const chunk of stdin) {
    input += chunk;
    if (Buffer.byteLength(input, 'utf8') > 4097) {
      throw new Error('Owner password is too long (maximum 4096 bytes).');
    }
  }
  return validateOwnerPassword(input.replace(/\r?\n$/, ''));
}

async function promptLine(stdin, stderr, label) {
  const rl = createInterface({ input: stdin, output: stderr, terminal: Boolean(stdin.isTTY && stderr.isTTY) });
  try {
    return (await rl.question(label)).trim();
  } finally {
    rl.close();
  }
}

function promptHidden(stdin, stderr, label) {
  return new Promise((resolvePromise, rejectPromise) => {
    stderr.write(label);
    const wasRaw = Boolean(stdin.isRaw);
    const chars = [];
    let settled = false;
    const cleanup = () => {
      stdin.removeListener('data', onData);
      stdin.removeListener('end', onEnd);
      stdin.removeListener('error', onError);
      if (stdin.isTTY && typeof stdin.setRawMode === 'function') {
        try {
          stdin.setRawMode(wasRaw);
        } catch {
          /* ignore */
        }
      }
      stdin.pause();
    };
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      stderr.write('\n');
      if (err) rejectPromise(err);
      else resolvePromise(value);
    };
    const onEnd = () => finish(new Error('Aborted before password was entered.'));
    const onError = (err) => finish(err);
    const onData = (chunk) => {
      const str = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      for (const ch of str) {
        if (ch === '\u0003') {
          finish(new Error('Initialization canceled.'));
          return;
        }
        if (ch === '\u0004') {
          finish(new Error('Aborted before password was entered.'));
          return;
        }
        if (ch === '\r' || ch === '\n') {
          finish(null, chars.join(''));
          return;
        }
        if (ch === '\u007f' || ch === '\b') {
          chars.pop();
          continue;
        }
        chars.push(ch);
      }
    };
    if (stdin.isTTY && typeof stdin.setRawMode === 'function') {
      stdin.setRawMode(true);
    }
    stdin.resume();
    stdin.on('data', onData);
    stdin.on('end', onEnd);
    stdin.on('error', onError);
  });
}

export async function probeDaemonServerId(port, passwordFile) {
  const cfg = loadConfig({
    PASEO_BRIDGE_DAEMON_URL: `ws://127.0.0.1:${port}/ws`,
    ...(passwordFile ? { PASEO_BRIDGE_DAEMON_PASSWORD_FILE: passwordFile } : {}),
    PASEO_BRIDGE_CONNECT_TIMEOUT_MS: '5000',
    PASEO_BRIDGE_READ_TIMEOUT_MS: '5000',
  });
  const daemon = new Daemon(cfg);
  try {
    const client = await daemon.ensure();
    const res = await client.hosts.list();
    const serverId = res?.self?.serverId;
    if (typeof serverId !== 'string' || !serverId.trim()) {
      throw new Error('Daemon connected but did not report self.serverId.');
    }
    return validateServerId(serverId);
  } finally {
    await daemon.close().catch(() => {});
  }
}

export async function runInit(
  argv,
  {
    stdin = process.stdin,
    stdout = process.stdout,
    stderr = process.stderr,
    env = process.env,
    cwd = process.cwd(),
    platform = process.platform,
    probeDaemon = probeDaemonServerId,
  } = {}
) {
  rejectPlaintextSecretFlags(argv);

  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        'config-dir': { type: 'string', short: 'c' },
        issuer: { type: 'string' },
        target: { type: 'string' },
        'daemon-port': { type: 'string' },
        'daemon-server': { type: 'string' },
        'daemon-password-file': { type: 'string' },
        'listen-host': { type: 'string' },
        'listen-port': { type: 'string' },
        'owner-password-stdin': { type: 'boolean', default: false },
        'owner-password-file': { type: 'string' },
        'dry-run': { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (e) {
    throw new Error(`${e.message}\nRun "a1 init --help" for usage.`);
  }

  const opts = parsed.values;
  if (opts.help) {
    stdout.write(initHelpText());
    return 0;
  }

  if (opts['owner-password-stdin'] && opts['owner-password-file']) {
    throw new Error('Use either --owner-password-stdin or --owner-password-file, not both.');
  }

  const interactive = Boolean(stdin.isTTY && stderr.isTTY && !opts['owner-password-stdin']);
  const defaults = loadExampleDefaults();

  const resolvedDaemonPasswordFile = opts['daemon-password-file']
    ? resolve(cwd, opts['daemon-password-file'])
    : undefined;
  const resolvedOwnerPasswordFile = opts['owner-password-file']
    ? resolve(cwd, opts['owner-password-file'])
    : undefined;

  const { dir: configDir, source: configSource } = resolveConfigDir({
    flagValue: opts['config-dir'],
    env,
    platform,
    cwd,
  });

  // Check directory safety & existing-file conflicts BEFORE prompting or writing anything.
  const allowedFiles = [resolvedDaemonPasswordFile, resolvedOwnerPasswordFile].filter(Boolean);
  const dirCheck = validateInitDir(configDir, { cwd, platform, env, allowedFiles });

  // Validate daemon password file early using the canonical private-file check (never echo value).
  if (resolvedDaemonPasswordFile) {
    readPrivatePasswordFile(resolvedDaemonPasswordFile, 'Paseo password file');
  }

  let issuer = opts.issuer;
  if (!issuer) {
    if (!interactive) {
      throw new Error(
        'Missing --issuer. Remote OAuth connectors require a public HTTPS origin (for example: --issuer https://a1.example.com).'
      );
    }
    stderr.write(
      'Remote OAuth connectors (Claude, ChatGPT) require a public HTTPS origin behind a TLS reverse proxy.\n'
    );
    issuer = await promptLine(stdin, stderr, 'Public HTTPS issuer (e.g. https://a1.example.com): ');
  }

  const listenHost = opts['listen-host'] ?? defaults.listenHost;
  const listenPort = parsePort(opts['listen-port'], 'listen-port') ?? defaults.listenPort;

  // Validate gateway settings through the canonical runtime validator.
  const validatedGateway = loadSettings(
    { issuer, listen: { host: listenHost, port: listenPort } },
    'gateway'
  );

  let target = opts.target;
  if (!target) {
    if (interactive) {
      const answer = await promptLine(stdin, stderr, 'Target name for this Paseo host [local]: ');
      target = answer || 'local';
    } else {
      target = 'local';
    }
  }
  if (!TARGET_RE.test(target)) {
    throw new Error(
      `Invalid target name "${target}": use lowercase letters, digits, "-" or "_", up to 32 characters (no dots).`
    );
  }

  let daemonPortRaw = opts['daemon-port'];
  if (!daemonPortRaw && interactive) {
    const answer = await promptLine(stdin, stderr, 'Local Paseo daemon loopback port [6767]: ');
    daemonPortRaw = answer || '6767';
  }
  const daemonPort = parsePort(daemonPortRaw ?? '6767', 'daemon-port');

  // Validate targets through the canonical runtime validator.
  validateTargets({ [target]: daemonPort });

  let serverId = opts['daemon-server'] ? validateServerId(opts['daemon-server']) : null;
  let serverSource = 'flag';
  if (!serverId) {
    try {
      serverId = await probeDaemon(daemonPort, resolvedDaemonPasswordFile);
      serverSource = 'detected';
    } catch {
      if (interactive) {
        stderr.write(
          `Could not auto-detect serverId from ws://127.0.0.1:${daemonPort}/ws (daemon not running or requires --daemon-password-file).\n`
        );
        const manual = await promptLine(
          stdin,
          stderr,
          'Daemon serverId (leave empty to abort and start Paseo first): '
        );
        if (!manual) {
          throw new Error(
            `Could not reach Paseo daemon on 127.0.0.1:${daemonPort}. Start Paseo first (or pass --daemon-password-file / --daemon-server <id>) and re-run a1 init.`
          );
        }
        serverId = validateServerId(manual);
        serverSource = 'prompt';
      } else {
        throw new Error(
          `Could not auto-detect daemon serverId from ws://127.0.0.1:${daemonPort}/ws. Start the local Paseo daemon on port ${daemonPort}, pass --daemon-password-file <path> if it requires a password, or pass --daemon-server <serverId> explicitly.`
        );
      }
    }
  }

  // Obtain owner password safely without ever printing or storing plaintext.
  let ownerPassword;
  if (opts['owner-password-stdin']) {
    ownerPassword = await readStreamPassword(stdin);
  } else if (resolvedOwnerPasswordFile) {
    ownerPassword = validateOwnerPassword(
      readPrivatePasswordFile(resolvedOwnerPasswordFile, 'Owner password file')
    );
  } else if (interactive) {
    const first = validateOwnerPassword(await promptHidden(stdin, stderr, 'Owner password (hidden): '));
    const second = await promptHidden(stdin, stderr, 'Confirm owner password (hidden): ');
    if (first !== second) {
      throw new Error('Owner passwords did not match. No files were written.');
    }
    ownerPassword = first;
  } else {
    throw new Error(
      'Missing owner password input. Run interactively in a terminal, or pass --owner-password-stdin or --owner-password-file <path>.'
    );
  }

  const ownerHash = digest(ownerPassword);
  ownerPassword = null;

  const gatewayFile = join(dirCheck.dir, 'gateway.json');
  const targetsFile = join(dirCheck.dir, 'targets.json');
  const ownerHashFile = join(dirCheck.dir, 'owner.hash');

  const gatewayDoc = {
    issuer: validatedGateway.issuer,
    listen: validatedGateway.listen,
  };
  const targetsDoc = {
    [target]: {
      port: daemonPort,
      server: serverId,
      ...(resolvedDaemonPasswordFile ? { password: resolvedDaemonPasswordFile } : {}),
    },
  };

  const startCmd =
    configSource === 'default'
      ? 'a1 gateway'
      : `a1 gateway --config-dir ${quoteArg(dirCheck.dir)}`;

  if (opts['dry-run']) {
    stdout.write(
      [
        `Dry run OK (no files written).`,
        `Config dir: ${dirCheck.dir}`,
        `Would write:`,
        `  - ${gatewayFile}`,
        `  - ${targetsFile}`,
        `  - ${ownerHashFile} (SHA-256 verifier; password not saved or printed)`,
        `Target: ${target} -> ws://127.0.0.1:${daemonPort}/ws (serverId: ${serverId}, ${serverSource})`,
        `Gateway listen: http://${validatedGateway.listen.host}:${validatedGateway.listen.port}`,
        `Connector URL (requires HTTPS reverse proxy): ${validatedGateway.issuer}/mcp`,
        '',
      ].join('\n')
    );
    return 0;
  }

  // Re-check conflicts immediately before writing, then create exclusively (flag: 'wx').
  validateInitDir(dirCheck.dir, { cwd, platform, env, allowedFiles });
  if (platform !== 'win32') process.umask(0o077);

  const createdFiles = [];
  let createdDir = false;
  try {
    if (!dirCheck.existed) {
      mkdirSync(dirCheck.dir, { recursive: true, mode: 0o700 });
      createdDir = true;
    }
    if (platform !== 'win32') chmodSync(dirCheck.dir, 0o700);

    const writes = [
      [gatewayFile, JSON.stringify(gatewayDoc, null, 2) + '\n'],
      [targetsFile, JSON.stringify(targetsDoc, null, 2) + '\n'],
      [ownerHashFile, ownerHash + '\n'],
    ];
    for (const [filePath, content] of writes) {
      writeFileSync(filePath, content, { mode: 0o600, flag: 'wx' });
      createdFiles.push(filePath);
      if (platform !== 'win32') chmodSync(filePath, 0o600);
    }
  } catch (err) {
    for (const f of createdFiles) {
      try {
        unlinkSync(f);
      } catch {
        /* ignore */
      }
    }
    if (createdDir) {
      try {
        rmdirSync(dirCheck.dir);
      } catch {
        /* ignore */
      }
    }
    throw err;
  }

  stdout.write(
    [
      `Initialized Paseo A1 MCP config in ${dirCheck.dir}`,
      `Created (mode 0600):`,
      `  - ${gatewayFile}`,
      `  - ${targetsFile}`,
      `  - ${ownerHashFile} (SHA-256 verifier only; owner password was not printed or saved in plaintext)`,
      `Target: ${target} -> ws://127.0.0.1:${daemonPort}/ws (serverId: ${serverId}, ${serverSource})`,
      `Next steps:`,
      `  1. Start the gateway from any directory: ${startCmd}`,
      `  2. Put a TLS reverse proxy in front of http://${validatedGateway.listen.host}:${validatedGateway.listen.port} for ${validatedGateway.issuer}`,
      `     (remote OAuth connectors such as Claude and ChatGPT require HTTPS).`,
      `  3. Connect your assistant to ${validatedGateway.issuer}/mcp and approve with your owner password.`,
      '',
    ].join('\n')
  );
  return 0;
}
