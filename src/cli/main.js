import { existsSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { startServer } from '../gateway/server.js';
import { startIssuer } from '../issuer/server.js';
import { version } from '../version.js';
import { initHelpText, runInit } from './init.js';
import { defaultConfigDir, quoteArg, resolveConfigDir } from './paths.js';

export function mainHelpText({ platform = process.platform, env = process.env } = {}) {
  const defDir = defaultConfigDir({ platform, env });
  return `paseo-a1-mcp ${version}

Usage: a1 <command> [options]

Commands:
  init      Initialize a private config directory for a single Paseo host
  gateway   Run the OAuth MCP gateway
  worker    Run the optional mTLS worker for a second machine
  issuer    Run the separate OAuth issuer (split deployment: the gateway only verifies its tokens)
  help      Show help

Global options:
  -h, --help      Show help
  -v, --version   Show version

Default config directory:
  ${defDir}
  Override with --config-dir <dir> or PASEO_A1_CONFIG_DIR.

Run "a1 <command> --help" for command options.
`;
}

function roleHelpText(role, { platform = process.platform, env = process.env } = {}) {
  const defDir = defaultConfigDir({ platform, env });
  const summary =
    role === 'gateway'
      ? 'Run the Paseo A1 OAuth MCP gateway from any working directory.'
      : role === 'issuer'
      ? 'Run the standalone OAuth issuer (issuer.json, owner.hash). Put it behind HTTPS; gateways verify its signed tokens.'
      : 'Run the optional Paseo A1 mTLS worker for a second machine from any working directory.';
  return `Usage: a1 ${role} [options]

${summary}

Options:
  -c, --config-dir <dir>  Config/runtime directory (default: PASEO_A1_CONFIG_DIR or ${defDir})
  -h, --help              Show this help
`;
}

function checkRoleConfig(role, configDir, source) {
  if (!existsSync(configDir)) {
    const hint =
      role === 'gateway'
        ? `Run "a1 init${source === 'default' ? '' : ` --config-dir ${quoteArg(configDir)}`}" first, or pass --config-dir <dir>.`
        : 'Create the worker config directory (see docs/install.md) or pass --config-dir <dir>.';
    throw new Error(`Config directory does not exist: ${configDir}\n${hint}`);
  }
  if (!statSync(configDir).isDirectory()) {
    throw new Error(`Config path is not a directory: ${configDir}`);
  }
  const external =
    role === 'gateway' &&
    (() => {
      try {
        return JSON.parse(readFileSync(join(configDir, 'gateway.json'), 'utf8'))?.auth !== undefined;
      } catch {
        return false;
      }
    })();
  const required =
    role === 'issuer'
      ? ['issuer.json', 'owner.hash']
      : role === 'gateway'
      ? ['gateway.json', 'targets.json', ...(external ? [] : ['owner.hash'])]
      : ['gateway.json', 'targets.json', 'local.key', 'local.crt', 'peer.crt'];
  const missing = required.filter((f) => !existsSync(join(configDir, f)));
  if (missing.length > 0) {
    const hint =
      role === 'gateway'
        ? `Run "a1 init${source === 'default' ? '' : ` --config-dir ${quoteArg(configDir)}`}" or check --config-dir.`
        : 'See docs/install.md (Optional worker on a second machine) for required worker files.';
    throw new Error(`Missing required file(s) in ${configDir}: ${missing.join(', ')}\n${hint}`);
  }
}

function runRole(role, argv, { stdout = process.stdout, stderr = process.stderr, env = process.env, cwd = process.cwd(), platform = process.platform } = {}) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      strict: true,
      allowPositionals: false,
      options: {
        'config-dir': { type: 'string', short: 'c' },
        help: { type: 'boolean', short: 'h', default: false },
      },
    });
  } catch (e) {
    throw new Error(`${e.message}\nRun "a1 ${role} --help" for usage.`);
  }

  if (parsed.values.help) {
    stdout.write(roleHelpText(role, { platform, env }));
    return 0;
  }

  const { dir: configDir, source } = resolveConfigDir({
    flagValue: parsed.values['config-dir'],
    env,
    platform,
    cwd,
  });

  checkRoleConfig(role, configDir, source);

  if (role === 'issuer') {
    startIssuer(configDir, {
      onListening({ settings, server }) {
        stderr.write(`paseo-a1 issuer listening on http://${settings.listen.host}:${settings.listen.port} (issuer: ${settings.issuer}, config: ${configDir})\n`);
        server.on('error', (err) => {
          stderr.write(`Error: ${err?.message || 'Issuer failed'}\n`);
          process.exit(1);
        });
        const stop = () => {
          setTimeout(() => process.exit(0), 2000).unref();
          server.close(() => process.exit(0));
        };
        process.on('SIGINT', stop);
        process.on('SIGTERM', stop);
      },
    }).catch((e) => {
      stderr.write(`Error: ${e?.message || 'Issuer failed to start'}\n`);
      process.exit(1);
    });
    return null;
  }

  const { server } = startServer(role, {
    configDir,
    onListening({ settings, targets }) {
      if (role === 'gateway') {
        stderr.write(
          `paseo-a1 gateway listening on http://${settings.listen.host}:${settings.listen.port} (issuer: ${settings.issuer}, targets: ${targets.join(', ')}, config: ${configDir})\n`
        );
      } else {
        stderr.write(
          `paseo-a1 worker listening on https://${settings.worker.host}:${settings.worker.port} (target: ${settings.worker.target}, config: ${configDir})\n`
        );
      }
    },
  });

  server.on('error', (err) => {
    stderr.write(`Error: ${err?.message || 'Server failed to start'}\n`);
    process.exit(1);
  });

  let closing = false;
  const shutdown = () => {
    if (closing) return;
    closing = true;
    const timer = setTimeout(() => process.exit(0), 2000);
    timer.unref();
    server.close(() => process.exit(0));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  return null;
}

export async function runCli(argv, io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;
  const platform = io.platform ?? process.platform;

  const [cmd, ...rest] = argv;
  if (!cmd) {
    stderr.write(mainHelpText({ platform, env }));
    return 1;
  }
  if (cmd === '-h' || cmd === '--help') {
    stdout.write(mainHelpText({ platform, env }));
    return 0;
  }
  if (cmd === '-v' || cmd === '--version') {
    stdout.write(`paseo-a1-mcp ${version}\n`);
    return 0;
  }
  if (cmd === 'help') {
    const sub = rest[0];
    if (!sub) stdout.write(mainHelpText({ platform, env }));
    else if (sub === 'init') stdout.write(initHelpText());
    else if (sub === 'gateway' || sub === 'worker' || sub === 'issuer') stdout.write(roleHelpText(sub, { platform, env }));
    else {
      stderr.write(`Unknown command: ${sub}\n\n${mainHelpText({ platform, env })}`);
      return 1;
    }
    return 0;
  }
  if (cmd === 'init') {
    return runInit(rest, io);
  }
  if (cmd === 'gateway' || cmd === 'worker' || cmd === 'issuer') {
    return runRole(cmd, rest, io);
  }
  stderr.write(`Unknown command: ${cmd}\n\n${mainHelpText({ platform, env })}`);
  return 1;
}
