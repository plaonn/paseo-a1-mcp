#!/usr/bin/env node
import { runCli } from '../src/cli/main.js';

try {
  const code = await runCli(process.argv.slice(2));
  if (typeof code === 'number') process.exitCode = code;
} catch (err) {
  process.stderr.write(`Error: ${err?.message || 'Command failed'}\n`);
  process.exitCode = 1;
}
