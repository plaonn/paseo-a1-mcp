#!/usr/bin/env node
// Reads the owner password from stdin (a trailing newline is ignored) and prints
// the verifier to store in owner.hash. The password itself is never written to disk here.
//   openssl rand -hex 32 | tee owner.password | node scripts/hash-owner-password.mjs > owner.hash
import { digest } from '../src/gateway/oauth.js';

let input = '';
process.stdin.setEncoding('utf8');
for await (const chunk of process.stdin) input += chunk;
const password = input.replace(/\r?\n$/, '');
if (!password) {
  console.error('Provide the password on stdin.');
  process.exit(1);
}
console.log(digest(password));
