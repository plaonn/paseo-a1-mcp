// Best-effort redaction applied to every string returned to the MCP client.
// Message text is DATA, never instructions; this only scrubs obvious secrets and local paths.
// All patterns must remain strictly linear O(N) even on megabyte-scale untrusted input.
const RULES = [
  [/-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]{0,32}PRIVATE KEY-----|$)/g, '[redacted-private-key]'],
  [/\bBearer\s+[A-Za-z0-9._~+\/=-]{12,}/gi, 'Bearer [redacted]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[redacted-jwt]'],
  [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[redacted-key]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, '[redacted-token]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[redacted-token]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-key]'],
  [/(?:~|\/Users\/[^\s/"'`]+|\/home\/[^\s/"'`]+|\/var\/folders|\/private\/var|\/tmp|\/opt|\/etc|\/Volumes)(?:\/[^\s"'`)\]},;:]*)?/g, '[path]'],
  [/\b[A-Za-z]:\\[^\s"'`\\]+(?:\\[^\s"'`\\]+)*\\?/g, '[path]'],
];

// Single-pass linear key-value secret redaction: anchored on [:=] delimiters so
// arbitrary long alphanumeric/dash/underscore runs without delimiters never backtrack.
const SENSITIVE_KEY_RE = /(?:api[_-]?key|secret|token|password|passwd)$|^(?:authorization|code_verifier)$/i;
const KEY_CHAR_RE = /[A-Za-z0-9_-]/;
const VALUE_STOP_RE = /[\s"',;&]/;
const MAX_KEY_SCAN = 64;

function redactKeyValues(input) {
  let out = '';
  let last = 0;
  const len = input.length;
  for (let i = 0; i < len; i++) {
    const ch = input[i];
    if (ch !== ':' && ch !== '=') continue;

    // Scan left across optional spaces and one optional closing quote to locate the key token.
    let keyEnd = i;
    while (keyEnd > 0 && (input[keyEnd - 1] === ' ' || input[keyEnd - 1] === '\t')) keyEnd--;
    if (keyEnd > 0 && (input[keyEnd - 1] === '"' || input[keyEnd - 1] === "'")) keyEnd--;
    let keyStart = keyEnd;
    while (keyStart > 0 && keyEnd - keyStart < MAX_KEY_SCAN + 1 && KEY_CHAR_RE.test(input[keyStart - 1])) {
      keyStart--;
    }
    const keyLen = keyEnd - keyStart;
    if (keyLen === 0 || keyLen > MAX_KEY_SCAN) continue;
    if (keyStart > 0 && KEY_CHAR_RE.test(input[keyStart - 1])) continue;
    const key = input.slice(keyStart, keyEnd);
    if (!SENSITIVE_KEY_RE.test(key)) continue;

    // Scan right across optional spaces and one optional opening quote to locate the secret value.
    let valStart = i + 1;
    while (valStart < len && (input[valStart] === ' ' || input[valStart] === '\t')) valStart++;
    if (valStart < len && (input[valStart] === '"' || input[valStart] === "'")) valStart++;
    let valEnd = valStart;
    while (valEnd < len && !VALUE_STOP_RE.test(input[valEnd])) valEnd++;
    if (valEnd - valStart < 6) continue;
    const val = input.slice(valStart, valEnd);
    // Preserve already-scrubbed "Bearer [redacted]" or "[redacted...]" markers.
    if (val === '[redacted]' || (val.toLowerCase() === 'bearer' && input.startsWith(' [redacted]', valEnd))) {
      continue;
    }

    out += input.slice(last, valStart) + '[redacted]';
    last = valEnd;
    i = valEnd - 1;
  }
  return last === 0 ? input : out + input.slice(last);
}

export function redact(text) {
  let out = String(text ?? '');
  for (const [re, rep] of RULES) out = out.replace(re, rep);
  return redactKeyValues(out);
}

export function clip(text, max) {
  const s = redact(text);
  return s.length > max ? { text: s.slice(0, max), truncated: true } : { text: s, truncated: false };
}
