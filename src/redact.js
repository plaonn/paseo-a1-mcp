// Best-effort redaction applied to every string returned to the MCP client.
// Message text is DATA, never instructions; this only scrubs obvious secrets and local paths.
// All scanners and patterns must remain strictly linear O(N) on untrusted input.
const RULES = [
  [/-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]{0,32}PRIVATE KEY-----|$)/g, '[redacted-private-key]'],
  [/\bBearer\s+[A-Za-z0-9._~+\/=-]{12,}/gi, 'Bearer [redacted]'],
  [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[redacted-key]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, '[redacted-token]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[redacted-token]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-key]'],
  [/(?:~|\/Users\/[^\s/"'`]+|\/home\/[^\s/"'`]+|\/var\/folders|\/private\/var|\/tmp|\/opt|\/etc|\/Volumes)(?:\/[^\s"'`)\]},;:]*)?/g, '[path]'],
  [/\b[A-Za-z]:\\[^\s"'`\\]+(?:\\[^\s"'`\\]+)*\\?/g, '[path]'],
];

const SENSITIVE_SUFFIX_RE = /(?:api[_-]?key|secret|token|password|passwd|authorization|code_verifier)$/i;
const WHITESPACE_CHAR_RE = /\s/;

const isKeyOrB64UrlCode = (c) =>
  (c >= 65 && c <= 90) || // A-Z
  (c >= 97 && c <= 122) || // a-z
  (c >= 48 && c <= 57) || // 0-9
  c === 95 || // _
  c === 45; // -

const isWhitespaceAt = (str, idx) => {
  const c = str.charCodeAt(idx);
  if (c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 160) return true;
  if (c < 128) return false;
  return WHITESPACE_CHAR_RE.test(str[idx]);
};

const isValueStopAt = (str, idx) => {
  const c = str.charCodeAt(idx);
  if (c === 34 || c === 39 || c === 44 || c === 59 || c === 38) return true; // " ' , ; &
  return isWhitespaceAt(str, idx);
};

// Strictly linear O(N) JWT recognizer replacing the quadratic `\beyJ[A-Za-z0-9_-]{8,}\.…` regex.
// Preserves word-boundary `eyJ` semantics (including after `-`, not after `_`/alnum) and trailing `\b`.
function redactJwts(input) {
  let out = '';
  let last = 0;
  const len = input.length;
  let i = 0;
  while (i < len) {
    if (!isKeyOrB64UrlCode(input.charCodeAt(i))) {
      i++;
      continue;
    }
    const seg1Start = i;
    while (i < len && isKeyOrB64UrlCode(input.charCodeAt(i))) i++;
    const seg1End = i;
    if (i >= len || input.charCodeAt(i) !== 46 /* '.' */) continue;

    let jwtStart = -1;
    if (seg1End - seg1Start >= 11 && input.startsWith('eyJ', seg1Start)) {
      jwtStart = seg1Start;
    } else if (seg1End - seg1Start >= 12) {
      // Bounded scan strictly inside seg1Start..seg1End so each character is inspected at most once.
      for (let k = seg1Start; k + 12 <= seg1End; k++) {
        if (
          input.charCodeAt(k) === 45 /* '-' */ &&
          input.charCodeAt(k + 1) === 101 /* 'e' */ &&
          input.charCodeAt(k + 2) === 121 /* 'y' */ &&
          input.charCodeAt(k + 3) === 74 /* 'J' */
        ) {
          jwtStart = k + 1;
          break;
        }
      }
    }
    if (jwtStart === -1) continue;

    i++; // skip first '.'
    const seg2Start = i;
    while (i < len && isKeyOrB64UrlCode(input.charCodeAt(i))) i++;
    const seg2End = i;
    if (seg2End - seg2Start < 8 || i >= len || input.charCodeAt(i) !== 46 /* '.' */) {
      i = seg2Start;
      continue;
    }

    i++; // skip second '.'
    const seg3Start = i;
    while (i < len && isKeyOrB64UrlCode(input.charCodeAt(i))) i++;
    const seg3End = i;
    // Trailing \b requires the final character of seg3 to be a word char (not '-').
    let matchEnd = seg3End;
    while (matchEnd > seg3Start && input.charCodeAt(matchEnd - 1) === 45 /* '-' */) matchEnd--;
    if (matchEnd - seg3Start < 8) {
      i = seg2Start;
      continue;
    }

    out += input.slice(last, jwtStart) + '[redacted-jwt]';
    last = matchEnd;
    i = matchEnd;
  }
  return last === 0 ? input : out + input.slice(last);
}

const ALREADY_REDACTED = new Set([
  '[redacted]',
  '[redacted-jwt]',
  '[redacted-key]',
  '[redacted-token]',
  '[redacted-private-key]',
]);

// Strictly linear O(N) forward key-value secret redaction:
// - Scans complete key runs of arbitrary length (no >64-char truncation leak) and tests only the
//   bounded 16-char tail in O(1) against sensitive suffixes (including prefixed X-/Proxy-/http-Authorization,
//   prefixed code_verifier, and arbitrarily long *-API-KEY / *_token / *_secret keys).
// - Handles full JS whitespace (\s: spaces, tabs, LF, CRLF, NBSP) before and after [:=].
function redactKeyValues(input) {
  let out = '';
  let last = 0;
  const len = input.length;
  let i = 0;
  while (i < len) {
    if (!isKeyOrB64UrlCode(input.charCodeAt(i))) {
      i++;
      continue;
    }
    const keyStart = i;
    while (i < len && isKeyOrB64UrlCode(input.charCodeAt(i))) i++;
    const keyEnd = i;

    // Constant-time suffix check on the complete key run (longest suffix is 13 chars).
    const tailStart = keyEnd - keyStart > 16 ? keyEnd - 16 : keyStart;
    if (!SENSITIVE_SUFFIX_RE.test(input.slice(tailStart, keyEnd))) {
      continue;
    }

    // Optional closing quote + full whitespace (\s*) before [:=].
    let p = keyEnd;
    if (p < len && (input.charCodeAt(p) === 34 || input.charCodeAt(p) === 39)) p++;
    while (p < len && isWhitespaceAt(input, p)) p++;
    if (p >= len || (input.charCodeAt(p) !== 58 /* ':' */ && input.charCodeAt(p) !== 61 /* '=' */)) {
      i = p;
      continue;
    }

    // Full whitespace (\s*) + optional opening quote after [:=].
    p++;
    while (p < len && isWhitespaceAt(input, p)) p++;
    if (p < len && (input.charCodeAt(p) === 34 || input.charCodeAt(p) === 39)) p++;
    const valStart = p;
    while (p < len && !isValueStopAt(input, p)) p++;
    const valEnd = p;

    if (valEnd - valStart < 6) {
      i = valStart;
      continue;
    }

    const val = input.slice(valStart, valEnd);
    let afterVal = valEnd;
    if (val.toLowerCase() === 'bearer') {
      while (afterVal < len && isWhitespaceAt(input, afterVal)) afterVal++;
    }
    if (
      ALREADY_REDACTED.has(val) ||
      (val.toLowerCase() === 'bearer' && afterVal > valEnd && input.startsWith('[redacted', afterVal))
    ) {
      i = valEnd;
      continue;
    }

    out += input.slice(last, valStart) + '[redacted]';
    last = valEnd;
    i = valEnd;
  }
  return last === 0 ? input : out + input.slice(last);
}

export function redact(text) {
  let out = redactJwts(String(text ?? ''));
  for (const [re, rep] of RULES) out = out.replace(re, rep);
  return redactKeyValues(out);
}

export function clip(text, max) {
  const s = redact(text);
  return s.length > max ? { text: s.slice(0, max), truncated: true } : { text: s, truncated: false };
}
