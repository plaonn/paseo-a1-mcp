// Best-effort redaction applied to every string returned to the MCP client.
// Message text is DATA, never instructions; this only scrubs obvious secrets and local paths.
// All scanners and patterns must remain strictly linear O(N) on untrusted input while
// preserving base rule precedence: PRIVATE KEY -> Bearer -> JWT -> prefixed tokens -> key-value -> paths.
const RULES_BEFORE_JWT = [
  [/-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]{0,32}PRIVATE KEY-----|$)/g, '[redacted-private-key]'],
  [/\bBearer\s+[A-Za-z0-9._~+\/=-]{12,}/gi, 'Bearer [redacted]'],
];

const RULES_AFTER_JWT = [
  [/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b/g, '[redacted-key]'],
  [/\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g, '[redacted-token]'],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, '[redacted-token]'],
  [/\bAKIA[0-9A-Z]{16}\b/g, '[redacted-key]'],
];

const PATH_RULES = [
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

const isLineBreakCode = (c) => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;

const isWhitespaceAt = (str, idx) => {
  const c = str.charCodeAt(idx);
  if (c === 32 || c === 9 || c === 10 || c === 13 || c === 11 || c === 12 || c === 160) return true;
  if (c < 128) return false;
  return WHITESPACE_CHAR_RE.test(str[idx]);
};

// Matches base stop set [^\s"',;]: never stops at '&' so passwords containing '&' are fully masked.
const isValueStopAt = (str, idx) => {
  const c = str.charCodeAt(idx);
  if (c === 34 || c === 39 || c === 44 || c === 59) return true; // " ' , ;
  return isWhitespaceAt(str, idx);
};

const isSensitiveKeySlice = (str, start, end) => {
  if (end <= start) return false;
  const tailStart = end - start > 16 ? end - 16 : start;
  return SENSITIVE_SUFFIX_RE.test(str.slice(tailStart, end));
};

// Returns true when there are at least 6 non-stop characters (or another token after a line break)
// immediately after an inner key's [:=] delimiter, meaning handing off will mask a real secret
// rather than leaving a short/empty same-line value exposed.
function hasFollowingValueOrBreak(str, afterDelim, len) {
  let q = afterDelim;
  while (q < len && isWhitespaceAt(str, q)) {
    if (isLineBreakCode(str.charCodeAt(q))) return true;
    q++;
  }
  if (q < len && (str.charCodeAt(q) === 34 || str.charCodeAt(q) === 39)) q++;
  let count = 0;
  while (q < len && count < 6 && !isValueStopAt(str, q)) {
    q++;
    count++;
  }
  return count >= 6;
}

// Determines whether a candidate value token `valStart..valEnd` is actually an adjacent/nested
// sensitive key whose own value lies OUTSIDE `valStart..valEnd` (so swallowing `valStart..valEnd`
// would expose the real secret). Same-line contiguous values that merely begin with a key-like
// prefix (e.g. `password=token=abc`, `password=secret:1234`, `api_key: "password=12345"`) return
// -1 so the entire secret value is masked in full.
function findNestedSensitiveKeyForValue(str, valStart, valEnd, openQuote, sawNewline, len) {
  if (valEnd <= valStart) return -1;
  let kStart = valStart;
  let hasStructuralOpener = false;
  if (!openQuote) {
    const first = str.charCodeAt(kStart);
    if (first === 123 || first === 91 || first === 40) { // { [ (
      kStart++;
      hasStructuralOpener = true;
    }
  }
  if (kStart >= valEnd) return -1;

  // Case 1 (unquoted): `valStart..valEnd` is `<key>:` or `<key>=` (e.g. `secret:`, `{secret:`,
  // `secret="value"` where `"` terminated valEnd right after `=`), so the inner value is past valEnd.
  const lastCode = str.charCodeAt(valEnd - 1);
  if (!openQuote && (lastCode === 58 /* ':' */ || lastCode === 61 /* '=' */)) {
    const kEnd = valEnd - 1;
    if (!isSensitiveKeySlice(str, kStart, kEnd)) return -1;
    for (let j = kStart; j < kEnd; j++) {
      if (!isKeyOrB64UrlCode(str.charCodeAt(j))) return -1;
    }
    if (sawNewline || hasStructuralOpener || hasFollowingValueOrBreak(str, valEnd, len)) {
      return kStart;
    }
    return -1;
  }

  // Case 2 (quoted or space-before-delimiter): the entire `kStart..valEnd` is a sensitive key
  // followed outside valEnd by optional matching closing quote + whitespace + `:` or `=`.
  if (!isSensitiveKeySlice(str, kStart, valEnd)) return -1;
  for (let j = kStart; j < valEnd; j++) {
    if (!isKeyOrB64UrlCode(str.charCodeAt(j))) return -1;
  }
  let q = valEnd;
  if (openQuote) {
    if (q >= len || str.charCodeAt(q) !== openQuote) return -1;
    q++;
  }
  while (q < len && isWhitespaceAt(str, q)) q++;
  if (q < len && (str.charCodeAt(q) === 58 /* ':' */ || str.charCodeAt(q) === 61 /* '=' */)) {
    if (sawNewline || hasStructuralOpener || hasFollowingValueOrBreak(str, q + 1, len)) {
      return kStart;
    }
  }
  return -1;
}

// Strictly linear O(N) JWT recognizer replacing the quadratic `\beyJ[A-Za-z0-9_-]{8,}\.…` regex.
// Runs AFTER Bearer so Bearer + SD-JWT/JWE/+/slash tokens are fully masked as Bearer [redacted].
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
// - Scans complete key runs of arbitrary length and tests only the bounded 16-char tail in O(1).
// - Handles full JS whitespace (\s: spaces, tabs, LF, CRLF, NBSP) before and after [:=].
// - Hands off only when the candidate value is a genuine nested/adjacent sensitive key whose own
//   value lies outside `valStart..valEnd`, preserving full masking of secret values that merely
//   start with key-like text (e.g. `password=token=abc`, `password=secret:1234`).
// - Never stops at '&' so passwords containing '&' remain fully redacted.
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

    if (!isSensitiveKeySlice(input, keyStart, keyEnd)) {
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
    let sawNewline = false;
    while (p < len && isWhitespaceAt(input, p)) {
      if (isLineBreakCode(input.charCodeAt(p))) sawNewline = true;
      p++;
    }
    let openQuote = 0;
    if (p < len && (input.charCodeAt(p) === 34 || input.charCodeAt(p) === 39)) {
      openQuote = input.charCodeAt(p);
      p++;
    }
    const valStart = p;
    while (p < len && !isValueStopAt(input, p)) p++;
    const valEnd = p;

    // Only hand off when `valStart..valEnd` is a genuine adjacent/nested sensitive key whose own
    // value lies outside `valStart..valEnd`, never when it is a contiguous key-like secret value.
    const nestedKeyAt = findNestedSensitiveKeyForValue(input, valStart, valEnd, openQuote, sawNewline, len);
    if (nestedKeyAt !== -1) {
      i = nestedKeyAt;
      continue;
    }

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
  let out = String(text ?? '');
  for (const [re, rep] of RULES_BEFORE_JWT) out = out.replace(re, rep);
  out = redactJwts(out);
  for (const [re, rep] of RULES_AFTER_JWT) out = out.replace(re, rep);
  out = redactKeyValues(out);
  for (const [re, rep] of PATH_RULES) out = out.replace(re, rep);
  return out;
}

export function clip(text, max) {
  const s = redact(text);
  return s.length > max ? { text: s.slice(0, max), truncated: true } : { text: s, truncated: false };
}
