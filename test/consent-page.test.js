import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { renderConsentPage, consentCspHeader, CONSENT_CSS } from '../src/gateway/oauth-policy.js';
import { LABEL_COLORS } from '../src/gateway/labels.js';

const base = {
  headingPrefix: 'Paseo A1',
  actor: 'dots',
  claimedName: '<b>x</b>',
  redirectUri: 'https://chatgpt.com/cb',
  resourceName: 'Paseo A1',
  resourceUri: 'https://a1.example/mcp',
  scopes: ['a1:read'],
  ticket: 't"1',
};

test('A1 consent page keeps form contract, label fields and sanitization', () => {
  const html = renderConsentPage(base);
  assert.match(html, /<h1>Paseo A1 · OpenAI<\/h1>/);
  assert.match(html, /<form method="post" action="\/approve">/);
  assert.match(html, /name="ticket" value="t&quot;1"/);
  assert.match(html, /name="connection_name"/);
  assert.match(html, /name="password" type="password" required/);
  assert.match(html, /value="allow"/);
  assert.match(html, /value="deny" formnovalidate/);
  assert.match(html, /&lt;b&gt;x&lt;\/b&gt;/);
  assert.match(html, /<input type="radio" id="c-default" name="connection_color" value="" checked>/);
  for (const c of LABEL_COLORS) assert.match(html, new RegExp(`name="connection_color" value="${c}"`));
  assert.doesNotMatch(html, /<script|style="|<link|<img|https?:\/\/[^"<]*\.(png|js|css)/i);
  assert.doesNotMatch(renderConsentPage({ ...base, googleOwner: true }), /name="password"/);
});

test('RC consent page uses the service title and hides A1 label fields', () => {
  const html = renderConsentPage({
    ...base,
    headingPrefix: 'Remote Computer',
    a1Features: false,
    resourceName: 'Remote Computer',
    resourceUri: 'https://rc.example/mcp',
    scopes: ['rc:use'],
    googleOwner: true,
  });
  assert.match(html, /<h1>Remote Computer · OpenAI<\/h1>/);
  assert.match(html, /<title>Connect to Remote Computer<\/title>/);
  assert.doesNotMatch(html, /Paseo A1/);
  assert.doesNotMatch(html, /connection_name|connection_color/);
  assert.match(html, /rc:use/);
  assert.match(html, /https:\/\/chatgpt\.com\/cb/);
});

test('generic non-A1 resource (Royale) is titled by the server resource, not scope or client name', () => {
  const html = renderConsentPage({
    ...base,
    headingPrefix: 'Royale',
    a1Features: false,
    claimedName: 'Paseo A1',
    resourceName: 'Royale',
    resourceUri: 'https://royale.example/mcp',
    scopes: ['royale:read', 'a1:read'],
    actor: 'client',
    verifiedLabel: 'Muse',
  });
  assert.match(html, /<h1>Royale · Muse \(pre-configured\)<\/h1>/);
  assert.match(html, /<title>Connect to Royale<\/title>/);
  assert.doesNotMatch(html, /<h1>[^<]*Paseo A1/);
  assert.doesNotMatch(html, /connection_name|connection_color|webhook/i);
});

test('CSP adds only the fixed stylesheet hash', () => {
  const csp = consentCspHeader('https://chatgpt.com/cb');
  const hash = createHash('sha256').update(CONSENT_CSS).digest('base64');
  assert.equal(
    csp,
    `default-src 'none'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'; style-src 'sha256-${hash}'`
  );
  assert.doesNotMatch(csp, /unsafe|script-src/);
  const html = renderConsentPage(base);
  assert.ok(html.includes('<style>' + CONSENT_CSS + '</style>'));
});
