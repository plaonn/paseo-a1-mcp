// Owner proof by Google sign-in, for resources that must not be approved with the password.
//
// The issuer does not speak to Google itself. An oauth2-proxy on the same host does, behind
// /oauth2/* of the issuer's own public origin. To learn who a browser is, the issuer asks that
// proxy over loopback with the browser's sign-in cookie and nothing else. No identity header of
// the incoming request is read, so reaching the issuer's port directly proves nothing.

const TIMEOUT_MS = 5_000;

export function loadGoogleOwner(raw) {
  const fail = (what) => {
    throw Error('Invalid issuer.json: google_owner' + what);
  };
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail('');
  if (typeof raw.email !== 'string' || !/^[^\s@,]+@[^\s@,]+$/.test(raw.email)) fail('.email');
  if (typeof raw.check_url !== 'string') fail('.check_url');
  let url;
  try {
    url = new URL(raw.check_url);
  } catch {
    fail('.check_url');
  }
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.username || url.password || url.hash)
    fail('.check_url must be http on 127.0.0.1');
  // __Host- keeps a sibling subdomain from planting the cookie.
  if (typeof raw.cookie_name !== 'string' || !/^__Host-[A-Za-z0-9_-]+$/.test(raw.cookie_name))
    fail('.cookie_name must be a __Host- cookie');
  return { email: raw.email.toLowerCase(), checkUrl: url.href, cookieName: raw.cookie_name };
}

// One binding per pending request. Lax lets the browser return from sign-in.
export const bindingName = (ticket) => '__Host-a1owner-' + ticket.slice(0, 16);
export const bindingCookie = (ticket, value, age) =>
  bindingName(ticket) + '=' + value + '; Path=/; Max-Age=' + age + '; Secure; HttpOnly; SameSite=Lax';

/**
 * @returns a function of the request's Cookie header that answers, anew on every call,
 * 'owner', 'signed_out', 'other' or 'unavailable'. Only 'owner' may approve anything.
 */
export function ownerCheck({ email, checkUrl, cookieName }, { origin }) {
  // oauth2-proxy splits a large session into name_0, name_1, ...
  const login = new RegExp('^' + cookieName + '(_\\d+)?=');
  const host = new URL(origin).host;
  return async (header) => {
    const cookies = String(header ?? '')
      .split(/; */)
      .filter((c) => login.test(c));
    if (!cookies.length) return 'signed_out';
    let answer;
    try {
      answer = await fetch(checkUrl, {
        redirect: 'manual',
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { Cookie: cookies.join('; '), 'X-Forwarded-Host': host, 'X-Forwarded-Proto': 'https' },
      });
      await answer.body?.cancel();
    } catch {
      return 'unavailable';
    }
    if (answer.status === 401) return 'signed_out';
    if (answer.status === 403) return 'other';
    if (answer.status !== 200 && answer.status !== 202) return 'unavailable';
    return answer.headers.get('x-auth-request-email')?.toLowerCase() === email ? 'owner' : 'other';
  };
}
