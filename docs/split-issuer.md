# Split deployment: separate issuer, verifying gateway

By default the gateway signs the owner in and issues its own tokens (see [Gateway reference](gateway.md)).
In a split deployment a separate OAuth **issuer** does that, and the gateway only **verifies** tokens. Use it when
sign-in should live on another host, when several gateways should share one sign-in service, or when the gateway is
reachable only through an outbound tunnel.

```
ChatGPT / Claude ──OAuth──▶ issuer (public HTTPS: authorize, token, register, JWKS)
        │                     signs ES256 JWT access tokens, aud = the approved resource
        └──MCP + Bearer──▶ HTTPS proxy or tunnel ──▶ gateway (loopback) ──▶ Paseo daemon
                                     verifies iss, aud, exp, scope on every request
```

- The issuer never talks to a Paseo daemon. It checks the owner password against `owner.hash` by default.
- Every token is bound to one **resource** (the RFC 8707 `resource` parameter, which becomes the token's `aud`) and to
  scopes. One issuer can serve several resource servers; a token for one is rejected at the others.
- The gateway trusts only the configured issuer. It fetches the issuer's public keys (JWKS) over HTTPS, keeps the last
  good copy in its config directory, and checks signature, `iss`, `aud`, `exp`, `typ=at+jwt`, actor and scopes on every
  request. Without a valid token it answers `401`. It never stores or forwards tokens.
- Scopes: `a1:read` allows the read tools and events, `a1:write` allows every tool that changes state.

## 1. Run the issuer

`a1 issuer --config-dir <dir>` needs two files in its private config directory:

- `issuer.json`: see [`deploy/issuer/issuer.json.example`](../deploy/issuer/issuer.json.example).
- `owner.hash`: create it with `scripts/hash-owner-password.mjs` (password on stdin).

It creates `state/` there (`signing-key.pem`, `clients.json`, `refresh.json`, all mode `0600`). Put the issuer behind
HTTPS; see [`a1-issuer.caddy.example`](../deploy/issuer/a1-issuer.caddy.example) and
[`a1-issuer.service.example`](../deploy/issuer/a1-issuer.service.example). Dynamic client registration accepts exact
canonical `https://` callbacks (DNS or IPv4 host) and explicit-port RFC 8252 IPv4/localhost loopback callbacks
(`http://127.0.0.1:<port>/...`, `http://localhost:<port>/...`), enforcing exact redirect URI matching without port
wildcarding and without fetching or rendering remote client metadata URLs. Bracketed IPv6 literal hosts (including
`http://[::1]:<port>/...`) are explicitly rejected because Chromium CSP Level 3 `form-action` does not accept IPv6
literals without weakening CSP. Recognized ChatGPT/Claude callbacks stay stateless at `/register` (persisted on owner
approval), while generic registrations are per-IP rate-limited, expire in 1 hour if unapproved, evict only oldest
unapproved slots when full, and never trigger a 302 error redirect from `/authorize` before informed owner consent.
Each approved authorization mints a durable `connection_id` and carries any owner-chosen connection label name/color
strictly as display metadata (never permission); only verified OpenAI callbacks gain OpenAI webhook event capabilities.
Existing `clients.json` and `refresh.json` entries continue working without migration, and corrupt state files fail closed.

If `resources` has more than one entry, a client must name the one it wants with the `resource` parameter; a request
without it fails with `invalid_target`.

### Optional Google sign-in for selected resources

Set `"owner_auth": "google"` on each resource that requires Google. Other resources use
`"owner_auth": "password"` by default. Keep `owner.hash` in place. Add this top-level member
to the private issuer configuration, substituting the account and proxy settings locally.

```json
"google_owner": {
  "email": "owner@example.com",
  "check_url": "http://127.0.0.1:4180/oauth2/auth",
  "cookie_name": "__Host-example"
}
```

Route `/oauth2/*` on the issuer's HTTPS origin to a trusted Google oauth2-proxy on the same host.
Configure it to verify the account, set the matching Secure, HttpOnly, host-only cookie on `/`,
and return `X-Auth-Request-Email` on its loopback auth endpoint. Keep proxy credentials outside
the issuer. The issuer checks the cookie with that endpoint on both consent display and approval.
The browser must return to the same request. A password cannot approve a Google resource.

Keep the same issuer origin, resource URIs, owner policies and private state directory across
upgrades. A changed authentication method or Google owner requires fresh consent for affected
grants. Already issued access tokens remain valid until expiry. Restart any pending consent
flows after an issuer restart.

## 2. Configure the gateway

Replace `issuer` in `gateway.json` with an `auth` block. `owner.hash` is then not needed on the gateway.

- `resources`: the exact MCP URL(s) clients use for this gateway. The same URL must be listed in `issuer.json`.
- `metadata_origin`: the origin written into the `401` challenge, where clients look for the protected-resource metadata.
  It defaults to the loopback address, so set it when the gateway has its own public hostname.

### Direct: the gateway has its own public hostname

Use [`examples/gateway.external-issuer.json`](../examples/gateway.external-issuer.json):

```json
{
  "listen": { "host": "127.0.0.1", "port": 9477 },
  "auth": {
    "mode": "external",
    "issuer": "https://auth.example.com",
    "resources": ["https://a1.example.com/mcp"],
    "metadata_origin": "https://a1.example.com"
  }
}
```

Publish the loopback port with a TLS reverse proxy ([`Caddyfile.example`](../deploy/gateway/Caddyfile.example)) or a
named Cloudflare Tunnel ([`cloudflared.yml.example`](../deploy/gateway/cloudflared.yml.example)). Clients need only
`/mcp`, `/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`.

- Pass the `Authorization` request header and the `WWW-Authenticate` response header through unchanged.
- Do not put an interactive login or browser challenge in front of these paths; an MCP client cannot complete it.
- The gateway refuses `/mcp` requests that carry a browser `Origin` header with `403`.

### Outbound-only: OpenAI tunnel

The tunnel service gives clients its own URL, so list that URL as the resource in both files and leave
`metadata_origin` at its default:

```json
"resources": ["https://tunnel.example.com/v1/mcp/tunnel_xxxxxxxx"]
```

The tunnel client forwards the `Authorization` header and runs discovery inside your network, but OpenAI calls the
issuer's endpoints directly. Run the client with `--mcp.oauth-trusted-origin <issuer origin>` and
`--harpoon.oauth-forward-origin <issuer origin>`, and point `--mcp.server-url` at `http://127.0.0.1:<port>/mcp`.

## 3. Check, then connect

```sh
curl -si -X POST https://a1.example.com/mcp | grep -iE '^(HTTP|www-authenticate)'   # 401 and the public metadata URL
curl -s https://a1.example.com/.well-known/oauth-protected-resource/mcp             # "resource" is your /mcp URL
curl -s https://auth.example.com/.well-known/oauth-authorization-server             # "issuer" is your issuer origin
```

Then add `https://a1.example.com/mcp` as a custom connector and approve it with the owner password.

## Changing or revoking access

- Changing a resource URL invalidates tokens issued for the old one, so the connector must sign in again.
- To stop all access at once, stop the gateway.
- To end every session, stop the issuer, move `state/refresh.json` away, and start it again. Revoking a refresh token
  (`/revoke`) atomically stops concurrent and subsequent refreshes for that connection (including grace-window
  predecessors and rotated legacy chains), while already-issued stateless ES256 access tokens remain valid until they
  expire (`access_token_ttl_seconds`, 15 minutes by default; lower down to 60 seconds for a tighter revocation window,
  or stop the gateway for immediate cutoff).
- **Safe rollback preconditions (downgrade to v0.6.0)**: v0.6.0 verifying gateways automatically reject `actor: "client"`
  JWTs (`401`). Before rolling back the issuer to v0.6.0, stop the issuer and quarantine `state/refresh.json` and
  `state/clients.json` if general-client entries were created so older code does not encounter unrecognized records.
