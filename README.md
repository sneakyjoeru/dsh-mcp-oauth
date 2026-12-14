# dsh-mcp-oauth

OAuth 2.0 (authorization code + PKCE S256) for OAuth-protected MCP servers in DeepSeek Harness.

The harness MCP client can only send a static bearer token, so an MCP server that answers an
unauthenticated request with `401` + a `WWW-Authenticate` challenge fails to connect. This plugin
obtains and renews the bearer token for each server you configure: it discovers the authorization
server (RFC 9728 + RFC 8414), registers a dynamic OAuth client when you do not supply a `clientId`
(RFC 7591), signs the user in through the browser, stores the token in the credential store, and
refreshes it before it expires.

## How to use

### 1. Install

Install the bundle through the DSH Plugin Manager (Settings → Plugins) pointing at this directory,
or add it to your profile by hand:

```jsonc
// profiles/<profile>/package.json
{
  "dependencies": { "@local/dsh-mcp-oauth": "file:./node_modules/@local/dsh-mcp-oauth" },
  "dsh": { "profile": { "bundles": ["..., "@local/dsh-mcp-oauth"] } }
}
```

and make the package resolvable from the profile (a symlink in the profile's `node_modules/@local/`
works). Restart DSH afterwards.

### 2. Configure the OAuth server

Add a row for this plugin in `cordis.patch.yml` (or through the configuration UI), one entry per
OAuth-protected MCP server:

```yaml
- id: mcp-oauth
  name: '@local/dsh-mcp-oauth'
  config:
    servers:
      - name: example                      # namespace for this server
        url: https://mcp.example.com/mcp    # the MCP endpoint
        scopes: [read, write]
        tokenRef: MCP_OAUTH_EXAMPLE_TOKEN  # credential ref the MCP client reads
```

Then add the matching MCP client row that references the token:

```yaml
- id: mcp-example
  name: '@deepseek-ai/dsh-mcp-client'
  config:
    serverName: example
    transport: streamable-http
    url: https://mcp.example.com/mcp
    expandTemplates: true
    headers:
      Authorization: 'Bearer ${credential:MCP_OAUTH_EXAMPLE_TOKEN}'
```

### 3. Sign in

Ask the assistant to connect the server, or have it call the `mcp_oauth` tool:

| action | what happens |
|---|---|
| `signin` | returns a browser URL — open it, sign in, approve the scopes; the connection completes automatically |
| `status` | reports `signed_in` / `signed_out` and the token expiry |
| `signout` | removes the stored token and the grant record |

#### Loopback-only redirect URIs

Some authorization servers accept only a loopback redirect URI (`http://127.0.0.1:<port>` or
`http://localhost:<port>`) and reject any public hostname at client registration. The redirect is
followed by the user's browser, so `localhost` means the machine running the browser — not the machine
running DSH. When DSH runs on another host or behind a reverse proxy, make the browser's loopback port
reach the DSH webserver for the duration of the sign-in. Either direction works:

```sh
# from the DSH host to the browser machine: browser's 127.0.0.1:3081 -> DSH webserver
ssh -N -R 127.0.0.1:3081:127.0.0.1:3081 <browser-machine>

# or: local forward on the browser machine: local 3081 -> DSH host loopback
ssh -N -L 3081:127.0.0.1:3081 <dsh-host>
```

Leave `publicOrigin` at the loopback origin (or set it explicitly to
`http://127.0.0.1:3081`, matching the tunnel) — do **not** point it at the public hostname when the
provider rejects public redirect hosts. Open the returned sign-in URL in the browser on the machine
where the tunnel is listening; the provider's redirect lands on the DSH webserver through the tunnel.
Close the tunnel after signing in.

If the browser cannot load the callback page (for example it runs on a device without the tunnel),
copy the full redirect URL from the browser's address bar and replay it on the DSH host while the
attempt is still active:

```sh
curl 'http://127.0.0.1:3081/oauth/callback/mcp-oauth-<server>?code=<code>&state=<state>'
```

The callback validates `state`, exchanges `code` with the PKCE verifier held in memory, and completes
the sign-in. The replay must happen before the attempt's timeout (`attemptTimeoutMs`).

### 4. Renewal

The access token is refreshed before it expires and re-published to the credential ref, which fires
`credentials/reference-updated` so the MCP client reconnects with the fresh token without a restart.
If the authorization server issues no refresh token, sign in again when the token expires.

## Configuration options

| option | meaning |
|---|---|
| `servers[].name` | namespace for the server; must be a valid credential-key segment |
| `servers[].url` | the MCP server endpoint (streamable HTTP) |
| `servers[].scopes` | OAuth scopes requested at sign-in; trust the server's live metadata |
| `servers[].clientId` / `clientSecret` | pre-registered client; a public (PKCE) client is registered dynamically when absent |
| `servers[].tokenRef` | credential ref the MCP client references for the bearer token (default derived from `name`) |
| `servers[].publicOrigin` | browser-reachable origin for the OAuth redirect; defaults to the advertised public URL, then the webserver origin. Set it explicitly behind a reverse proxy; for a loopback-only provider use the loopback origin and see [Loopback-only redirect URIs](#loopback-only-redirect-uris) |
| `servers[].authServerUrl` | override authorization-server discovery (skips protected-resource metadata) |
| `refreshLeadMs` | refresh this many milliseconds before the access token expires (default 60000) |
| `attemptTimeoutMs` | give up on a sign-in attempt after this many milliseconds (default 300000) |

## Limits

- **Streamable HTTP only.** Stdio MCP servers have no OAuth callback to catch.
- **The redirect must be browser-reachable.** Behind a reverse proxy, set `publicOrigin`; some providers allow only loopback redirect URIs — see [Loopback-only redirect URIs](#loopback-only-redirect-uris).
- **Scopes are whatever you grant.** A connection carries only the scopes approved on the consent screen.
- **One sign-in at a time per server.** A second sign-in while one is in flight is refused.

See [docs/DETAIL.md](docs/DETAIL.md) for the full protocol details.