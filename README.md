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
| `servers[].publicOrigin` | browser-reachable origin for the OAuth redirect; defaults to the advertised public URL, then the webserver origin — set it explicitly when DSH sits behind a reverse proxy |
| `servers[].authServerUrl` | override authorization-server discovery (skips protected-resource metadata) |
| `refreshLeadMs` | refresh this many milliseconds before the access token expires (default 60000) |
| `attemptTimeoutMs` | give up on a sign-in attempt after this many milliseconds (default 300000) |

## Limits

- **Streamable HTTP only.** Stdio MCP servers have no OAuth callback to catch.
- **The redirect must be browser-reachable.** Behind a reverse proxy, set `publicOrigin`.
- **Scopes are whatever you grant.** A connection carries only the scopes approved on the consent screen.
- **One sign-in at a time per server.** A second sign-in while one is in flight is refused.

See [docs/DETAIL.md](docs/DETAIL.md) for the full protocol details.