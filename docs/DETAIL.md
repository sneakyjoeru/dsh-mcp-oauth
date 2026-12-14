# MCP OAuth

Connects OAuth-protected MCP servers to the harness MCP client. `dsh-mcp-client` can only send a static bearer token and has no OAuth flow, so a server that answers an unauthenticated request with `401` + a `WWW-Authenticate` challenge fails to connect. This plugin obtains and renews that bearer token for each server you configure.

## What it does per server

1. **Discover** the authorization server from the server's protected-resource metadata (RFC 9728), then read the authorization-server metadata (RFC 8414) for the authorize, token, and registration endpoints.
2. **Register** a dynamic OAuth client (RFC 7591) when you do not supply a `clientId`. Most OAuth servers accept this; the client is a public (PKCE) client unless you set a `clientSecret`.
3. **Sign in** through the user's browser with an authorization-code + PKCE (S256) flow. A one-shot callback route on the webserver catches the code, the `state` parameter is checked with a constant-time compare, and the code is exchanged for an access token and a refresh token.
4. **Publish** the access token under the credential ref named by `tokenRef`. A `dsh-mcp-client` row references it as `${credential:<tokenRef>}` with `expandTemplates: true`.
5. **Renew** the access token before it expires and re-publish it, which fires `credentials/reference-updated` so the MCP client reconnects with the fresh token without a restart.

The assistant never moves money or executes remote commands; it only obtains and renews an OAuth bearer token for a server the operator configured.

## Configure

Add a row for this plugin in `cordis.patch.yml` (or through the configuration UI) with one entry per OAuth-protected MCP server:

```yaml
- id: mcp-oauth
  name: '@local/dsh-mcp-oauth'
  config:
    servers:
      - name: example
        url: https://mcp.example.com/mcp
        scopes: [read, write]
        tokenRef: MCP_OAUTH_EXAMPLE_TOKEN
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

## Sign in

Ask the assistant to connect the server, or have it call the `mcp_oauth` tool with `action: "signin"`. It returns a browser URL; open it, sign in with your credentials, and approve the requested scopes. The connection completes automatically and the server's MCP tools become available. `action: "status"` reports whether the server is signed in; `action: "signout"` removes the stored token.

## Limits

- **Streamable HTTP only.** Stdio MCP servers have no OAuth callback to catch; this plugin targets HTTP MCP endpoints.
- **The redirect must be browser-reachable.** Behind a reverse proxy, set `publicOrigin` to the public origin so the OAuth redirect returns to a URL the browser can reach; it defaults to the webserver's own origin. Some authorization servers accept only a loopback redirect URI (`http://127.0.0.1:<port>` / `http://localhost:<port>`); the redirect is followed by the browser, so the browser machine's localhost must reach the DSH webserver during sign-in. Use an SSH tunnel (`ssh -N -R` from the DSH host to the browser machine, or `ssh -N -L` from the browser machine to the DSH host); see the README section "Loopback-only redirect URIs".
- **Scopes are whatever you grant.** A connection carries only the scopes approved on the consent screen. A tool that returns `INSUFFICIENT_SCOPE` names the scope it needs; reconnect and approve it.
- **Refresh depends on a refresh token.** If the authorization server does not issue one, the token is not renewed automatically and you sign in again when it expires.
- **One sign-in at a time per server.** A second sign-in while one is in flight is refused.
