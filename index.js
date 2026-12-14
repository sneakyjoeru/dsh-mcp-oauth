/**
 * dsh-mcp-oauth — OAuth 2.0 for OAuth-protected MCP servers.
 *
 * The harness MCP client (dsh-mcp-client) can only send a static bearer token;
 * it has no OAuth flow, so a server that answers an unauthenticated request with
 * a 401 + WWW-Authenticate challenge simply fails to connect. This plugin closes
 * that gap for streamable-http MCP servers that guard their endpoint with OAuth:
 *
 *   1. Discover the authorization server from the server's protected-resource
 *      metadata (RFC 9728), then the authorization server metadata (RFC 8414).
 *   2. Register a dynamic OAuth client (RFC 7591) when no `clientId` is configured.
 *   3. Run an authorization-code + PKCE (S256) sign-in through the user's browser:
 *      a one-shot callback route on the webserver catches the code, the state is
 *      checked with a constant-time compare, and the code is exchanged for tokens.
 *   4. Publish the access token under the credential ref named by `tokenRef` — the
 *      name a dsh-mcp-client row references as `${credential:<tokenRef>}` — and
 *      persist the refresh token + metadata in a credential grant record.
 *   5. Refresh the access token before it expires and re-publish it, which fires
 *      `credentials/reference-updated` so the MCP client reconnects with the new
 *      token without a restart.
 *
 * The sign-in is offered as an authorization flow (ctx.authorization) and through
 * the `mcp_oauth` tool, which returns the browser URL for the user to open.
 *
 * This plugin moves no money and executes no remote commands; it only obtains and
 * renews an OAuth bearer token for a server the operator configured.
 */
import z from "@deepseek-ai/schemastery";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { credentialKey, isCredentialKeySegment, isCredentialRefName } from "@deepseek-ai/dsh-credentials";
import { defineTool } from "@deepseek-ai/dsh-tools";

export const name = "mcp-oauth";
export const inject = ["credentials", "authorization", "tools"];

/* ------------------------------------------------------------------ config */

const ServerConfig = z.object({
	/** Namespace this server is known under; must be a valid credential-key segment. */
	name: z.string().required(),
	/** The MCP server endpoint, e.g. https://mcp.example.com/mcp. */
	url: z.string().required(),
	/** OAuth scopes requested at sign-in. Trust the server's live metadata. */
	scopes: z.array(String).default([]),
	/** Pre-registered OAuth client id; a dynamic client is registered when absent. */
	clientId: z.string(),
	/** Client secret for a confidential client; omit for a public (PKCE) client. */
	clientSecret: z.string(),
	/** Credential ref the MCP client references for the bearer token. */
	tokenRef: z.string(),
	/** Browser-reachable origin for the OAuth redirect; defaults to the webserver origin. */
	publicOrigin: z.string(),
	/** Override the authorization-server discovery (skip protected-resource metadata). */
	authServerUrl: z.string(),
});

export const Config = z.object({
	servers: z.array(ServerConfig).default([]),
	/** Refresh this many milliseconds before the access token expires. */
	refreshLeadMs: z.number().default(60000),
	/** Give up on a sign-in attempt after this many milliseconds. */
	attemptTimeoutMs: z.number().default(300000),
});

/* ----------------------------------------------------------------- helpers */

function sanitizeSegment(value) {
	const cleaned = String(value).toLowerCase().replace(/[^a-z0-9-]/g, "-").replace(/^-+|-+$/g, "");
	return cleaned.length > 0 ? cleaned : "server";
}

function deriveTokenRef(serverName) {
	return `MCP_OAUTH_${String(serverName).toUpperCase().replace(/[^A-Z0-9]/g, "_")}_TOKEN`;
}

async function fetchJson(url, init) {
	// Bound every discovery/registration fetch so a hung endpoint cannot hold the
	// sign-in (or a restart-time check) open indefinitely.
	const timeout = AbortSignal.timeout(30000);
	const signal = init?.signal ? AbortSignal.any([init.signal, timeout]) : timeout;
	const res = await fetch(url, { ...init, signal });
	if (!res.ok) {
		const text = await res.text().catch(() => "");
		throw new Error(`HTTP ${res.status} for ${url}${text ? `: ${text.slice(0, 200)}` : ""}`);
	}
	return res.json();
}

function stateEqual(received, expected) {
	return Buffer.byteLength(received) === Buffer.byteLength(expected) &&
		timingSafeEqual(Buffer.from(received), Buffer.from(expected));
}

function stripTrailingSlash(value) {
	return String(value).replace(/\/+$/, "");
}

/* ------------------------------------------------------------- oauth pieces */

/** Discover and cache the protected-resource + authorization-server metadata. */
async function getMetadata(state) {
	if (state.metadata) return state.metadata;
	const mcpUrl = new URL(state.server.url);
	let authorizationServer;
	if (state.server.authServerUrl) {
		authorizationServer = state.server.authServerUrl;
	} else {
		// RFC 9728 §3.1: a resource WITH a path uses the path-inserted well-known URL
		// first, so a multi-tenant host cannot hand us another resource's metadata.
		const candidates = [
			new URL(`/.well-known/oauth-protected-resource${mcpUrl.pathname}`, mcpUrl.origin).href,
			new URL("/.well-known/oauth-protected-resource", mcpUrl.origin).href,
		];
		let protectedResource = null;
		for (const candidate of candidates) {
			try {
				protectedResource = await fetchJson(candidate);
				break;
			} catch { /* try the next candidate */ }
		}
		if (protectedResource === null) {
			throw new Error(`could not fetch OAuth protected-resource metadata for ${state.server.url}`);
		}
		const servers = protectedResource.authorization_servers;
		if (!Array.isArray(servers) || servers.length === 0) {
			throw new Error(`protected-resource metadata for ${state.server.url} lists no authorization_servers`);
		}
		authorizationServer = servers[0];
	}
	// RFC 8414 §5: a path-bearing issuer uses the path-inserted well-known URL.
	const issuerUrl = new URL(authorizationServer);
	const issuerPath = issuerUrl.pathname === "/" ? "" : issuerUrl.pathname;
	const metadataCandidates = issuerPath
		? [
				new URL(`/.well-known/oauth-authorization-server${issuerPath}`, issuerUrl.origin).href,
				new URL("/.well-known/oauth-authorization-server", issuerUrl.origin).href,
			]
		: [new URL("/.well-known/oauth-authorization-server", issuerUrl.origin).href];
	let authorizationServerMetadata = null;
	for (const candidate of metadataCandidates) {
		try {
			authorizationServerMetadata = await fetchJson(candidate);
			break;
		} catch { /* try the next candidate */ }
	}
	if (authorizationServerMetadata === null) {
		throw new Error(`could not fetch authorization-server metadata for ${authorizationServer}`);
	}
	if (typeof authorizationServerMetadata.authorization_endpoint !== "string" ||
			typeof authorizationServerMetadata.token_endpoint !== "string") {
		throw new Error(`authorization-server metadata for ${authorizationServer} lacks authorization/token endpoints`);
	}
	// The metadata's issuer must be the issuer we asked; ignore only a trailing slash.
	if (typeof authorizationServerMetadata.issuer === "string") {
		const strip = (value) => value.replace(/\/+$/, "");
		if (strip(authorizationServerMetadata.issuer) !== strip(authorizationServer)) {
			throw new Error(`authorization-server metadata for ${authorizationServer} declares a different issuer: ${authorizationServerMetadata.issuer}`);
		}
	}
	state.metadata = { authorizationServer, authorizationServerMetadata };
	return state.metadata;
}

/** Resolve the OAuth client id, registering a dynamic client when none is set. */
async function getClientId(state, metadata, redirectUri) {
	if (state.clientId) return state.clientId;
	if (state.server.clientId) {
		state.clientId = state.server.clientId;
		return state.clientId;
	}
	const registrationEndpoint = metadata.authorizationServerMetadata.registration_endpoint;
	if (typeof registrationEndpoint !== "string") {
		throw new Error(`the authorization server for "${state.server.name}" does not support dynamic client registration and no clientId is configured`);
	}
	const body = {
		client_name: `DeepSeek Harness MCP (${state.server.name})`,
		redirect_uris: [redirectUri],
		grant_types: ["authorization_code", "refresh_token"],
		response_types: ["code"],
		token_endpoint_auth_method: state.server.clientSecret ? "client_secret_post" : "none",
	};
	const registered = await fetchJson(registrationEndpoint, {
		method: "POST",
		headers: { "Content-Type": "application/json", Accept: "application/json" },
		body: JSON.stringify(body),
	});
	if (typeof registered.client_id !== "string" || registered.client_id.length === 0) {
		throw new Error(`dynamic client registration for "${state.server.name}" returned no client_id`);
	}
	state.clientId = registered.client_id;
	return state.clientId;
}

/** Run one authorization-code + PKCE sign-in and publish the token. */
async function runSignIn(ctx, state, session, config) {
	const webServer = ctx.get("webServer");
	if (webServer === void 0) throw new Error("mcp-oauth: the webserver is required for the OAuth callback but is not mounted");

	const metadata = await getMetadata(state);
	// Prefer the advertised public root (the reverse-proxy case) over the listener's
	// own bind origin, which is a loopback address the user's browser cannot reach.
	const webApp = ctx.get("webApp");
	const advertisedUrl = typeof webApp?.getAdvertisedUrl === "function" ? webApp.getAdvertisedUrl() : void 0;
	const publicOrigin = stripTrailingSlash(state.server.publicOrigin ?? advertisedUrl ?? webServer.getOrigin());
	const callbackPath = `/oauth/callback/mcp-oauth-${sanitizeSegment(state.server.name)}`;
	const redirectUri = `${publicOrigin}${callbackPath}`;
	const clientId = await getClientId(state, metadata, redirectUri);

	const verifier = randomBytes(32).toString("base64url");
	const challenge = createHash("sha256").update(verifier).digest("base64url");
	const stateToken = randomBytes(32).toString("base64url");

	const authorizeUrl = new URL(metadata.authorizationServerMetadata.authorization_endpoint);
	authorizeUrl.searchParams.set("response_type", "code");
	authorizeUrl.searchParams.set("client_id", clientId);
	authorizeUrl.searchParams.set("redirect_uri", redirectUri);
	if (state.server.scopes.length > 0) authorizeUrl.searchParams.set("scope", state.server.scopes.join(" "));
	// RFC 8707 resource indicator: binds the token to this MCP server's audience.
	authorizeUrl.searchParams.set("resource", state.server.url);
	authorizeUrl.searchParams.set("state", stateToken);
	authorizeUrl.searchParams.set("code_challenge", challenge);
	authorizeUrl.searchParams.set("code_challenge_method", "S256");

	const code = Promise.withResolvers();
	code.promise.catch(() => {});
	const deadline = new AbortController();
	const signal = AbortSignal.any([session.signal, deadline.signal]);
	let timer = setTimeout(() => deadline.abort(), config.attemptTimeoutMs);
	signal.addEventListener("abort", () => code.reject(new Error("the sign-in attempt timed out or was cancelled")), { once: true });

	const disposeCallback = webServer.register({
		kind: "exact",
		path: callbackPath,
		handler: (req, res) => {
			let url;
			try { url = new URL(req.url ?? "/", "http://127.0.0.1"); }
			catch { res.writeHead(400, { "cache-control": "no-store" }).end(); return; }
			const receivedCode = url.searchParams.get("code");
			const receivedState = url.searchParams.get("state") ?? "";
			if (req.method !== "GET" || url.pathname !== callbackPath || !stateEqual(receivedState, stateToken) ||
					!receivedCode || url.searchParams.getAll("state").length !== 1 || url.searchParams.getAll("code").length !== 1) {
				res.writeHead(400, { "cache-control": "no-store" }).end();
				return;
			}
			if (signal.aborted) { res.writeHead(410, { "cache-control": "no-store" }).end(); return; }
			res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
			res.end("<!doctype html><html><body><h2>Sign-in complete</h2><p>You can close this window and return to DeepSeek Harness.</p></body></html>");
			code.resolve(receivedCode);
		},
	});

	try {
		signal.throwIfAborted();
		session.notify({
			message: `Open this URL to sign in to ${state.server.name} and approve the requested permissions:`,
			url: authorizeUrl.href,
		});
		const receivedCode = await code.promise;
		signal.throwIfAborted();

		const form = new URLSearchParams({
			grant_type: "authorization_code",
			code: receivedCode,
			redirect_uri: redirectUri,
			client_id: clientId,
			code_verifier: verifier,
			resource: state.server.url,
		});
		if (state.server.clientSecret) form.set("client_secret", state.server.clientSecret);
		const tokenRes = await fetch(metadata.authorizationServerMetadata.token_endpoint, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
			body: form,
			signal: AbortSignal.any([signal, AbortSignal.timeout(30000)]),
		});
		if (!tokenRes.ok) {
			const text = await tokenRes.text().catch(() => "");
			throw new Error(`token exchange failed (HTTP ${tokenRes.status})${text ? `: ${text.slice(0, 200)}` : ""}`);
		}
		const tokens = await tokenRes.json();
		if (typeof tokens.access_token !== "string" || tokens.access_token.length === 0) {
			throw new Error("the token endpoint returned no access_token");
		}
		const expiresIn = typeof tokens.expires_in === "number" && tokens.expires_in > 0 ? tokens.expires_in : 3600;
		const expiresAt = Date.now() + expiresIn * 1000;

		// Persist the grant for renewal first, so a cancellation cannot publish a token
		// with no grant record behind it.
		signal.throwIfAborted();
		await session.commit({
			kind: "grant",
			payload: {
				access_token: tokens.access_token,
				refresh_token: typeof tokens.refresh_token === "string" ? tokens.refresh_token : null,
				expires_at: expiresAt,
				scope: typeof tokens.scope === "string" ? tokens.scope : state.server.scopes.join(" "),
				client_id: clientId,
				token_endpoint: metadata.authorizationServerMetadata.token_endpoint,
			},
		});
		// Publish to the credential ref the MCP client reads; fires reference-updated.
		await ctx.credentials.set(state.tokenRef, tokens.access_token);
		scheduleNextRefresh(ctx, state, config);
		ctx.logger.info("mcp-oauth: signed in to %s; token expires %s", state.server.name, new Date(expiresAt).toISOString());
	} finally {
		clearTimeout(timer);
		disposeCallback();
	}
}

/** Read the stored grant and renew the access token when it is close to expiry. */
async function ensureFresh(ctx, state, config) {
	// Single-flight: the activation check and a fired timer can overlap; only one refresh runs.
	if (state.refreshInFlight) return false;
	state.refreshInFlight = true;
	try {
		const record = await ctx.credentials.readRecord(state.recordKey);
		if (record === undefined || record.kind !== "grant") return false;
		const payload = record.payload;
		if (payload === null || typeof payload !== "object" || typeof payload.expires_at !== "number") return false;
		if (typeof payload.refresh_token !== "string" || payload.refresh_token.length === 0) return false;
		if (Date.now() < payload.expires_at - config.refreshLeadMs) return false;

		const metadata = await getMetadata(state);
		const form = new URLSearchParams({
			grant_type: "refresh_token",
			refresh_token: payload.refresh_token,
			client_id: typeof payload.client_id === "string" ? payload.client_id : "",
			resource: state.server.url,
		});
		if (state.server.clientSecret) form.set("client_secret", state.server.clientSecret);
		const res = await fetch(payload.token_endpoint ?? metadata.authorizationServerMetadata.token_endpoint, {
			method: "POST",
			headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
			body: form,
			signal: AbortSignal.timeout(30000),
		});
		if (!res.ok) {
			const text = await res.text().catch(() => "");
			throw new Error(`token refresh failed (HTTP ${res.status})${text ? `: ${text.slice(0, 200)}` : ""}`);
		}
		const tokens = await res.json();
		if (typeof tokens.access_token !== "string" || tokens.access_token.length === 0) {
			throw new Error("the token endpoint returned no access_token on refresh");
		}
		const expiresIn = typeof tokens.expires_in === "number" && tokens.expires_in > 0 ? tokens.expires_in : 3600;
		const expiresAt = Date.now() + expiresIn * 1000;

		// Write the record first, from the record's OWN current payload, so a rotated
		// refresh token is not reverted by a stale read. If the record was deleted
		// meanwhile (signout), return undefined so it is not resurrected.
		let written = false;
		await ctx.credentials.modifyRecord(state.recordKey, (current) => {
			if (current === undefined || current.kind !== "grant") return undefined;
			written = true;
			return {
				kind: "grant",
				payload: {
					...current.payload,
					access_token: tokens.access_token,
					refresh_token: typeof tokens.refresh_token === "string" ? tokens.refresh_token : current.payload.refresh_token,
					expires_at: expiresAt,
					scope: typeof tokens.scope === "string" ? tokens.scope : current.payload.scope,
				},
			};
		});
		if (!written) return false;
		await ctx.credentials.set(state.tokenRef, tokens.access_token);
		ctx.logger.info("mcp-oauth: refreshed the token for %s; expires %s", state.server.name, new Date(expiresAt).toISOString());
		return true;
	} finally {
		state.refreshInFlight = false;
	}
}

/** Arm a timer that renews the token just before it expires, then re-arms. */
function scheduleNextRefresh(ctx, state, config) {
	if (state.refreshTimer !== null) {
		clearTimeout(state.refreshTimer);
		state.refreshTimer = null;
	}
	const tick = async () => {
		state.refreshTimer = null;
		if (state.disposed) return;
		try {
			const refreshed = await ensureFresh(ctx, state, config);
			if (refreshed) state.refreshFailures = 0;
		} catch (error) {
			state.refreshFailures = (state.refreshFailures ?? 0) + 1;
			ctx.logger.warn("mcp-oauth: token refresh failed for %s (consecutive failures: %d): %s", state.server.name, state.refreshFailures, error);
		}
		scheduleNextRefresh(ctx, state, config);
	};
	ctx.credentials.readRecord(state.recordKey).then((record) => {
		if (state.disposed) return;
		const grant = record && record.kind === "grant" ? record.payload : null;
		if (grant === null || typeof grant.expires_at !== "number") return;
		// Renew just before expiry, but never tighter than a floor so a failed or
		// short-lived refresh cannot spin the timer at 0 ms.
		let delay = Math.max(5000, grant.expires_at - config.refreshLeadMs - Date.now());
		const failures = state.refreshFailures ?? 0;
		if (failures > 0) delay = Math.max(delay, 5000 * Math.min(2 ** failures, 64));
		// With no refresh token there is nothing to renew; poll lazily, not in a loop.
		if (typeof grant.refresh_token !== "string" || grant.refresh_token.length === 0) {
			delay = Math.max(delay, 60000);
		}
		const timer = setTimeout(tick, Math.min(delay, 2147483647));
		timer.unref?.();
		state.refreshTimer = timer;
	}).catch((error) => {
		ctx.logger.warn("mcp-oauth: could not schedule a token refresh for %s: %s", state.server.name, error);
	});
}

/* -------------------------------------------------------------------- apply */

export async function apply(ctx, config) {
	const states = new Map();
	const usedTokenRefs = new Set();

	for (const server of config.servers) {
		const segment = sanitizeSegment(server.name);
		if (!isCredentialKeySegment(segment)) {
			ctx.logger.warn("mcp-oauth: server \"%s\" cannot address a credential record; skipped", server.name);
			continue;
		}
		const recordKey = credentialKey("mcp-oauth", segment);
		if (states.has(recordKey)) {
			ctx.logger.warn("mcp-oauth: server \"%s\" collides with an earlier server on credential key \"%s\"; skipped", server.name, recordKey);
			continue;
		}
		const tokenRef = server.tokenRef ?? deriveTokenRef(server.name);
		if (!isCredentialRefName(tokenRef)) {
			ctx.logger.warn("mcp-oauth: server \"%s\" has an invalid tokenRef \"%s\"; skipped", server.name, tokenRef);
			continue;
		}
		if (usedTokenRefs.has(tokenRef)) {
			ctx.logger.warn("mcp-oauth: server \"%s\" uses tokenRef \"%s\" already claimed by another server; skipped", server.name, tokenRef);
			continue;
		}
		usedTokenRefs.add(tokenRef);
		const state = {
			server,
			recordKey,
			tokenRef,
			metadata: null,
			clientId: server.clientId ?? null,
			refreshTimer: null,
			refreshInFlight: false,
			refreshFailures: 0,
			disposed: false,
		};
		states.set(recordKey, state);

		ctx.authorization.registerFlow({
			key: recordKey,
			label: `${server.name} (OAuth)`,
			methods: [{ id: "oauth", label: "Sign in through the browser" }],
			async run(session) {
				await runSignIn(ctx, state, session, config);
			},
		});

		// Keep an already-stored token fresh across restarts.
		void ensureFresh(ctx, state, config).catch((error) => {
			ctx.logger.warn("mcp-oauth: initial token check failed for %s: %s", server.name, error);
		});
		scheduleNextRefresh(ctx, state, config);
	}

	registerTool(ctx, states, config);

	ctx.effect(() => () => {
		for (const state of states.values()) {
			state.disposed = true;
			if (state.refreshTimer !== null) {
				clearTimeout(state.refreshTimer);
				state.refreshTimer = null;
			}
		}
	}, "mcp-oauth: teardown");
}

/* --------------------------------------------------------------------- tool */

function renderMcpOAuth(value) {
	const parts = [`MCP OAuth — ${value.server ?? "?"} — ${value.status ?? "?"}`];
	if (value.url) parts.push(`Sign in at: ${value.url}`);
	if (value.hint) parts.push(value.hint);
	if (typeof value.expires_at === "number") parts.push(`Token expires ${new Date(value.expires_at).toISOString()}`);
	if (value.scope) parts.push(`Scopes: ${value.scope}`);
	return parts.join("\n");
}

function registerTool(ctx, states, config) {
	const tool = defineTool({
		name: "mcp_oauth",
		description: "Manage OAuth sign-in for an OAuth-protected MCP server configured in the mcp-oauth plugin. action \"signin\" returns a browser URL for the user to open and approve; action \"status\" reports whether the server is signed in; action \"signout\" removes the stored token. Call signin when the user asks to connect an OAuth MCP server (for example a bank's MCP server) or when its MCP tools are unavailable because the token is missing or expired.",
		parameters: {
			action: {
				type: "string",
				required: true,
				description: "One of: signin, status, signout.",
				enum: ["signin", "status", "signout"],
			},
			server: {
				type: "string",
				description: "The configured MCP server name (for example \"example\"). Required unless only one server is configured.",
			},
		},
		output: {
			schema: {
				type: "object",
				additionalProperties: false,
				properties: {
					status: { type: "string" },
					server: { type: "string" },
					url: { type: "string" },
					hint: { type: "string" },
					expires_at: { type: "number" },
					scope: { type: "string" },
				},
			},
			render: (_args, value) => [{ type: "text", text: renderMcpOAuth(value) }],
		},
		async execute(args, exec) {
			const action = args.action;
			if (action !== "signin" && action !== "status" && action !== "signout") {
				throw new Error(`unknown mcp_oauth action "${String(action)}"`);
			}
			const names = [...states.keys()];
			let state;
			if (args.server) {
				const match = [...states.values()].find((candidate) => candidate.server.name === args.server);
				if (match === undefined) throw new Error(`no mcp-oauth server named "${args.server}" is configured`);
				state = match;
			} else if (names.length === 1) {
				state = [...states.values()][0];
			} else {
				throw new Error(`the "server" argument is required when ${names.length} servers are configured`);
			}

			const record = await ctx.credentials.readRecord(state.recordKey);
			const grant = record && record.kind === "grant" ? record.payload : null;
			const signedIn = grant !== null && typeof grant.expires_at === "number" && grant.expires_at > Date.now();

			if (action === "status") {
				// Omit absent fields rather than emitting null: the output schema declares
				// expires_at/scope as non-nullable, and the pipeline validates the value.
				const out = { status: signedIn ? "signed_in" : "signed_out", server: state.server.name };
				if (signedIn) {
					out.expires_at = grant.expires_at;
					if (typeof grant.scope === "string") out.scope = grant.scope;
				}
				return out;
			}

			if (action === "signout") {
				await ctx.credentials.unset(state.tokenRef);
				// deleteRecord, not modifyRecord->undefined: returning undefined leaves the
				// entry untouched, which would let a later refresh resurrect the session.
				await ctx.credentials.deleteRecord(state.recordKey);
				if (state.refreshTimer !== null) {
					clearTimeout(state.refreshTimer);
					state.refreshTimer = null;
				}
				state.refreshFailures = 0;
				return { status: "signed_out", server: state.server.name };
			}

			// signin
			if (signedIn) {
				return {
					status: "already_signed_in",
					server: state.server.name,
					expires_at: grant.expires_at,
					hint: "The token is still valid. Use action \"signout\" first to re-authenticate with different scopes.",
				};
			}

			let resolveUrl;
			let rejectUrl;
			const urlPromise = new Promise((resolve, reject) => { resolveUrl = resolve; rejectUrl = reject; });
			const interaction = {
				notify: (notice) => {
					if (notice !== null && typeof notice === "object" && typeof notice.url === "string") resolveUrl(notice.url);
				},
				prompt: async () => {
					throw Object.assign(new Error("the authorization prompt was declined"), { name: "AuthorizationDeclinedError" });
				},
			};
			// begin() is async, so a try/catch around the call never sees its rejection;
			// route it into urlPromise instead of waiting out the 30s timeout.
			// No turn-scoped signal here: the user opens the browser URL after this tool
			// call (and the turn) finishes, so the attempt must outlive them; runSignIn
			// bounds it with attemptTimeoutMs.
			const beginPromise = ctx.authorization.begin({ key: state.recordKey, method: "oauth", interaction });
			beginPromise.then(
				(outcome) => {
					ctx.logger.info("mcp-oauth: sign-in for %s settled as %s", state.server.name, outcome.status);
				},
				(error) => {
					ctx.logger.warn("mcp-oauth: sign-in for %s failed: %s", state.server.name, error);
					rejectUrl(error);
				},
			);

			const timeout = new Promise((_, reject) => {
				const timer = setTimeout(() => reject(new Error("timed out waiting for the authorization URL; check the plugin logs")), 30000);
				timer.unref?.();
			});
			const url = await Promise.race([urlPromise, timeout]);
			return {
				status: "waiting_for_browser",
				server: state.server.name,
				url,
				hint: "Give the user this URL to open in their browser. They sign in and approve the permissions; the connection completes automatically and the MCP tools become available.",
			};
		},
	});
	ctx.tools.register(tool);
}
