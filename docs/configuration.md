# Configuration

Pass configuration through environment variables. Docker's `--env-file .env`
is one local option; production operators can inject it through their secret
provider. No particular secret manager or gateway is required.

| Variable | Requirement or default |
| --- | --- |
| `GITEA_MCP_UPSTREAM_URL` | Required Gitea installation URL, before `/api/v1`; no default |
| `GITEA_MCP_SERVICE_TOKEN` | Required Gitea PAT for ordinary operations |
| `GITEA_MCP_TOKEN_USERNAME` | Optional token-administration account; configure together with password |
| `GITEA_MCP_TOKEN_PASSWORD` | Optional password; configure together with username |
| `GITEA_MCP_GATEWAY_BEARER_CURRENT` | Required ingress bearer, at least 32 bytes |
| `GITEA_MCP_GATEWAY_BEARER_PREVIOUS` | Optional previous bearer during rotation |
| `GITEA_MCP_IDENTITY_JWKS_URL` | Optional gateway verification-key URL; configure with issuer and actor |
| `GITEA_MCP_IDENTITY_ISSUER` | Exact expected issuer of signed gateway identity assertions |
| `GITEA_MCP_IDENTITY_ACTOR` | Exact expected gateway `act.sub` claim |
| `GITEA_MCP_AUTHENTIK_ISSUER` | Optional exact `iss` of Authentik access tokens accepted as the bearer; configure all four `AUTHENTIK` settings or none |
| `GITEA_MCP_AUTHENTIK_JWKS_URL` | Authentik provider's verification-key URL |
| `GITEA_MCP_AUTHENTIK_AUDIENCE` | Value the token's `aud` must contain, normally this server's MCP URL |
| `GITEA_MCP_AUTHENTIK_ACTOR` | Exact expected outermost `act.sub`: the client that exchanged the token |
| `GITEA_MCP_HOST` | Bind address, default `0.0.0.0` inside the container |
| `GITEA_MCP_PORT` | Listen port, default `8000` |
| `GITEA_MCP_ALLOWED_HOSTS` | Comma-separated Host allowlist; use the values in `.env.example` for the loopback Docker example |
| `GITEA_MCP_ALLOWED_ORIGINS` | Optional comma-separated HTTP(S) browser origins; unset rejects every present Origin header while allowing native clients without one |
| `GITEA_MCP_HTTP_TIMEOUT_SECONDS` | Upstream and secret-upload timeout; default 30. Package uploads use their own limits below |
| `GITEA_MCP_BODY_TIMEOUT_SECONDS` | MCP request-body deadline; default 30 |
| `GITEA_MCP_MAX_REQUEST_BYTES` | MCP request body limit; default 8 MiB. An approval token does not count toward it |
| `GITEA_MCP_MAX_RESPONSE_BYTES` | Largest Gitea response to an API operation read into memory, and so the largest stored result; default 16 MiB |
| `GITEA_MCP_MAX_STORED_BYTES` | Memory limit for stored results, plus a separate equal limit for uploaded secrets not yet used by a tool; default 64 MiB, a quarter of a 256 MiB container |
| `GITEA_MCP_MAX_REPLY_BYTES` | Longest result returned inline; a longer one is stored and the reply refers to it; default 64 KiB, at least 4 KiB |
| `GITEA_MCP_MAX_CONCURRENT_REQUESTS` | Tool calls that run at once and, counted separately, HTTP requests handled at once; further ones wait; default 8. Waiting calls keep their arguments in memory |
| `GITEA_MCP_FILE_PUBLIC_ORIGIN` | Optional bare HTTP(S) origin reachable by file-transfer clients; unset disables uploads and downloads |
| `GITEA_MCP_FILE_CLIENT_ORIGIN` | Optional client-reachable HTTPS origin. Lists `prepare_upload` and `prepare_download` (links use this origin). Needs `GITEA_MCP_FILE_PUBLIC_ORIGIN` |
| `GITEA_MCP_PACKAGE_STAGING_DIR` | Optional absolute directory for staged package files; unset turns `package_upload` off. Needs `GITEA_MCP_FILE_PUBLIC_ORIGIN` |
| `GITEA_MCP_PACKAGE_MAX_BYTES` | Largest package file; default 2 GiB (2147483648), allowed 65537 to 2^53 - 1 |
| `GITEA_MCP_PACKAGE_MAX_PENDING` | Package uploads authorized, arriving, staged, or being sent; default 4 |
| `GITEA_MCP_PACKAGE_MAX_DISK_BYTES` | Total declared size of pending package uploads; default twice the largest file (at most 2^53 - 1), at least the largest file |
| `GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS` | Time to receive one package file; default 1800 |
| `GITEA_MCP_PACKAGE_SEND_TIMEOUT_SECONDS` | Time to send one package file to Gitea; default 1800 |
| `GITEA_MCP_HUMAN_APPROVAL_ENABLED` | `true` turns on human approval for dangerous calls; default `false`, which refuses every gated call |
| `GITEA_MCP_APPROVAL_PUBLIC_URL` | Required when enabled: public approval origin, HTTPS unless loopback, with no path, query, or credentials |
| `GITEA_MCP_APPROVAL_PROXY_BEARER` | Required when enabled: bearer the sign-in proxy adds on approval routes, at least 32 visible ASCII characters (no spaces or line breaks) and different from the ingress bearers |
| `GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS` | Comma-separated exact IP addresses of the sign-in proxy; default `127.0.0.1,::1` |
| `GITEA_MCP_APPROVAL_APPROVER_USERS` | Required when enabled: comma-separated Authentik usernames (printable ASCII) allowed to decide |
| `GITEA_MCP_APPROVAL_DENIED_USERS` | Comma-separated usernames refused even if listed as approvers; default empty |
| `GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS` | Time to decide a request; default 900, allowed 1–86400 |
| `GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS` | Time to use a single approval; default 300, allowed 1–3600 |
| `GITEA_MCP_APPROVAL_MAX_HELD_BYTES` | Memory for the text of all approval requests being held; default 32 MiB. A request is always accepted when no other is held |
| `GITEA_MCP_LOG_LEVEL` | Verbosity filter for reviewed service diagnostics, default `info`; dependency payload events remain disabled |

The ingress bearer variable retains its historical `GATEWAY` name for
compatibility. A local operator can configure it directly in the client.
Rotate by setting the old current value as previous and installing a new
current value; update clients, then remove the previous value. Never reuse a
Gitea credential as the ingress bearer.

Without identity verification settings, both rotation bearers authenticate the
same operator and share retained results across MCP sessions. An unverified
`X-MCP-Identity` header cannot select a different owner. For gateway deployments,
configure all three identity variables. An MCP request with the ingress bearer can then carry a
signed `X-MCP-Identity` assertion: Ed25519, audience `gitea`, the configured issuer
and actor, and an `exp` and `nbf` (when present) checked with 30 seconds of
clock allowance. Invalid
assertions are rejected. A request with the ingress bearer and no assertion is
accepted, and all such requests count as the same operator.
The signed original issuer (or gateway issuer when omitted) and subject identify
the retained-result owner; session IDs,
bearer rotation, and assertion renewal do not change ownership. The gateway
continues to own policy and permission enforcement for upstream operations.

A gateway that exchanges each caller's token at Authentik (OAuth 2.0 token
exchange) can send the resulting access token as the bearer instead of the
ingress bearer and `X-MCP-Identity`. Configure all four `AUTHENTIK` settings to
accept such tokens; a partial set is a startup error, and without them nothing
changes. A bearer that exactly matches a rotation bearer always takes the
existing path. Any other bearer is accepted only if it is an RS256 token signed
by an RSA key from the Authentik key URL, with exactly the configured issuer, an
audience containing the configured value, an `exp` that has not passed and an
`nbf` (when present) that has passed, each with 30 seconds of clock allowance,
a non-empty `sub`, and an
outermost `act.sub` equal to the configured actor. A request that sends such a
token together with `X-MCP-Identity` is refused. Each accepted token is logged
at `info` level with its `sub` as `user` and, when present, its `act.act.sub` as
`program`. The Authentik issuer and `sub`
identify the retained-result owner, so results created through a gateway
assertion are not visible through an Authentik token unless the assertion names
the same issuer and subject.

Both JWKS URLs must use HTTPS or HTTP on a trusted private/loopback boundary.
Redirects and proxy environment settings are disabled for key retrieval. A
successful fetch is cached for 60 seconds, and a failed fetch is retried after
5 seconds. Keys from the last successful fetch keep verifying through failed
fetches for up to 5 minutes, so a brief key-service outage, such as a gateway
restart, does not reject callers. Publish overlapping keys before rotating
signing keys. A key removed from the published set stops verifying within 60
seconds, or within 5 minutes while the key service is unreachable.
Refused callers get HTTP 401 with the reason, which is also logged.
Stored results of all identities share `GITEA_MCP_MAX_STORED_BYTES` and expire
after 15 minutes. Uploaded secrets not yet used by a tool can use up to the same
amount in total, in addition to stored results. An upload that does not fit is
rejected with HTTP 507 and an error naming this setting.

## Human approval

A few dangerous Gitea calls need a named person's approval on a page this server
serves at `/approval`; see [human approval](architecture/security.md#human-approval)
for the list, the flow, and what the sign-in proxy must do. Without
`GITEA_MCP_HUMAN_APPROVAL_ENABLED=true` those calls are refused and nothing is
sent. Startup refuses an enabled configuration that is incomplete or invalid,
including one whose denied list covers every approver. The page shares the MCP
listener and port; route only the approval host's `/approval` paths to it
through the sign-in proxy. Approval state is in memory, so run one replica.

Use HTTPS for remote credential transport. Plain HTTP is appropriate only on a
trusted local/private transport boundary. The HTTP listener itself does not
terminate TLS. Configure a reverse proxy when TLS termination is needed.

Browser clients must use an explicitly configured origin. Origins include the
scheme, host, and optional port; wildcard, opaque `null`, and path values are
not accepted. Preserve the client's Origin through a reverse proxy. This check
does not replace bearer authentication or the Host allowlist, and does not add
CORS support. Native clients can omit Origin.

The HTTP admission limit bounds body buffering through response construction;
an independent execution limit is shared across all MCP sessions and sessionless
requests and held while
tools and workflows run and construct their results. Resource reads use the same
execution capacity. A request or call above a limit waits for a free slot, and a
waiting call that the client cancels is never sent. A stalled MCP body receives HTTP 408 on its own
deadline. These bounds do not limit the lifetime of an idle SSE connection or
the client's download speed; keep connection limits at the reverse proxy.
Cancelling a submitted upstream call does not imply that its mutation was
reversed. Capacity remains held until that call returns or reaches its upstream
timeout, and ambiguous mutation outcomes must not be replayed automatically.

Only events on the reviewed `gitea_server::diagnostics` target are logged.
Debug and trace filters cannot enable dependency events or spans containing
protocol messages, headers, tool arguments, or retained payloads. Safe diagnostics
include the listening address, HTTP method/status, and normalized upload error
codes; dependency upgrades must pass the protocol logging regression tests.

Gitea scopes and account permissions determine upstream authority. Start with
read scopes for the domains you need, and enable write or administrative access
only for intended tasks. Token lifecycle manages the configured account's PATs;
callers cannot supply upstream credentials. The one exception to "the
configured account" is `access_token_to_secrets`, which creates a token for
another, non-administrator account and stores it only in repository secrets; see
[tokens for other accounts](architecture/security.md#tokens-for-other-accounts). Revocation
accepts exactly one numeric ID or unambiguous name. Token names cannot be
numeric selectors, including signed forms.

Omit both token-administration variables for PAT-only use. Empty values also
count as omitted. To enable token administration, use a dedicated account that
supports password-based API authentication; do not weaken a human account's
authentication for this optional capability. Configuring only one variable is
a startup error. Token tools remain visible, but calls fail with configuration
guidance when credentials are absent.
A bootstrap request that includes `access_token` is refused before any upstream
request, so missing credentials cannot leave a partially created repository.
Configured credentials are validated at startup; malformed credentials are not
silently treated as an unavailable optional feature.

Without `prepare_upload`, file upload requires `files/authorizeUpload`, the `x-mcp-file` argument extension,
and the returned upload URL/header contract. A secret value stays in bounded
process memory, is consumed once, and is never returned. Use a bare origin without a path
prefix. Uploads and retained results are not durable across process restarts;
multiple replicas require routing an identity and its file transfers to the same process.
Package uploads stage files on disk in `GITEA_MCP_PACKAGE_STAGING_DIR`, which
should be a volume with room for `GITEA_MCP_PACKAGE_MAX_DISK_BYTES`; a network
file system works. The server creates the directory if it is missing, deletes
the files it left there before, and checks at startup that it can create and
delete a file there, stopping with an error naming the setting if it cannot.
Give the directory to the server's user (uid 65532 in the image) and to nothing
else. The service token needs the `write:package` scope, and Gitea's own
package size and quota limits still apply to its account.
Hosts can use `files/authorizeDownload` as the owning identity to obtain a
short-lived grant for a retained result. Download authorization preserves size,
digest, and sensitivity metadata; its transfer headers stay inside the host runtime.
The `GITEA_MCP_FILE_CLIENT_ORIGIN` proxy must forward `PUT /files/upload/{id}` and
`GET /files/download/{id}` to this server without proxy sign-in. The short-lived
credential in the request header authorizes each transfer.
Do not promise multi-user isolation from a shared bearer.
