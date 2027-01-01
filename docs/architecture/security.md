# Security

## Access

- Every `/mcp` request needs the ingress bearer token. During rotation the
  previous token also works.
- When the `GITEA_MCP_AUTHENTIK_*` settings are configured, an Authentik access
  token from a token-exchanging gateway can stand in for the ingress bearer
  and `X-MCP-Identity`; see [configuration](../configuration.md).
- The service has one operator. Per-user identity, policy, and audit belong in
  an external gateway. The one exception is [human approval](#human-approval)
  for a few dangerous Gitea calls, which this server enforces itself.
- Browser `Origin` headers must match an explicit list; an empty list refuses
  any `Origin`. Clients that send no `Origin` are allowed. Host and bearer
  checks always apply.

## Human approval

A few Gitea calls can cause severe, hard-to-undo damage. Each of these calls
requires a named person's approval on an approval page served by this server.
The person can approve that exact call once, approve for a period, or deny it.
The approval follows the same contract as authentik-mcp-rs, so agents see one
convention across servers.

### Which calls are gated

The list is reviewed and lives in `scripts/generate_api.py`, which marks each
operation in the generated catalog with `human_approval`:

- Always: `deleteCurrentToken` (it deletes the token this server uses, which
  disables the server), `orgDeleteRepos`, `approveWorkflowRun`, `repoDelete`,
  `orgDelete`, `adminDeleteUser`, `adminDeleteUnadoptedRepository`,
  `repoTransfer`, `acceptRepoTransfer`, `adminCreateHook`, `adminEditHook`,
  and `repoDeleteBranchProtection`.
- Only when the arguments ask for it: `repoEdit` with `body.private` false and
  `orgEdit` with `body.visibility` `public` (they make something public), and
  `adminEditUser` with `body.admin` true (it grants site administrator rights).
  The server does not read the current state first, so such a call is gated
  even if the repository or organization is already public or the user is
  already an administrator.
- The hand-written `access_token_revoke` tool, on every call.
- The hand-written `repository_bootstrap` tool when it may adopt an existing
  repository (`if_exists` `adopt`) and its settings set `private` to false,
  because that can make the repository public. The check runs after the tool's
  own checks and before its first request, so approval is never needed part way
  through. Whether the repository exists is not read first. Creating a new
  public repository needs no approval.

No other hand-written tool calls a gated operation. `access_token_to_secrets`
revokes, by its ID, only a token it created in the same call that no secret
holds; that cleanup is not the `access_token_revoke` tool and is not gated.
Undo steps that `repository_bootstrap` returns, such as `repoDelete`, are only
reported; running them goes through the gated tools.

Everything else, including routine deletes of issues, branches, labels, secrets
and hooks, is not gated. Risk classes do not change. `catalog_describe` states
the rule in the guidance of each gated operation. The gateway's own review flag
is not set on the API tools, so a person is not asked twice.

### The flow

A gated call first passes every normal check, including the checks made while
building the request, such as refusing an empty path value. A call that fails
them is refused as usual and never asks for approval. Without `approval_token`, the
server sends nothing to Gitea, records a pending request, and returns
`isError: true` with this JSON as text:

```json
{
  "error": {
    "code": "approval_required",
    "category": "approvalRequired",
    "tool": "api_destroy",
    "message": "human approval is required, and nothing was sent to Gitea. ..."
  },
  "approval": {
    "reason": "required",
    "approvalUrl": "https://approvals.example.test/approval",
    "approvalToken": "<opaque token for the calling host to keep>",
    "session": { "state": "pending", "mode": null, "remainingSeconds": 900 }
  }
}
```

The result metadata also reports `outcome: not_sent` and, for an API tool, the
operation's identity. Because the token is a credential, any refusal containing
`approvalToken` is marked `org.cacahuate/sensitiveResult: true`. Ask an approver
to open the page, and keep the token. `approvalUrl` is always the address of the
whole page, never a single request. After approval, repeat the call with the
same arguments and `approval_token`. Both `access_token_revoke` and
`repository_bootstrap` accept `approval_token`, as does every API tool except
`api_read`. These tools reject `approval_token` on calls that do not need
approval.

"Approve once" is bound to the tool, the operation and its arguments (object key
order does not matter, and an operation's name and upstream ID count as the same
operation), and the caller identity verified by the transport (a gateway
identity assertion or an Authentik token). With the shared bearer alone, every
holder of the bearer is treated as the same caller. The approval allows one
attempt and is consumed before the request is sent, so it is spent even if the
attempt fails or its outcome is unknown. An unknown outcome is reported and
never retried; any new attempt requires a new approval. Approving a request
never starts the work on its own.

"Approve for duration" is bound only to the caller. Until the period ends, the
same token allows every call by that caller on this server that needs approval,
with any arguments and any number of times, including deleting repositories. The
approver chooses the duration, from 1 second to 24 hours, and using the approval
does not extend it. Any approver can revoke an active approval on the page.
Revoking takes effect on the next call; it does not stop a call that is already
running.

Refused retries return the same error code with one of these `approval.reason`
values, and send nothing:

| Reason | Meaning |
| --- | --- |
| `pending` | No decision yet; the page address and token are returned again |
| `denied` | An approver denied the request |
| `expired` | The request was not decided in time, the approval was not used in time, or the approved period ended |
| `consumed` | The single attempt was already admitted |
| `revoked` | A person revoked the approval |
| `requestMismatch` | The token belongs to another caller or, unless a period was approved, to another tool or different arguments; the token is not consumed, and no page address is returned |
| `unknownSession` | The token is malformed, unknown, or was dropped after expiry or a restart. A token that is not 43 characters long is refused earlier, as an invalid argument |
| `capacity` | Too many requests, or too much text in them, are being held; try again later |

For every reason except `pending`, call again without `approval_token` to start
over. A request waits `GITEA_MCP_APPROVAL_PENDING_TTL_SECONDS` (default 900) for
a decision, and a single approval must be used within
`GITEA_MCP_APPROVAL_ONCE_TTL_SECONDS` (default 300). Finished requests are kept
for one additional pending window so a retry can report why it was refused.
State is kept in memory within one process and holds at most 256 requests and
4 MiB of displayed text; a restart drops all pending and approved requests.

If human approval is not enabled, every gated call returns
`approval_unavailable` and sends nothing. This server has no stdio transport.

### What the approver sees

The page shows each request's action and target at the top. Below that, it shows
the tool, why approval is needed for a conditional call, the operation ID with
its HTTP method and path, who made the request, and every argument, with objects
shown field by field. `deleteCurrentToken` carries a warning that the server
stops working until it gets a new token. Arguments named like credentials
(`password`, `secret`, `token`, `authorization_header`, `mirror_password`,
`mirror_token` and similar), and text settings whose names contain `password`,
`secret`, `token`, `credential`, `authorization` or `private_key` (such as a
webhook's `bot_token`), are shown only as present with their length; the
approval still binds their exact value. Anything other than printable ASCII is
shown as `\u{code}`, as is a space at either end, and a backslash is shown
twice, so hidden or look-alike characters stay visible. A request is limited to
64 lines, 64 bytes per label, 2,048 bytes per value, and 131,072 bytes in all. A
call over a limit returns `approval_not_showable`, creates no request, and sends
nothing.

### The approval page

The same process serves the approval page at `/approval`, its data at
`GET /approval/api`, and decisions at `POST /approval/api/requests/{request ID}`
with a body of `{"decision": "approve"}`,
`{"decision": "timed", "durationSeconds": 1800}`, `{"decision": "deny"}`, or
`{"decision": "revoke"}`. Place the public approval host behind a sign-in proxy
(for example, Traefik with Authentik forward authentication) that:

1. protects `/approval` and everything under it, for people only;
2. removes any client-supplied `Authorization` and `X-Authentik-Username`
   headers, then adds `Authorization: Bearer <approval proxy bearer>` and the
   verified `X-Authentik-Username`;
3. keeps the public `Host` and the browser's `Origin`.

Every approval route refuses with HTTP 403 unless all of these hold: the TCP
peer is one of `GITEA_MCP_APPROVAL_TRUSTED_PROXY_IPS` (forwarded-address
headers are not trusted); `Host` is the host of `GITEA_MCP_APPROVAL_PUBLIC_URL`;
the bearer equals the approval proxy bearer, compared in constant time; and
`X-Authentik-Username` is listed in `GITEA_MCP_APPROVAL_APPROVER_USERS` and not
in `GITEA_MCP_APPROVAL_DENIED_USERS`. A decision also needs an `Origin` equal
to the approval origin and the approver's anti-forgery token from
`GET /approval/api` in `X-CSRF-Token`. Each approver's token is random and made
at startup. Responses are not cacheable and use a strict content security
policy. At most 16 page requests run at once (more get HTTP 503), and each must
finish within ten seconds (HTTP 408).

Approval tokens and the proxy bearer never appear in logs, errors, or URLs.
Requests, uses, and decisions are logged with the public request ID, the tool,
and the approver's name. Configuration is in
[configuration](../configuration.md#human-approval).

## Gitea credentials

- Normal calls use the service's personal access token.
- `access_token_create`, `access_token_list`, and `access_token_revoke` use a
  separate username and password, because Gitea requires them for token
  management. They are optional. Setting only one of the two is a startup error.
  Without them the token tools stay listed and report the missing setting.
- `repository_bootstrap` checks whether it needs those credentials before
  sending anything to Gitea.
- A caller can never choose or supply a Gitea credential.

## Tokens for other accounts

`access_token_to_secrets` creates a token for another Gitea account and writes
it straight into repository Actions secrets. It lets an automated caller give a
workflow its own narrow identity without the token value passing through a
model, a transcript, or an uploaded file.

- For any account other than itself, Gitea allows this only when the
  token-administration account is a site administrator. That account then has
  the power to create tokens for anyone; this tool narrows what a caller can do
  with it. A non-administrator token-administration account can still use the
  tool to put a token for itself into secrets, which `access_token_create`
  already allows, so a non-administrator account does not switch the tool off.
- The target account is read first. The tool refuses an administrator, an
  account prohibited from signing in, and an inactive account. Gitea reports
  an account as inactive to a caller that may not see its status, so an
  account whose status cannot be read is refused too, as is an account whose
  administrator or sign-in flag Gitea leaves out.
- The `all` scope and both `admin` scopes are refused, so the token cannot
  carry site administration.
- Every argument and every secret target is checked before the token exists.
- The value is written to each secret and then dropped. It is never returned
  or logged.
- A write counts as refused only when it was never sent or Gitea answered with
  a 4xx status. Any other failure, such as a proxy's 502, is reported as
  `unknown`, because the request may have reached Gitea.
- If every write was refused, the token is revoked, and `revocation` says
  whether that worked: `revoked`, `failed` (the token still exists), or
  `unknown`. A 404 counts as revoked, because the token is already gone. If
  any write may have landed, the token is kept, because that
  secret may hold it, and `revocation` is `not_needed`.
- If token creation fails without a clear refusal (Gitea's reply could not be
  read, or a proxy failed after forwarding the request), the token may exist
  with an unknown ID. It is not revoked by name, because by then the name could
  belong to another token that a workflow uses. The error reports the outcome
  as unknown and names the token and account, so a person can check whether
  this call created it before revoking it. The audit event is
  `create_outcome_unknown`.
- A write counts as stored only on 201 (created) or 204 (replaced), the
  statuses Gitea documents for this operation.
- Every call that runs logs exactly one event at `info` level (a call refused
  because the server is at its execution capacity never runs and is not
  logged): the caller's identity,
  the target account, the token name, ID, and scopes, how many secrets were
  stored, the revocation result, and how the call ended, including refusals. A
  call refused by the published schema, such as one asking for an `admin`
  scope, is logged without its arguments. Setting `GITEA_MCP_LOG_LEVEL` above
  `info` drops these events, so keep the default where they are needed. The caller is named only when the transport verified one
  (gateway identity assertion or Authentik token); with the shared bearer alone
  the event records the caller as `unverified`.
- An account could be made an administrator between the check and the token's
  creation. Gitea has no conditional token creation, so this short window
  remains; changing an account to administrator is itself an administrator
  action.

## Never in output

- Credentials and new token values never appear in logs or errors.
- Argument errors describe what is wrong without quoting submitted values; see
  [rejected arguments](api.md#rejected-arguments). This includes operation and
  tool names, filter values, and stored-result URIs that match nothing.
- Production logs contain only this service's own diagnostics. Logging from
  dependencies cannot be turned on, because the MCP library can log complete
  requests and results. Tests check this after dependency updates.

## Secret uploads

`repository_secret_set` sets a repository secret without the value
passing through the model:

1. The client gets a single-use upload grant: a URL plus a credential header,
   valid for 60 seconds and up to 64 KiB. It uploads the value directly.
2. The tool receives a single-use reference to the upload, not the value.
3. The server checks the optional size and SHA-256, keeps the value only in
   memory, uses the reference once, and never returns the value.

The upload credential is compared in constant time and is never a tool
argument. The
number of pending uploads is limited. Repository and secret names are checked
before the reference is used. Gitea's own secret operation, which takes the
value inline, remains available through the API tools for completeness.

## Package uploads

`package_upload` publishes a file to Gitea's generic package registry the same
way, without the file passing through the model and without a Gitea credential
reaching the caller:

1. The client asks for an upload grant and declares the file's size and
   SHA-256. A declared size above 64 KiB makes it a package upload, and its
   digest is required.
2. It uploads the file to the grant's URL. The server writes the body to a
   file in the operator's staging directory as it arrives, and keeps the file
   only if the whole body matches the declared size and digest.
3. The tool checks the destination names first, then takes the reference once,
   sends the file to Gitea with the service token, and deletes it.

Package uploads differ from secret uploads:

| | Secret uploads | Package uploads |
| --- | --- | --- |
| Size | At most 64 KiB | Above 64 KiB, up to the operator's maximum |
| Storage | Memory only, zeroed after use | A file in the staging directory, never held whole in memory |
| Reference | `gitea-secret://staged/...` | `gitea-package://staged/...` |
| Body time limit | `GITEA_MCP_HTTP_TIMEOUT_SECONDS` | `GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS` |

Neither tool accepts the other's reference, and a refused reference is not
consumed. The upload grant does not say which tool will use it, so the declared
size decides: 64 KiB or less, or no size, is a secret upload; anything larger
is a package upload. `package_upload` therefore refuses every upload of 64 KiB
or less, so a secret value can never be published as a package. Package files
of 64 KiB or less cannot be published with this tool.

Staged files have random names and are deleted when used, when they expire 60
seconds after arriving, when an upload fails, and at startup. Only names this
server creates are deleted, and startup stops if one cannot be deleted. Files
are created, closed, and deleted off the request threads, so a slow network file system
delays only the upload involved. A file's share of the disk total is returned
only after it is closed and deleted. A deletion that fails is logged with its error kind
and no file name; the file's size stays counted against the disk total, and
the next startup removes the file. Package uploads are
off until `GITEA_MCP_PACKAGE_STAGING_DIR` is set; the tool stays listed and
reports the missing setting. The staging directory must not be shared with
anything else that cleans it, and its files are readable only by the server's
user.

The file is sent once. If the connection drops after sending began, the result
reports `sent_outcome_unknown` and says to list the version's files with the
`listPackageFiles` operation to see whether the file arrived. It is never
retried automatically. The service token needs the `write:package` scope.

## Changes to Gitea

- Everything that can be checked is checked before calling Gitea.
- Each change is sent once. If the outcome is unknown, for example because the
  connection dropped after sending, the server reports that and does not retry.
