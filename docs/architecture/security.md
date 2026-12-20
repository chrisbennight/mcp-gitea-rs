# Security

## Access

- Every `/mcp` request needs the ingress bearer token. During rotation the
  previous token also works.
- When the `GITEA_MCP_AUTHENTIK_*` settings are configured, an Authentik access
  token from a token-exchanging gateway can stand in for the ingress bearer
  and `X-MCP-Identity`; see [configuration](../configuration.md).
- The service has one operator. Per-user identity, policy, approval, and audit
  belong in an external gateway.
- Browser `Origin` headers must match an explicit list; an empty list refuses
  any `Origin`. Clients that send no `Origin` are allowed. Host and bearer
  checks always apply.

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

## Changes to Gitea

- Everything that can be checked is checked before calling Gitea.
- Each change is sent once. If the outcome is unknown, for example because the
  connection dropped after sending, the server reports that and does not retry.
