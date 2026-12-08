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
