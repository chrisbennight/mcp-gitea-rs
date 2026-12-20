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
are created and deleted off the request threads, so a slow network file system
delays only the upload involved. A deletion that fails is logged with its error kind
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
