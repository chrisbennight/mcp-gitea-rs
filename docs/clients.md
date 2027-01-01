# MCP client compatibility

Use a client that supports Streamable HTTP, a custom Authorization header, and
either MCP session headers or MCP protocol 2026-07-28, which has no sessions.
The server accepts protocol versions 2024-11-05 through 2026-07-28; see
[MCP protocol versions](architecture/api.md#mcp-protocol-versions). Configure the `/mcp` endpoint and keep the ingress bearer in
the client's local secret configuration. Stdio and the older separate `/sse`
transport are not provided.

The [compatibility checks](../scripts/compatibility/README.md) run these
official SDKs against the container on each protocol era, and CI runs them
before an image is published:

| Client | Protocol | Result |
| --- | --- | --- |
| Python MCP SDK 2.2.0, explicit initialization handshake | 2025-11-25, in a session | Tool schemas, catalog discovery, upstream reads, and stored-result retrieval from a second session passed |
| Python MCP SDK 2.2.0, default `Client` (probes with `server/discover`) | 2026-07-28, no session | Same checks passed; no session ID was issued |
| TypeScript MCP client 2.4.0 (`@modelcontextprotocol/client`), `mode: 'legacy'` | 2025-11-25, in a session | Same checks passed |
| TypeScript MCP client 2.4.0, pinned to 2026-07-28 | 2026-07-28, no session | Same checks passed |

The checks share one operator bearer, so they show retrieval across sessions and
requests, not isolation between callers; identity ownership has its own server
tests. They use a local Gitea fake for controlled responses; the separate token
and bootstrap integration tests exercise disposable Gitea. These results do not
establish compatibility with every application built on those SDKs.

The Python SDK logs `Session termination failed: 202` because this server's
pinned Rust transport returns HTTP 202 to DELETE. The compatibility check
separately verifies that the terminated session receives 404 on its next
request. The warning does not indicate a failed tool call. The
[2025-11-25 session-management specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management)
requires rejection of terminated sessions and does not prescribe a success
status for DELETE. Recheck this behavior when upgrading either SDK.

Run the [reproducible Docker checks](../scripts/compatibility/README.md) before
claiming support for a different client version. Official client sources are
[Python](https://github.com/modelcontextprotocol/python-sdk) and
[TypeScript](https://github.com/modelcontextprotocol/typescript-sdk).

## Temporary results

Large successful results may include a resource link and
`payload.resource_uri`. Authenticate as the same identity and use `result_select`
for text ranges, literal matches, or selected JSON rows and fields. Use
`resources/read` when the client needs the complete compatibility representation.
Preserve the returned data locally if it must survive the
conversation. `resources/list` is a discovery view, not durable storage.

The default server keeps a result for at most 15 minutes from insertion. Reading
it does not renew that lifetime. Closing an MCP session does not delete results.
A result can disappear earlier through eviction or a process restart. By default each object is limited to 16 MiB, with a shared
64 MiB budget across identities ([settings](configuration.md)); a full store may refuse to retain a new payload.
Always inspect `payload.retained` before attempting retrieval. These are bounds,
not a promise that a URI remains available until a deadline.

An expired or missing resource does not mean its originating operation failed.
For a read, decide whether a fresh read is appropriate. For a mutation, inspect
the upstream object using a separate read and reconcile the outcome. Never
repeat a create, update, delete, token request, or bootstrap just to recover a
lost response. Token values are returned once; losing one requires deliberate
revocation/replacement rather than assuming creation never happened.

## File transfers

Ordinary tool-call and resource support do not implement the file-transfer
extension. Without the [tools below](#without-the-extension), `repository_secret_set` and `package_upload` require a client or
gateway that understands `files/authorizeUpload`, the `x-mcp-file` schema
marker, the returned upload URL and credential, and replacement with the staged
file reference. Neither SDK check above exercises that extension. Existing
server tests cover its authorization, expiry, one-time consumption, and secret
handling.

For `package_upload`, declare the file's `size` and `digest` in
`files/authorizeUpload`, with the digest as `{"algorithm": "sha-256",
"value": ...}` where the value is the SHA-256 in unpadded base64url (43
characters), not the hexadecimal form the tool returns. Both are required, and the file must be larger than
64 KiB, because smaller uploads are reserved for secrets. Then `PUT` the raw
file with the returned header, preferably with `Content-Length`; any
`Content-Type` is accepted. Call the tool within 60 seconds of the upload finishing. The file is
checked against the declared size and digest before the tool can use it, and
`x-mcp-file.maxSize` gives the operator's largest file. A reference works once;
if the tool reports `sent_outcome_unknown`, list the version's files with
`api_read` and `listPackageFiles` before uploading again.

Leave `GITEA_MCP_FILE_PUBLIC_ORIGIN` unset unless the client implements that
contract or uses those tools. Never paste a secret into a model prompt to compensate for a missing
upload integration. See [configuration](configuration.md) for the transfer
boundary and [operation responses](operations.md) for result metadata.

A capable host can download a retained result without placing its body in model
context. Authenticated as the owning identity, send the custom `files/authorizeDownload`
request with `{"uri":"RETURNED_RESOURCE_URI"}`. The response contains `file`
metadata (size, MIME type, and a base64url SHA-256 digest), a `download` descriptor
(GET URL and required headers), and the payload's `sensitive` classification.
The authorization response itself carries sensitive-result metadata because its
headers contain a transfer credential. Keep that credential inside the host's
transfer runtime; do not put it in a prompt, command argument, or log.

The helper sends the returned headers, streams the response to its destination,
and verifies the declared size and digest before treating the file as complete.
The download URL alone grants no access. The grant is short-lived and cannot
outlive the retained result. A new session for the same identity can authorize a
download; another identity cannot. Grants are bounded and reusable while valid, so a
failed transfer can resume by requesting the complete file again without
repeating the original Gitea mutation. Download responses use attachment and
no-store headers and preserve sensitivity in `Gitea-Sensitive-Result`.

Downloads share bounded transfer capacity and enforce a streaming deadline.
The proxy still owns connection and slow-consumer limits. If a download expires,
obtain a new grant while the original result remains available. The ordinary
Python and TypeScript SDK checks cover whole-resource compatibility; protocol,
authorization, and HTTP tests separately cover the file-transfer extension.

### Without the extension

When the operator sets `GITEA_MCP_FILE_CLIENT_ORIGIN`, the server adds two tools for clients whose gateway lacks the extension:

- `prepare_upload` returns `data_file` and an `upload` link. Pass no arguments for a secret, or `size` and hexadecimal `sha256` for a package file. Send the exact bytes to the link, then pass `data_file` to `repository_secret_set` or `package_upload`. The reference works once.
- `prepare_download` takes a stored result's `resource_uri` as `uri` and returns a `download` link for the complete result.

Links expire in 60 seconds, and an upload link works once. If a download fails, call `prepare_download` again while the result is still stored. Do not log the link's header or print a secret file.
