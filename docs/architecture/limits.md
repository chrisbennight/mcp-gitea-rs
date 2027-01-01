# Limits

## Concurrency

At debug level, the server records the published tool name, elapsed milliseconds
and free execution slots at admission. These events omit arguments and results.

- HTTP requests and MCP tool calls have separate process-wide limits, because a
  streamed HTTP response can start before its tool call finishes. Tool
  calls and resource reads use the tool-call limit, with or without an MCP
  session.
- A tool call keeps its slot until the Gitea call and its result are complete,
  even if the client cancels.
- When a limit is full, new requests, calls, and file transfers wait for a
  slot. Waiting calls the client cancels are never sent to Gitea.
- Reading a request body has its own time limit. Connection counts and slow
  clients are left to a reverse proxy.
- The MCP transport uses the operator's configured request size limit.

## Response size

There are two limits:

- `GITEA_MCP_MAX_RESPONSE_BYTES` limits API operation responses to protect
  process memory. A fixed limit of 16 MiB applies to token and account calls. An
  error response that is longer than its limit is reported up to the limit, and
  the message says so.
- `GITEA_MCP_MAX_REPLY_BYTES` is smaller, sized for what a model can read. A successful result
  above it is stored on the server and the reply carries a reference to it. If
  the result is too large to store, or the store is full, it is returned whole;
  for a binary file the reply says that it was not kept. It is still reported as
  a success, so a caller does not repeat a change that already happened.

The report of a server tool, such as `repository_bootstrap` or
`access_token_to_secrets`, is returned whole if it cannot be stored.

The reply limit applies to the successful results of every tool. The explanation
in a rejected or failed call is returned whole, except that a report of a server
tool above the limit is stored like a result.
Stored results keep
the sensitivity flag of the original result.

## Stored results

- `result_select` returns part of a stored result: a byte range, a text search,
  or JSON fields, up to the reply limit.
- `resources/read` still returns a whole stored result. When file transfers are
  configured, a client can instead ask `files/authorizeDownload`, or `prepare_download` when listed, for a
  short-lived download: a URL plus a credential header that must be sent with
  it. A large file then does not pass through the model.
- Stored results belong to the authenticated caller, not to the MCP session.
  They last until they expire, are evicted, or the process restarts. By default
  every caller is the one operator identity and shares stored results. Callers
  are kept apart only when identity verification is configured. With the
  `GITEA_MCP_IDENTITY_*` settings, a request that uses the ingress bearer and
  carries a signed `X-MCP-Identity` header is identified by issuer and subject;
  requests without that header share the operator identity. With the `GITEA_MCP_AUTHENTIK_*` settings, an Authentik
  access token sent as the bearer, without `X-MCP-Identity`, identifies the
  caller by the Authentik issuer and subject.
- The store limits each item and the total. Refusing a new result for lack of space preserves earlier
  unexpired results. Stored data is freed only after its last reader finishes. File
  transfers limit concurrency and streaming time.

## Package uploads

Package files are streamed to disk when they arrive and streamed from disk to
Gitea, so memory use does not grow with file size. The operator sets:

| Setting | Default | Bounds |
| --- | --- | --- |
| `GITEA_MCP_PACKAGE_MAX_BYTES` | 2 GiB | Largest file; published as `x-mcp-file.maxSize`, which a gateway enforces |
| `GITEA_MCP_PACKAGE_MAX_PENDING` | 4 | Uploads authorized, arriving, staged, or being sent |
| `GITEA_MCP_PACKAGE_MAX_DISK_BYTES` | Twice the largest file | Total declared size of pending uploads, reserved when the grant is issued |
| `GITEA_MCP_PACKAGE_RECEIVE_TIMEOUT_SECONDS` | 1800 | Receiving one file's body |
| `GITEA_MCP_PACKAGE_SEND_TIMEOUT_SECONDS` | 1800 | Opening one staged file, and separately sending it to Gitea |

A grant must be used within 60 seconds, and a received file within 60 seconds
of arriving. An upload that does not fit the pending count or disk total is
refused when the grant is requested. A package upload holds one of the file
transfer slots while its body arrives, and the tool call holds an execution
slot while the file is sent. The existing HTTP and body timeouts do not apply
to package bodies or to the request that sends a package file.

## Pagination

- The next page number comes from the `rel="next"` entry of the `Link` header.
  The whole header is ignored if any entry points at a different server or
  endpoint, or if the `next` entry does not point past the current page. When
  there is no usable `next` entry, `X-HasMore: true` from Gitea means the next
  page is the current page plus one. Links never decide where a request is sent. An
  unknown total stays unknown, even for a short page.
- Bootstrap's token lookup reads pages until it finds a match or an empty page.
  An incomplete list never allows a new token to be created.

## Caches

Shared caches hold only fixed data built from the catalog: schemas, lookup
tables, descriptions, and compiled validators. Request arguments, results,
stored data, and credentials never enter a shared cache.
