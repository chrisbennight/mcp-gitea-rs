# Limits

## Concurrency

- HTTP requests and MCP tool calls have separate process-wide limits, because a
  streamed HTTP response can start before its tool call finishes. Listing,
  reading and calling all use the tool-call limit, with or without an MCP
  session.
- A tool call keeps its slot until the Gitea call and its result are complete,
  even if the client cancels.
- When a limit is full, new MCP work is refused at once and reports that
  nothing was sent. File uploads are the exception: they wait for a slot up to
  their timeout, then are refused.
- Reading a request body has its own time limit. Connection counts and slow
  clients are left to a reverse proxy.
- The MCP transport uses the operator's configured request size limit.

## Response size

There are two limits:

- A transport limit on every Gitea response, sized to protect the process.
- A smaller reply limit, sized for what a model can read. A successful result
  above it is stored on the server and the reply carries a reference to it. If
  the result is too large to store, or the store is full, the reply says what
  was dropped. It is still reported as a success, so a caller does not repeat a
  change that already happened.

The reply limit applies to the successful results of every tool, and to the
explanation in a rejected or failed call, which is shortened if it would not
fit. An error response returned by Gitea is bounded only by the transport
limit. Stored results keep
the sensitivity flag of the original result.

## Stored results

- `result_select` returns part of a stored result: a byte range, a text search,
  or JSON fields, up to the reply limit or 8 KiB, whichever is smaller.
- `resources/read` still returns a whole stored result. When file transfers are
  configured, a client can instead ask `files/authorizeDownload` for a
  short-lived download: a URL plus a credential header that must be sent with
  it. A large file then does not pass through the model.
- Stored results belong to the authenticated caller, not to the MCP session.
  They last until they expire, are evicted, or the process restarts. By default
  every caller is the one operator identity and shares stored results. Callers
  are kept apart only when identity verification is configured. With the
  `GITEA_MCP_IDENTITY_*` settings, each request that uses the ingress bearer
  must carry a signed `X-MCP-Identity` header, and the caller is identified by
  issuer and subject. With the `GITEA_MCP_AUTHENTIK_*` settings, an Authentik
  access token sent as the bearer, without `X-MCP-Identity`, identifies the
  caller by the Authentik issuer and subject.
- The store limits each item and the total. Per-caller bookkeeping is limited
  separately. Stored data is freed only after its last reader finishes. File
  transfers limit concurrency and streaming time.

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
