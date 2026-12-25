# Architecture

mcp-gitea-rs is an MCP server that calls Gitea's HTTP API for AI clients. One
operator runs it. Everyone holding its bearer token shares the configured Gitea
accounts.

## Crates

- `gitea-api`: HTTP calls to Gitea, credentials, response models, and the
  operation catalog generated from Gitea's OpenAPI document.
- `gitea-mcp`: MCP tools, argument checks, result handling, and the human
  approval check for dangerous calls.
- `gitea-server`: configuration, the bearer check, the HTTP transport, the
  health endpoint, file transfers, and the human approval page.

## Documents

- [Calling Gitea operations](api.md): which operations exist, how they are
  called, and how bad arguments are reported.
- [Limits](limits.md): concurrency, response size, stored results, package
  uploads, and caches.
- [Security](security.md): access, human approval, credentials, secret and
  package uploads, and logging.

## Scope

- Gitea 28.5.0's OpenAPI document in `openapi/` is the source of truth. Every
  operation in it can be called. The official Go Gitea MCP server is a reference
  for behavior where the two overlap, not a limit on coverage.
- No tool sends arbitrary HTTP requests, shell commands, or `tea` commands.
  Every call names a catalog operation or a hand-written tool.
- The server does not run caller code. A gateway can build code-execution
  features on top of the published tools.
- Only `linux/amd64` images are built and published, and CI checks the image
  platform. ARM is not tested.
