# Calling Gitea operations

## The catalog

`scripts/generate_api.py` builds the catalog in `generated/` from
`openapi/gitea-1.26.4.json`. Every operation in that document can be called.

Operations are not published as individual MCP tools. A caller finds one with
`catalog.search`, `catalog.describe`, or the `gitea-catalog:/index` resource,
then runs it with one of four API tools. The exceptions are Gitea's version
operation and its three access-token operations: these are served only by the
hand-written tools below, and the API tools refuse them with the tool to use. Operations that Gitea marks deprecated
still run by exact name but are hidden from listings and search.

## Risk classes

Each operation has a risk class (read, mutation, or destructive) and flags for
administrative use and for results that contain credentials. The class decides
which API tool runs it:

| Tool | Runs |
| --- | --- |
| `api.read` | Read operations |
| `api.mutate` | Non-destructive changes |
| `api.destroy` | Destructive changes |
| `api.admin` | Administrative operations of any risk |

Calling the wrong tool is refused with the name of the right one. Operation
names cannot be called as tools directly, so this routing cannot be bypassed.

Every tool publishes the standard MCP hints (read-only, destructive,
idempotent, open-world). Tools that call Gitea also publish, in `_meta` under
the `org.cacahuate/` prefix, their risk, administrative flag, and whether
results can be sensitive. For the four
API tools these describe the most dangerous operation each can run. The exact
risk and operation id of a single operation are given by `catalog.describe` and
in the `_meta` of each call's result.

Routing controls which tool runs an operation, not who may call a tool.
Per-user authorization belongs in a gateway, which can decide using the tool
name and the operation id in each call. For hand-written tools the hints are
informational only.

## Hand-written tools

`server.version`, `access_token.create`, `access_token.list`,
`access_token.revoke`, `repository.bootstrap`, `repository.secret.set_from_file`,
and `result.select` are written in this repository and called directly.

## Input schemas

- A published tool schema never uses `oneOf`, `anyOf`, `allOf`, or `not` at
  its top level. Unknown fields are refused (`additionalProperties: false`). Some clients, including
  those built on Anthropic's API, silently drop a tool whose schema has one.
  Rules such as "exactly one of `id` or `name`" are checked in code instead.
  These keywords are allowed inside a property.
- Each API tool call is checked against the operation's generated schema before
  anything is sent to Gitea.
- `catalog.describe` and the API tools accept exactly the fields their
  published schemas list. A call that uses `name`, `operation`, or `tool` in
  place of `operation_id` is refused with the field to use instead, and so is
  a call to an API tool that uses `args` in place of `arguments`.

## Rejected arguments

- The error says where the problem is and what it is: the expected and received
  type, a missing required field, how many fields are not in the schema, or
  which schema rule failed.
- It never quotes a submitted value, which could be a password or a whole
  comment, or the name of an unexpected field. Keys the caller chose appear as
  `*` in the location. The misnamed fields listed under
  [input schemas](#input-schemas) are the exception: they come from the
  server's own list, so the refusal names them.
- An operation or tool name, filter value, or stored-result URI that matches
  nothing is not repeated either. An unknown name gets the nearest registered
  names instead, an unknown `catalog.search` domain gets the list of domains,
  and an unknown or expired stored-result URI gets an explanation that stored
  results expire. A name that did match, such as an operation called as if it
  were a tool, is reported by its registered spelling.
- A string sent where an object or array is expected is rejected even if it
  contains valid JSON. The error says whether it does, so the caller can tell a
  value that was encoded twice from broken JSON.

## MCP protocol versions

The server accepts MCP versions that start with an `initialize` handshake:
2024-11-05 through 2025-11-25. Later versions drop sessions and change the
format of every request, so supporting them needs its own testing. A request
for an unsupported version is refused with the list of supported ones.
