# Calling Gitea operations

## The catalog

`scripts/generate_api.py` builds the catalog in `generated/` from
`openapi/gitea-28.5.0.json`. Every operation in that document can be called.
The generator reads the Gitea version and the number of operations from the
document itself, and refuses to run unless `openapi/` holds exactly one
`gitea-<version>.json` whose name matches its version. Upgrading Gitea means
replacing that file and regenerating.

Operations are not published as individual MCP tools. A caller finds one with
`catalog_search`, `catalog_describe`, or the `gitea-catalog:/index` resource,
then runs it with one of five API tools. The exceptions are Gitea's version
operation and its three access-token operations: these are served only by the
hand-written tools below, and the API tools refuse them with the tool to use. Operations that Gitea marks deprecated
still run by exact name but are hidden from listings and search.

In `catalog_search`, `CI` selects operations with an `actions` path segment
and hand-written tools that mention Actions. `Actions` also finds related
settings in other operations' guidance. Direct matches rank above guidance.
For either alias, a mention of `log`, `logs` or `cancel` only in guidance does not
suggest a write unless the query also says `delete`, `remove` or `disable`.
`Run workflow` prioritizes dispatch. The `PR` and `PRs` aliases still find
pull requests mentioned in guidance. In multiword queries, `read` and `show`
also match get operations, and `remove` matches delete operations.

A `catalog_search` that matches nothing says, besides how to broaden the
query, that the operation may not exist in Gitea's REST API and must not be
worked around with web-page routes, database edits or other tools.

## Risk classes

Each operation has a risk class (read, mutation, update, or destructive) and
flags for administrative use and for results that contain credentials. The class
decides which API tool runs it:

| Tool | Class | Runs operations that | Destructive hint |
| --- | --- | --- | --- |
| `api_read` | `read` | change nothing | false |
| `api_mutate` | `mutation` | only add something | false |
| `api_update` | `update` | change existing state, or start or repeat work, and can be put back or redone with another ordinary call | true |
| `api_destroy` | `destructive` | remove data or access, hand over ownership, expose something private, or otherwise cannot be put back with an ordinary call | true |
| `api_admin` | any | are administrative, whatever their class | true |

`api_update` publishes a true destructive hint because the MCP specification
reserves false for tools that only add.

`scripts/generate_api.py` sets the class. DELETE is destructive, PATCH and PUT
are updates, and POST is a mutation. Every exception is named in a list there
with its reason, and generation fails if a listed operation does not exist or is
in two lists.

Exposing something private means the call itself gives a person, key or outside
address access to content that already exists, or makes private content public.
Adding a collaborator, team member, team repository, deploy key or account SSH
key, editing a team, repository or organization, creating or editing a webhook,
and editing a release are therefore destructive. Publishing content supplied in
the same call, such as creating a release, is not.

A class belongs to an operation, with one exception that depends on the
arguments. A file change (`repoCreateFile`, `repoUpdateFile`, `repoChangeFiles`
or `repoApplyDiffPatch`) whose body sets `force_push` to true is destructive,
because overwriting an existing `new_branch` can lose commits. Such a call runs
only on `api_destroy`: `api_update` refuses it before anything is sent, and its
result metadata and error data report `destructive`. Without `force_push`, or
with it false, the call runs only on `api_update`. (Gitea 28.5.0 ignores the flag
when applying a patch; that operation follows the same rule.)

Two Gitea Actions operations are destructive although they are POST requests.
Approving a run that waits for approval (`approveWorkflowRun`) lets its code,
for example from a fork pull request, run on runners outside Gitea, so it is
also open-world. Force-cancelling a run (`forceCancelWorkflowRun`) marks its
jobs cancelled without waiting for the runners and discards what they report
afterwards. A plain cancel (`cancelWorkflowRun`) is a mutation. The catalog's
guidance on these and the related run, delete and disable operations tells
callers to cancel first and force-cancel only a run stuck in cancelling.

Updating a pull request branch with `style` set to `rebase` stays an update. It
rewrites the branch's commits, but replays the work rather than discarding it.

Calling the wrong tool is refused with the name of the right one. Operation
names cannot be called as tools directly, so this routing cannot be bypassed.

Every tool publishes the standard MCP hints (read-only, destructive,
idempotent, open-world). Tools that call Gitea also publish, in `_meta` under
the `org.cacahuate/` prefix, their risk, administrative flag, and whether
results can be sensitive. For the five
API tools these describe the most dangerous operation each can run. The exact
risk and operation id of a single operation are given by `catalog_describe` and
in the `_meta` of each call's result.

Risk classes are separate from [human approval](security.md#human-approval): a
few operations, and some calls of `repoEdit`, `orgEdit` and `adminEditUser`,
also need a named person's approval before they are sent, whatever their lane.

Routing controls which tool runs an operation, not who may call a tool.
Per-user authorization belongs in a gateway, which can decide using the tool
name and the operation id in each call. For hand-written tools the hints are
informational only.

## Hand-written tools

`server_version`, `access_token_create`, `access_token_list`,
`access_token_revoke`, `access_token_to_secrets`, `repository_bootstrap`,
`repository_secret_set`, `package_upload`, `pull_request_merge`, and
`result_select` are written in this repository and called directly.

`package_upload` sends one file to Gitea's generic package registry
(`PUT /api/packages/{owner}/generic/{name}/{version}/{filename}`). That
address is not in Gitea's OpenAPI document, so no catalog operation covers it.
The tool checks the owner, package name, version, and file name against
Gitea's rules before it uses the file reference (owners use ASCII letters,
digits, and `-_.`), sends the file once with the
service token, and returns Gitea's status with the file's size and SHA-256.
Gitea refuses a file name that already exists in that version with HTTP 409;
it compares package and file names without regard to case. Other package
formats and package downloads are not part of this tool. See
[package uploads](security.md#package-uploads).

## Merging a pull request

`pull_request_merge` merges one pull request at the commit that was reviewed.
It takes `owner`, `repo`, `index`, `head_commit_id`, and `style` (`merge`,
`rebase`, `rebase-merge`, `squash`, or `fast-forward-only`), with optional
`title`, `message`, and `delete_branch_after_merge`. It exists so that a client
rule can permit merging without permitting the other changes `api_destroy`
runs. It is marked destructive and not idempotent.

The tool sends the generic `repository.merge_pull_request` operation once, so
limits, refusals, and unknown outcomes are reported as for any other write.

- `head_commit_id` is the full commit id in lower case: 40 hexadecimal
  characters, or 64 in a SHA-256 repository. Without it, nothing is sent. Gitea
  skips its head comparison when the id is absent or empty.
- If the head has moved, Gitea answers HTTP 409 with `head out of date`. A
  refusal by branch protection or failing checks carries Gitea's reason.
- `delete_branch_after_merge` is always sent, as `false` when omitted, so a
  repository default cannot delete a branch the caller did not mention. Gitea
  reports a merge as successful even if deleting the branch then fails.
- A successful reply names the owner, repository, pull request, merged head
  commit, and style. Gitea does not return the id of the commit it created on
  the base branch.

`force_merge`, `merge_when_checks_succeed`, and the `manually-merged` style are
not offered. Forced and "manually merged" merges can skip branch protection,
and Gitea 28.5.0 does not keep the expected commit when it schedules a merge,
so a later commit could be merged
([API handler](https://github.com/go-gitea/gitea/blob/v28.5.0/routers/api/v1/repo/pull.go),
[auto-merge](https://github.com/go-gitea/gitea/blob/v28.5.0/services/automerge/automerge.go)).
They stay available through `repository.merge_pull_request` on `api_destroy`.

## Tool and operation names

"Tool" means one of the published MCP tools; a catalog entry run
through an API tool is an "operation". Tool names use letters, digits, `_` and
`-` and are at most 26 characters, a subset of what MCP allows. Model APIs
reject dots in tool names, and clients add their own prefix, such as
`mcp__<server>__`, before applying a 64-character limit. Operation names keep
their `<domain>.<operation>` shape because they are argument values, not tool
names.

Search and describe results, and the catalog index, give each entry's `name`:
the operation name for an operation, the tool name for a hand-written tool.
An operation's search domain is the part of its name before the dot. Each
hand-written tool's domain is stated in code (`hand_written_domain` in
`crates/gitea-mcp/src/lib.rs`), because tool names have no separator.

## Input schemas

- A published tool schema never uses `oneOf`, `anyOf`, `allOf`, or `not` at
  its top level. Unknown fields are refused (`additionalProperties: false`). Some clients, including
  those built on Anthropic's API, silently drop a tool whose schema has one.
  Rules such as "exactly one of `id` or `name`" are checked in code instead.
  These keywords are allowed inside a property.
- Every whole-number field has both a `minimum` and a `maximum`, and the
  description repeats the range. A test checks every published input schema
  for this. See [Number ranges](#number-ranges).
- Each API tool call is checked against the operation's generated schema before
  anything is sent to Gitea.
- Every argument schema, hand-written or generated, is checked as JSON Schema
  2020-12. MCP treats a schema that names no version as 2020-12 and requires
  clients and servers to support it ([MCP, "JSON Schema
  Usage"](https://modelcontextprotocol.io/specification/2025-11-25/basic)), so
  no published schema carries a `$schema` field. Gitea describes its API in
  Swagger 2.0, whose schemas are JSON Schema draft 4; the server still checks
  them as 2020-12, so clients and the server read them the same way.
- `format` is checked: an invalid `date`, `date-time`, or `email` is refused
  before Gitea is called. 2020-12 checks `format` only when asked, and the
  server asks. Formats that JSON Schema does not define, such as Gitea's
  `int64`, are ignored.
- A whole number written with a fraction or an exponent, such as `2.0` or
  `1e3`, is rewritten as the same integer before any check, unless it is larger
  than 2^53 - 1. JSON Schema 2020-12 counts `2.0` as an integer, but Gitea
  refuses it in a JSON body and reads it as `0` in a query or path parameter.
  A number with a real fraction, such as `1.5`, is still refused where an
  integer is required.
- Every hand-written tool's arguments are checked against its published schema
  before they are read. A `null` is therefore refused as the wrong type rather
  than read as an omitted field. Two checks with more specific messages run
  before the schema check: `server_version` refuses any argument, and the
  misnamed-field refusals below name the field to use. Rules the schema does
  not state, such as "exactly one of `id` or `name`" for
  `access_token_revoke`, are checked after it.
- `catalog_describe` and the API tools accept exactly the fields their
  published schemas list. A call that uses `name`, `operation`, or `tool` in
  place of `operation_id` is refused with the field to use instead, and so is
  a call to an API tool that uses `args` in place of `arguments`.

## Number ranges

A published range must match what the server accepts. Otherwise a client's own
check passes a value the server then refuses, and the server can only say that
the arguments do not match, without naming the field. The [MCP tools
specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
treats `inputSchema` as the description of a tool's arguments, requires servers
to validate all tool inputs, and gives "value out of range" as an example of an
input error. `minimum` and `maximum` are inclusive ([JSON Schema 2020-12
Validation, section 6.2](https://json-schema.org/draft/2020-12/json-schema-validation#section-6.2);
[overview](https://json-schema.org/understanding-json-schema/reference/numeric)).

No bound is larger than 9,007,199,254,740,991 (2^53 - 1), and no bound is taken
from a Rust type's limit:

- [RFC 7493, section 2.2](https://www.rfc-editor.org/rfc/rfc7493#section-2.2)
  says a receiver cannot be expected to treat an integer outside
  +/-(2^53 - 1) as exact, and JavaScript clients cannot.
  [RFC 8259, section 6](https://www.rfc-editor.org/rfc/rfc8259#section-6)
  describes the same limit.
- Large numbers in a schema have broken real clients. The Anthropic Messages
  API refuses the whole tool list when one schema holds an integer beyond the
  signed 64-bit range ([report](https://community.revenuecat.com/dashboard-tools-52/mcp-tool-schema-has-an-out-of-range-integer-anthropic-api-rejects-the-whole-tools-payload-400-int-too-big-to-convert-7727),
  [anthropics/claude-code#47951](https://github.com/anthropics/claude-code/issues/47951)).
  Even 2^53 - 1 has been refused by one Anthropic endpoint and by Bedrock
  ([anthropics/claude-code#48332](https://github.com/anthropics/claude-code/issues/48332),
  [tailcallhq/forgecode#3308](https://github.com/tailcallhq/forgecode/pull/3308)).
  The Codex backend failed on a `maximum` of 2^64 - 1
  ([router-for-me/CLIProxyAPI#6579](https://github.com/router-for-me/CLIProxyAPI/issues/6579)).
- Some clients remove `minimum` and `maximum` before the model sees a schema
  ([Anthropic structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs),
  [vercel/ai#25517](https://github.com/vercel/ai/issues/25517)), so each
  description also states the range.

Each bound comes from what the field means:

| Tool | Field | Range | Reason |
| --- | --- | --- | --- |
| `result_select` | `offset`, `context_lines` | 0 to 16,777,216 | The size limit for a stored result. No stored payload has more bytes, rows or lines. |
| `result_select` | `limit` | 1 to 16,777,216 | Same. |
| `catalog_search` | `offset` | 0 to 100,000 | The catalog holds a few hundred operations. |
| `catalog_search` | `limit` | 1 to 100,000 | Same. |
| `access_token_list` | `page` | 1 to 2,147,483,647 | The largest signed 32-bit number, the smallest integer limit seen among model APIs. |
| `access_token_list` | `limit` | 1 to 100 | The page size the server allows. |
| `access_token_revoke` | `id` | 1 to 2^53 - 1 | Gitea IDs are 64-bit, but not every JSON client can send a larger one exactly. A token can also be revoked by name. |
| `pull_request_merge` | `index` | 1 to 2^53 - 1 | Gitea declares a 64-bit integer, and pull request numbers start at 1. |
| `repository_bootstrap` | `branch_protections[].priority`, `branch_protections[].required_approvals` | -(2^53 - 1) to 2^53 - 1 | Gitea declares 64-bit integers with no narrower range. |

Before this rule, `result_select` and `catalog_search` had no maximum at all.
A value above a new limit never selected more than a value at the limit: a
`result_select` offset past the end of a payload was already refused, a larger
limit was already cut to the payload's size, and a `catalog_search` offset above
100,000 returned an empty page. Such a request is now refused with the field's
location, and lowering the value to the limit returns the same data as before.
The server stores results of at most 16,777,216 bytes, so `result_select` can
reach the end of every stored result. A library caller that configures a larger
per-result limit can read the rest of a larger result through `resources/read`
or a download.

Hand-written tools check their arguments against the schema before reading
them, so a value outside a range is refused with its location, for example
``at /page: violates `minimum` ``. The Rust types allow larger values, so some
maximums are also checked again in code.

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
  names instead, an unknown `catalog_search` domain gets the list of domains,
  and an unknown or expired stored-result URI gets an explanation that stored
  results expire. A name that did match, such as an operation called as if it
  were a tool, is reported by its registered spelling.
- A string sent where an object or array is expected is rejected even if it
  contains valid JSON. The error says whether it does, so the caller can tell a
  value that was encoded twice from broken JSON.

## How failures are reported

A failure the caller can correct is returned as a normal tool result marked as
an error (`isError: true`), because MCP clients should show those to the
model, while they only may show protocol errors (JSON-RPC error responses).

- **Tool results marked as errors:** rejected arguments for every tool, a
  stored result that is missing or has expired, an upload reference that is
  invalid or already used, an error response from Gitea, and a request to
  Gitea that failed in transport, including when Gitea cannot be reached.
- **Protocol errors:** an unknown tool name, including a catalog operation
  name called as a tool, which is refused with JSON-RPC code `-32602`
  (invalid params) as the MCP specification's example and the MCP SDKs use,
  not `-32601` (method not found); a request that does not match the MCP call shape; a
  busy server; and a fault in the server's own configuration that the caller
  cannot fix, such as missing token-administration or file-upload settings.

A rejected call, or a request to Gitea that got no usable response, is
reported with its explanation in the text content and no `structuredContent`,
because each tool's output schema describes a successful result. For a
request to Gitea that got no usable response, `_meta` says whether it was sent
(`org.cacahuate/callOutcome`: `not_sent`, `sent_outcome_unknown`, or
`completed`, with `safe_to_retry`), and a catalog call also names the
operation, its risk, and whether it is administrative. A change whose outcome
is unknown must not be retried automatically. Other machine-readable detail of
a rejection, such as the error code of a refused upload reference, is in
`_meta` under `org.cacahuate/errorDetail`.

Three failures keep a structured result that matches the tool's output schema.
An error response from Gitea to a catalog call carries its HTTP status and body
like a successful call; the status shows that the call completed, and
`org.cacahuate/callOutcome` is not added. A `repository_bootstrap` that stops
partway returns its step report, which says for each step whether it ran, and
`compensations`, the steps that undo what it created. Each names in `tool` the
API tool to call with the step's `operation_id` and `arguments`. An
`access_token_to_secrets` call that created a token but did not store it in
every secret returns its full report — the token ID and what happened to each
secret and to any revocation — marked as an error.

This server defines only how failures are delivered. How a client or anything
in front of the server logs, audits, or displays them is outside its scope.

## MCP protocol versions

The server accepts every MCP version from 2024-11-05 through 2026-07-28 on the
same `/mcp` endpoint. The newest version is set explicitly, so an SDK upgrade
cannot start serving a later one before it has been tested. A request for an
unsupported version is refused with the list of supported ones.

- **2024-11-05 through 2025-11-25** open with an `initialize` handshake and are
  served in a session.
- **2026-07-28** has no handshake and no sessions. Each request carries its
  protocol version and client capabilities in `_meta`, and the
  `MCP-Protocol-Version`, `Mcp-Method` and, for `tools/call` and
  `resources/read`, `Mcp-Name` headers. `server/discover` describes the
  server. The custom `files/authorizeUpload` and `files/authorizeDownload`
  requests carry `Mcp-Method` but no `Mcp-Name`, so a gateway cannot route
  them by name.

Nothing the server keeps between requests depends on a session. Stored results,
and the download grants issued for them, belong to the authenticated caller. An
upload grant is bound to its own single-use credential and reference, as
described in [secret uploads](security.md#secret-uploads) and
[package uploads](security.md#package-uploads).

The MCP library implements the 2026-07-28 rules, and the server does not
override them:

- An unsupported revision is refused with `-32022`, HTTP 400 and the list of
  supported revisions. A missing or mismatched header is refused with `-32020`
  and HTTP 400, and missing request metadata with `-32602` and HTTP 400.
- A method the server does not implement, such as `ping`, is refused with
  `-32601` and HTTP 404. Every other JSON-RPC error, including an unknown tool
  and exhausted execution capacity, has HTTP 200. Sessions keep HTTP 200 for
  all JSON-RPC errors. HTTP refusals outside JSON-RPC are unchanged: a missing
  bearer (401) and a full HTTP admission limit (503) are refused before the MCP
  library, and the library refuses an unknown handshake session with 404.
- `resources/read` of a missing stored result is refused with `-32602` instead
  of the older `-32002`.
- List and read results carry the cache hints `ttlMs: 0` and
  `cacheScope: "private"`, which tell clients not to cache them. This is the
  library default and is kept on purpose: resource lists differ per caller.
- The server sends no log or change notifications, and advertises neither.
