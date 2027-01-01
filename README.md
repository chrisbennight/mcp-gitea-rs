# mcp-gitea-rs

<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/branding/assets/wordmark-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/branding/assets/wordmark-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/branding/assets/header-dark.svg">
  <img src="docs/branding/assets/header-light.svg" width="960" alt="mcp-gitea-rs — Connect your AI tools to Gitea">
</picture>

**Connect your AI tools to Gitea.** Read issues, inspect pull requests, check
Actions, and manage repositories through your MCP client.

mcp-gitea-rs is a Rust service that connects an AI client to Gitea's API. It
exposes an MCP server and acts as a Gitea API client. MCP (Model Context Protocol)
lets an AI application discover these operations and run them through the
server's tools. The service provides typed operations from the pinned Gitea specification, plus repository
setup and access-token workflows.

**[Run with Docker](#run-with-docker)** ·
**[Explore the documentation](docs/README.md)** ·
**[Contribute](CONTRIBUTING.md)** ·
**[Get help](#help-and-contributions)**

## Things to try

**Inspect work in a repository.** Ask your client to find open issues, read a
pull request, or inspect a branch. It can discover the operation and its typed
inputs without constructing REST paths or shell commands.

**Check an Actions run.** Inspect workflow runs, jobs, and logs through the
catalog. Large results can be returned as temporary resource links; the client
can retrieve them from another session authenticated as the same identity. See [result handling](docs/clients.md#temporary-results).

**Set up a repository.** Use `repository_bootstrap` to create or adopt a
repository and apply its settings. Optional access-token creation needs
separate credentials. Partial failures report completed steps and recovery
options; bootstrap is not a transaction.

**Merge the pull request you reviewed.** `pull_request_merge` requires the
reviewed head commit, so nothing is merged if the branch has moved since.
Branch protection and required checks apply, and the source branch is kept
unless you ask to delete it. It has no forced, scheduled, or "manually merged"
option; those stay on the generic merge operation. See
[merging a pull request](docs/architecture/api.md#merging-a-pull-request).

**Manage the configured account's access tokens.** Create, list, or revoke
personal access tokens (PATs) with the optional token-administration account.
Token values are sensitive and
returned once. See [configuration](docs/configuration.md) before enabling this.

The [operation reference](docs/operations.md) explains discovery and execution.
Every operation in the pinned Gitea specification remains reachable through
the typed interface, subject to the configured account's permissions.

## Run with Docker

The source repository is public. The validated container platform is Linux
amd64 and the pinned upstream is Gitea 28.5.0.

You need Docker, Python 3 for the bearer-generation step below, a reachable
Gitea instance, a service PAT, and an MCP client supporting Streamable HTTP,
custom Authorization headers, and either MCP sessions or MCP protocol 2026-07-28.
See [tested clients](docs/clients.md).
The first build downloads public dependencies and can take several minutes.

### Build and configure

Clone and build from source:

```sh
git clone https://github.com/chrisbennight/mcp-gitea-rs.git
cd mcp-gitea-rs
./build-docker.sh
cp .env.example .env
chmod 600 .env
```

Edit `.env` locally. Set `GITEA_MCP_UPSTREAM_URL` to your Gitea installation URL
without `/api/v1`, and `GITEA_MCP_SERVICE_TOKEN` to a PAT with the permissions
you intend to use. Start with read access. The Gitea URL must be reachable from
inside the container; `localhost` there means the container itself.

Generate a separate, random ingress bearer without displaying it:

```sh
python3 - <<'PY'
from pathlib import Path
import secrets
path = Path('.env')
text = path.read_text()
placeholder = 'replace-with-at-least-32-byte-bearer'
if placeholder not in text:
    raise SystemExit('Bearer placeholder not found; no changes made')
path.write_text(text.replace(placeholder, secrets.token_hex(32)))
PY
```

Keep `.env` out of commits and conversations. The ingress bearer protects the
MCP connection; it is not the Gitea PAT. Leave token-administration credentials
unset for ordinary operations and bootstrap without token creation. The
[configuration guide](docs/configuration.md) explains the optional account.

### Start the service

```sh
docker run --detach --name mcp-gitea-rs \
  --env-file .env \
  --publish 127.0.0.1:8000:8000 \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  mcp-gitea-rs:dev
curl --fail http://127.0.0.1:8000/healthz
```

Expect HTTP 200 and a JSON object whose `status` is `ok`, with a `tool_count`
field. This confirms the process is running; it does not validate Gitea access.
The published port is available only on the Docker host's loopback interface.

### Connect your client and make a first read

| Client setting | Value |
| --- | --- |
| Endpoint | `http://127.0.0.1:8000/mcp` |
| Transport | Streamable HTTP |
| Authorization header | `Bearer ` followed by your locally configured ingress bearer |

Store that header in your client's secret configuration, not in a model prompt.
The loopback URL assumes the client runs on the Docker host. A client in another
container or on another machine needs an explicitly configured private route;
read [configuration](docs/configuration.md) before exposing the listener.

In your client's tool interface:

1. Call `server_version` with `{}`. Expect a successful response containing
   the upstream Gitea version. This checks connectivity, not authenticated access.
2. Call `catalog_search` with `{"query":"repository.get","limit":5}`.
3. Call `catalog_describe` with `{"operation_id":"repository.get","detail":"full"}`.
   Inspect the returned schema, then call `api_read` with the arguments below,
   replacing the owner and repository with a private repository accessible to
   the service account:

```json
{
  "operation_id": "repository.get",
  "arguments": {"owner": "your-owner", "repo": "your-private-repository"}
}
```

A successful private-repository read confirms authenticated access for that
operation. Use a disposable repository for your first mutation. Operations are
run through the `api_read`, `api_mutate`, `api_update`, `api_destroy`, and
`api_admin` tools, not called directly as MCP tools. See [the operation reference](docs/operations.md).

When finished, stop and remove the local container:

```sh
docker rm --force mcp-gitea-rs
```

Your local `.env` and built image remain. Remove the credential file locally
when no longer needed. For deployments, pull the published image instead. When
a push to `main` changes the image, CI publishes
`ghcr.io/chrisbennight/mcp-gitea-rs` as `sha-<full commit>`. A manual run on
`main` does the same for the newest commit and keeps an image that already exists. A
`vMAJOR.MINOR.PATCH` tag that matches the version in `Cargo.toml` adds that
version to the image already published for its commit. There is no
moving `latest` tag; use a version, a commit tag or a digest.

## Deployment and compatibility

This is a **single-operator service**. Everyone holding the ingress bearer can
use the configured Gitea accounts' capabilities. Run it locally or on a private
network. An external gateway can add user identity, policy, and audit; the
service itself does not provide separate user identities. A gateway is not
required for the local setup. A few dangerous calls, such as deleting a
repository or the server's own token, need a named person's approval on a page
this server serves behind a sign-in proxy; until that is configured they are
refused. See [human approval](docs/architecture/security.md#human-approval).

Streamable HTTP is supported; stdio and the older separate SSE transport are
not. Other container platforms and Gitea or Forgejo versions are not yet
validated. [Client compatibility](docs/clients.md) records the tested SDKs and
their limits. [Security](SECURITY.md) explains the account and network boundary.

`repository_secret_set` provides a bounded secret-upload workflow, and
`package_upload` publishes a file larger than 64 KiB, and up to 2 GiB by
default, to Gitea's generic package registry. Both require a client or gateway implementing the
file-transfer extension, or the optional `prepare_upload` tool, and `package_upload` also needs a staging directory
([configuration](docs/configuration.md)). Ordinary MCP tool calls alone are
insufficient. See [file transfers](docs/clients.md#file-transfers).
`access_token_to_secrets` needs no upload: it creates a token for another,
non-administrator account and stores it straight into repository secrets. See
[tokens for other accounts](docs/architecture/security.md#tokens-for-other-accounts).

## Help and contributions

Start with [troubleshooting](docs/troubleshooting.md) for startup, authentication,
network, and missing-result problems. Use the
[issue tracker](https://github.com/chrisbennight/mcp-gitea-rs/issues) for bugs or
feature requests. Include the revision or image digest, client and Gitea
versions, reproduction steps, and sanitized errors. Never include credentials
or private repository data. Report vulnerabilities through [Security](SECURITY.md).

Maintained by [Chris Bennight](https://github.com/chrisbennight).
Documentation fixes, bug reports, and focused contributions are welcome.
[Contributing](CONTRIBUTING.md) covers development and tests, and the
[architecture documents](docs/architecture/README.md) explain how the server
works.

## License

[MIT](LICENSE).
