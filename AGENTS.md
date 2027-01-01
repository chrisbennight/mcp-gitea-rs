# Agent guide

Rust MCP server that exposes Gitea's HTTP API. Read
[docs/architecture](docs/architecture/README.md) before changing behavior, and
keep it accurate.

- Plans and work logs belong in GitHub issues, not in files.
- Write docs and comments in plain English. Say what things are; avoid
  internal shorthand.
- Work in a worktree under `.worktrees/`.

## Rules

- Every operation in the pinned Gitea API definition in `openapi/` stays
  callable. Change `scripts/generate_api.py`, never `generated/` by hand.
- No tool for raw HTTP, shell, or `tea` commands.
- Never write the server's own credentials or a new token value to logs or
  errors. Otherwise, logs and errors give the real cause, including Gitea's
  status and message, without filtering or shortening.
- Check everything possible before calling Gitea. Send each change once and
  never retry an unknown outcome.
- Limit only what uses memory, disk, or CPU, or what Gitea itself limits, and
  cite the source in a comment. Make any other limit a setting with a default.
- Carry out a change a person approved, and show the approver all of it.
- Tests use local fakes or a throwaway Gitea container, never live services.
  A behavior change needs a test that fails without it.
- CI publishes the image only from `main` in this repository, after a push or
  a manual run. A `v*` tag names a published image. Pull-request jobs never get package-write permission.

## Before each commit

Run these and confirm each exits 0:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo doc --workspace --no-deps --locked
python3 scripts/generate_api.py --check
python3 scripts/check_docs.py
python3 -m unittest discover -s scripts/tests
```
