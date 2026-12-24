# Gitea API specification source

- Gitea version: `28.5.0`
- Upstream: [go-gitea/gitea](https://github.com/go-gitea/gitea), tag
  `v28.5.0` (commit `e8593fc0200c32cf9a6511de73fe87d93f8fceb2`)
- File: `templates/swagger/v1-swagger.generated.json`
- SHA-256 of the pinned `gitea-28.5.0.json`:
  `3423be52c7dada7c62108d22a635e49028864a8cb8eff966eb175ee0bf98b4ef`

Upstream commits the document with two placeholders that a running Gitea
server replaces when it serves `/swagger.v1.json`. They were filled the way a
server at the site root fills them, and nothing else was changed:

- `"version": "0.0.0+GITEA-API-APP-VERSION"` became `"version": "28.5.0"`.
- `"basePath": "/GITEA-API-APP-SUBURL/api/v1"` became `"basePath": "/api/v1"`.

The previously pinned 1.26.4 document, served by a live instance, was
identical to the upstream v1.26.4 template filled the same way.

To upgrade, replace `gitea-<version>.json` with the new release's document
filled as above, update this file, and run `python3 scripts/generate_api.py`.
The generator takes the version and operation count from the document. Then
review the compatibility ledger and the generated catalog.
