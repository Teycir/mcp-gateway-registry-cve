# PoCs — MCPGW-GP-01 (v0.3.2, real credential vending + stateful backend + privilege ladder)

Local end-to-end proof for the generic-proxy encoded path traversal in
`agentic-community/mcp-gateway-registry`, exercising the **real** registry
credential-vending endpoint (`vend_generic_upstream_headers`) and a stateful
backend that proves actual state mutation. `BACKEND_IMPL=python` reproduces the primary traversal against a second, independent backend
implementation (secondary malformed-path cases may differ per backend). Three entity fixtures form a credential-privilege ladder (admin key / read-only key / no stored credential).

## Run

```bash
cd /home/teycir/Repos/mcp-gateway-registry-cve
./pocs/run_local_proof.sh
```

This is the only required command. It prepares the target checkout, Python
packages, nginx, TLS cert, tokens, harness and ports as needed, then checks the
result and exits non-zero on failure.

What the script does:

- Uses the sibling checkout at `../mcp-gateway-registry`. If it is missing, it
  clones `https://github.com/agentic-community/mcp-gateway-registry.git` into
  `$WORKDIR/target-repo` and checks out the tested commit
  `426369ac0e3ac118181a105ae951700a4f590005`.
- Uses the current Python if it already has `fastapi`, `uvicorn`, `httpx`,
  `pydantic`, `pydantic-settings`, `jwt` and `cryptography`; otherwise creates
  `$WORKDIR/venv` and installs `requirements.txt` with `uv` or `pip`.
- Generates a self-signed TLS cert for the backend — the real vend code only
  returns stored credential headers for HTTPS targets.
- Uses system nginx, a cached copy, or downloads the Ubuntu package locally
  (`apt-get download` + `dpkg-deb -x`, no root).
- Runs `make_harness.py` twice: first to emit `mint_tokens.py`, then again with
  `--tokens-file` so `front.conf` embeds the real minted tokens.
- Starts the services: vend (`:18083`, real `vend_generic_upstream_headers` +
  Fernet decrypt over an in-memory entity fixture), auth hop (`:18081`, real
  `server.py` + `internal_request_token.py` helpers), front nginx (`:18080`),
  and the backend. Default `BACKEND_IMPL=nginx`: TLS nginx (`:18082`)
  normalizes and proxies to stateful `backend_app.py` (`:18084`).
  `BACKEND_IMPL=python`: `backend_app.py` terminates TLS on `:18082` itself
  and normalizes on its own — a second backend implementation.
- The app gates `/admin*` behind the vended `X-API-Key` (403 without it) and
  mutates real state: the proof reads `/admin/items`, POSTs `PWN-001` through
  the traversal, re-reads to confirm persistence, DELETEs it, and re-reads to
  confirm removal.
- Sends 19 raw requests (GET/POST/DELETE) without client-side normalization and
  verifies the expected result automatically.

`check_path_guards.py` is a separate unit-level check: it builds the harness
and calls the extracted `_build_generic_outbound_url` /
`_assert_outbound_host_pinned` directly (no traffic) to tabulate which
`entity_path` values escape `/v1`; it exits non-zero if the guard behavior
drifts from the documented vulnerable result.

Only MongoDB (in-memory entity fixture) and
`registry.auth.internal_replay_store.consume_jti` (in-memory accept-once set)
are substituted; JWT mint/verify, SSRF `url_guard`, Fernet encrypt/decrypt,
the vend endpoint and the path guards are the real extracted code.

## Options

| Variable | Default | Purpose |
|---|---|---|
| `REPO_DIR` | `../mcp-gateway-registry` | Target checkout |
| `WORKDIR` | `/tmp/mcp-gateway-registry-proof` | Scratch and output directory |
| `FRONT_PORT` | `18080` | Local front nginx port |
| `HOP_PORT` | `18081` | Local auth-hop port |
| `BACKEND_PORT` | `18082` | Local backend port (TLS; nginx or app depending on `BACKEND_IMPL`) |
| `APP_PORT` | `18084` | Local stateful backend app port (nginx mode only) |
| `VEND_PORT` | `18083` | Local registry vend service port |
| `BACKEND_IMPL` | `nginx` | `nginx` or `python` (second backend implementation) |
| `NGINX_BIN` | auto | Use a specific nginx binary |
| `FORCE_LOCAL_VENV` | `0` | Set to `1` to test the local venv path |
| `AUTO_CLONE` | `1` | Set to `0` to fail when the target checkout is missing |

## Files

- `run_local_proof.sh` — one-command runner and automatic result checker
- `make_harness.py` — extracts target helpers + vend code and writes the apps/configs
- `check_path_guards.py` — unit-level path-guard regression check (no traffic)
- `requirements.txt` — Python packages used when a local venv is needed

The target `gateway_generic_proxy_enabled` setting is off by default, and the
vend path only returns credential headers for HTTPS targets. This pack proves
the path-confinement bug in isolation with a synthetic entity and a synthetic
credential value; it does not contact a remote deployment.
