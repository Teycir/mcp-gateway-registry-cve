# PoCs — MCPGW-GP-01

Local end-to-end proof for the generic-proxy encoded path traversal in
`agentic-community/mcp-gateway-registry`.

## Run

```bash
cd /home/teycir/Repos/mcp-gateway-registry-cve
./pocs/run_local_proof.sh
```

This is the only required command. It prepares the target checkout, Python
packages, nginx, harness and ports as needed, then checks the result.

What the script does:

- Uses the sibling checkout at `../mcp-gateway-registry`. If it is missing, it
  clones `https://github.com/agentic-community/mcp-gateway-registry.git` into
  `$WORKDIR/target-repo` and checks out the tested commit
  `426369ac0e3ac118181a105ae951700a4f590005`.
- Checks for `fastapi`, `uvicorn`, `httpx`, `pydantic` and `jwt`. If they are
  missing, it creates `$WORKDIR/venv` and installs `requirements.txt` with `uv`
  or `python3 -m venv` plus `pip`. It does not change the system Python.
- Uses system nginx, the cached binary in `$WORKDIR/nginxroot`, or downloads
  the Ubuntu package with `apt-get download nginx` and extracts it with
  `dpkg-deb -x`. No root access is needed.
- Checks that the three loopback ports are free before starting.
- Extracts the real guard, URL-building, and header-merging functions from
  the target checkout into `$WORKDIR/hop_app.py`.
- Starts a local FastAPI/uvicorn auth hop and two nginx instances: a front
  proxy that mirrors `_create_generic_proxy_block()`, and a backend that
  normalizes request paths.
- Sends raw HTTP requests without client-side path normalization for the
  baseline, literal, single-encoded, double-encoded, mixed-case, and
  triple-encoded cases.
- Stops all processes, writes `proof-output.txt`, `hop-records.jsonl` and
  logs to `$WORKDIR`, and verifies the expected result. It exits non-zero if
  the exploit or controls do not match.

## Options

| Variable | Default | Purpose |
|---|---|---|
| `REPO_DIR` | `../mcp-gateway-registry` | Target checkout |
| `WORKDIR` | `/tmp/mcp-gateway-registry-proof` | Scratch and output directory |
| `FRONT_PORT` | `18080` | Local front nginx port |
| `HOP_PORT` | `18081` | Local auth-hop port |
| `BACKEND_PORT` | `18082` | Local backend nginx port |
| `NGINX_BIN` | auto | Use a specific nginx binary |
| `FORCE_LOCAL_VENV` | `0` | Set to `1` to test the local venv path |
| `AUTO_CLONE` | `1` | Set to `0` to fail when the target checkout is missing |

## Files

- `run_local_proof.sh` — one-command runner and automatic result checker
- `make_harness.py` — extracts target helpers and writes the local app and configs
- `requirements.txt` — Python packages used when a local venv is needed

The target `gateway_generic_proxy_enabled` setting is off by default. This pack
proves the path-confinement bug in isolation with a synthetic entity and a
synthetic stored credential; it does not contact a remote deployment.
