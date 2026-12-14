# PoCs — MCPGW-GP-01

Local end-to-end proof for the generic-proxy encoded path traversal in
`agentic-community/mcp-gateway-registry`.

Run only against a local copy of the target repository:

```bash
cd /home/teycir/Repos/mcp-gateway-registry-cve
./pocs/run_local_proof.sh
```

The script:

- extracts the real guard, URL-building, and header-merging functions from
  `../mcp-gateway-registry` at the tested commit into `$WORKDIR/hop_app.py`
  (default work directory: `/tmp/mcp-gateway-registry-proof`);
- starts a local FastAPI/uvicorn auth-hop on `127.0.0.1:18081`;
- starts two local nginx instances: a front proxy on `127.0.0.1:18080` that
  mirrors `_create_generic_proxy_block()`, and a backend on `127.0.0.1:18082`
  that normalizes request paths;
- sends raw HTTP requests (no client-side path normalization), including the
  literal, single-encoded, double-encoded, mixed-case, and triple-encoded
  control cases;
- writes `proof-output.txt`, `hop-records.jsonl`, and access logs into
  `$WORKDIR`.

If nginx is missing, the script downloads the Ubuntu nginx package locally with
`apt-get download nginx` and extracts it into `$WORKDIR/nginxroot` with
`dpkg-deb -x`. It needs no root access and does not install system packages.

Environment overrides:

- `REPO_DIR` — path to the target checkout (default: `../mcp-gateway-registry`)
- `WORKDIR` — scratch and output directory (default: `/tmp/mcp-gateway-registry-proof`)
- `NGINX_BIN` — path to an nginx binary (default: system `nginx`, cached
  extracted binary, or local download)

The target `gateway_generic_proxy_enabled` setting is off by default. This
pack proves the path-confinement bug in isolation with a synthetic entity and a
synthetic stored credential; it does not contact a remote deployment.
