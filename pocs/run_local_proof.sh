#!/usr/bin/env bash
# End-to-end local proof for MCPGW-GP-01. Lab-only; binds 127.0.0.1 ports
# 18080, 18081 and 18082. Does not contact any remote system.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${REPO_DIR:-$SCRIPT_DIR/../../mcp-gateway-registry}"
WORKDIR="${WORKDIR:-/tmp/mcp-gateway-registry-proof}"
NGINX_BIN="${NGINX_BIN:-}"

python3 "$SCRIPT_DIR/make_harness.py" --repo "$REPO_DIR" --workdir "$WORKDIR" >/dev/null

if [ -z "$NGINX_BIN" ]; then
  if command -v nginx >/dev/null 2>&1; then
    NGINX_BIN="$(command -v nginx)"
  elif [ -x "$WORKDIR/nginxroot/usr/sbin/nginx" ]; then
    NGINX_BIN="$WORKDIR/nginxroot/usr/sbin/nginx"
  else
    echo "[*] nginx missing; downloading Ubuntu package locally (no root)" >&2
    mkdir -p "$WORKDIR/nginx-download" "$WORKDIR/nginxroot"
    (cd "$WORKDIR/nginx-download" && apt-get download nginx >/dev/null 2>&1 && dpkg-deb -x nginx*.deb "$WORKDIR/nginxroot")
    NGINX_BIN="$WORKDIR/nginxroot/usr/sbin/nginx"
  fi
fi

cd "$WORKDIR"
rm -f front-access.log front-error.log backend-access.log backend-error.log hop.log hop-records.jsonl \
      front-nginx.pid backend-nginx.pid hop-stdout.log proof-output.txt
HOP_PID=""
cleanup() {
  "$NGINX_BIN" -p "$WORKDIR" -c "$WORKDIR/front.conf" -s quit 2>/dev/null || true
  "$NGINX_BIN" -p "$WORKDIR" -c "$WORKDIR/backend.conf" -s quit 2>/dev/null || true
  if [ -n "$HOP_PID" ]; then kill "$HOP_PID" 2>/dev/null || true; wait "$HOP_PID" 2>/dev/null || true; fi
}
trap cleanup EXIT

python3 hop_app.py > hop-stdout.log 2>&1 &
HOP_PID=$!
for _ in $(seq 1 40); do curl -fsS http://127.0.0.1:18081/proof/last >/dev/null 2>&1 && break; sleep 0.25; done
"$NGINX_BIN" -p "$WORKDIR" -c "$WORKDIR/backend.conf" -e "$WORKDIR/backend-error.log"
"$NGINX_BIN" -p "$WORKDIR" -c "$WORKDIR/front.conf" -e "$WORKDIR/front-error.log"
sleep 0.3

python3 - <<'PY' > proof-output.txt
import socket

def raw_get(path):
    s = socket.create_connection(('127.0.0.1', 18080), timeout=5)
    req = (
        f"GET {path} HTTP/1.1\r\n"
        "Host: gateway.local\r\n"
        "Authorization: Bearer USER-GATEWAY-TOKEN\r\n"
        "Accept: application/json\r\n"
        "Connection: close\r\n\r\n"
    ).encode('ascii')
    s.sendall(req)
    data = b''
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    return data.decode('utf-8', 'replace')

cases = [
    ('baseline',       '/gateway/skill/proxy-demo/reports'),
    ('literal-dot',    '/gateway/skill/proxy-demo/../admin'),
    ('single-encoded', '/gateway/skill/proxy-demo/%2e%2e/admin'),
    ('double-encoded', '/gateway/skill/proxy-demo/%252e%252e/admin'),
    ('mixed-double',   '/gateway/skill/proxy-demo/%252E%252E/admin'),
    ('triple-encoded', '/gateway/skill/proxy-demo/%25252e%25252e/admin'),
]
for name, path in cases:
    print('=' * 70)
    print(f'CASE {name}: GET {path}')
    resp = raw_get(path)
    print('\n'.join(resp.splitlines()[:20]))
PY
{
  echo '===== HOP RECORDS ====='
  cat hop-records.jsonl 2>/dev/null || true
  echo '===== BACKEND ACCESS LOG ====='
  cat backend-access.log 2>/dev/null || true
  echo '===== FRONT ACCESS LOG ====='
  cat front-access.log 2>/dev/null || true
  echo '===== HOP STDOUT ====='
  cat hop-stdout.log 2>/dev/null || true
} >> proof-output.txt
cat proof-output.txt
