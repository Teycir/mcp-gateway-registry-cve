#!/usr/bin/env python3
"""Build the local end-to-end proof harness.

Extracts the real guard, URL-building and header-merging helpers from the
target repository at the tested commit, then writes a FastAPI hop app and
two nginx configs into the work directory.

Usage:
  python3 pocs/make_harness.py --repo ../mcp-gateway-registry --workdir /tmp/mcp-gateway-registry-proof
"""
from __future__ import annotations

import argparse
import ast
from pathlib import Path


def extract(path: Path, funcs, assigns):
    tree = ast.parse(path.read_text())
    nodes = []
    found = set()
    for node in tree.body:
        name = None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in funcs:
            name = node.name
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id in assigns:
            name = node.target.id
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in assigns:
                    name = target.id
        if name:
            nodes.append(node)
            found.add(name)
    missing = (set(funcs) | set(assigns)) - found
    if missing:
        raise SystemExit(f"missing in {path}: {sorted(missing)}")
    return nodes


def main() -> None:
    default_repo = Path(__file__).resolve().parents[2] / "mcp-gateway-registry"
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "mcp-gateway-registry"
        if (candidate / "auth_server/server.py").is_file():
            default_repo = candidate
            break
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(default_repo), help="path to mcp-gateway-registry checkout")
    ap.add_argument("--workdir", default="/tmp/mcp-gateway-registry-proof", help="scratch proof directory")
    ap.add_argument("--front-port", type=int, default=18080, help="local front nginx port")
    ap.add_argument("--hop-port", type=int, default=18081, help="local auth-hop port")
    ap.add_argument("--backend-port", type=int, default=18082, help="local backend nginx port")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    out = Path(args.workdir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for sub in ("front-client", "front-proxy", "front-fastcgi", "front-uwsgi", "front-scgi",
                "back-client", "back-proxy", "back-fastcgi", "back-uwsgi", "back-scgi"):
        (out / "nginx-temp" / sub).mkdir(parents=True, exist_ok=True)

    server_funcs = [
        "_pop_header_ci", "_get_header_ci", "_bearer_value", "_is_safe_generic_registered_header",
        "_select_forwarded_generic_request_headers", "_strip_generic_internal_headers",
        "_merge_generic_upstream_headers", "_effective_ingress_gateway_credential",
        "_assert_generic_authorization_not_gateway_cred", "_assert_outbound_host_pinned",
        "_build_generic_outbound_url",
    ]
    server_assigns = [
        "_HOP_BY_HOP_HEADERS", "_FORWARDED_GENERIC_REQUEST_HEADERS", "_GENERIC_INTERNAL_STRIP_HEADERS",
    ]
    token_funcs = ["_norm_path", "verify_generic_proxy_token"]
    server_nodes = extract(repo / "auth_server/server.py", server_funcs, server_assigns)
    token_nodes = extract(repo / "auth_server/internal_request_token.py", token_funcs, set())

    header = '''"""Local proof hop app. Guard helpers are extracted from the target repo."""
import json
import logging
from typing import Mapping
import httpx, jwt as pyjwt, urllib.parse, re
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from starlette import status

WORKDIR = "__WORKDIR__"
logger = logging.getLogger("proof-hop")
logging.basicConfig(filename=WORKDIR + "/hop.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

CLAIMS = {
    "entity_type": "skill",
    "server": "skills/proxy-demo",
    "upstream_url": "http://127.0.0.1:__BACKEND_PORT__/v1?fixed=operator",
    "method": "GET",
    "streaming": False,
    "has_upstream_auth": True,
    "token_use": "generic-proxy",
}
GENERIC_PROXY_AUDIENCE = "generic-proxy"
GENERIC_PROXY_TOKEN_USE = "generic-proxy"

def _get_secret_key():
    return "local-proof-secret"

def _decode_internal_token(token, audience=None):
    if token != "proof-token" or audience != GENERIC_PROXY_AUDIENCE:
        raise pyjwt.InvalidTokenError("invalid local proof token")
    return dict(CLAIMS)
'''
    def render(template: str) -> str:
        return (template.replace("__WORKDIR__", str(out))
                .replace("__FRONT_PORT__", str(args.front_port))
                .replace("__HOP_PORT__", str(args.hop_port))
                .replace("__BACKEND_PORT__", str(args.backend_port)))
    header = render(header)
    parts = [header, "\n# --- extracted from auth_server/server.py ---\n"]
    parts.append(ast.unparse(ast.Module(body=server_nodes, type_ignores=[])))
    parts.append("\n# --- extracted from auth_server/internal_request_token.py ---\n")
    parts.append(ast.unparse(ast.Module(body=token_nodes, type_ignores=[])))
    parts.append('''

app = FastAPI()
LAST = {}

@app.api_route("/proxy/{entity_type}/{entity_path:path}", methods=["GET"],
               dependencies=[Depends(verify_generic_proxy_token)])
async def generic_proxy_proof(entity_type: str, entity_path: str, request: Request):
    claims = request.state.generic_proxy_claims
    upstream_url = claims["upstream_url"]
    bound = claims.get("server", "")
    outbound_url = _build_generic_outbound_url(
        upstream_url, entity_path, bound, request.query_params.multi_items()
    )
    _assert_outbound_host_pinned(outbound_url, upstream_url)

    incoming = dict(request.headers)
    forward_headers = _strip_generic_internal_headers(
        _select_forwarded_generic_request_headers(incoming)
    )
    # The registry vend returns stored operator headers for this registered target.
    vended_defaults = {"Authorization": "Bearer OPERATOR-SECRET-KEY"}
    _merge_generic_upstream_headers(forward_headers, incoming, vended_defaults, [])
    _assert_generic_authorization_not_gateway_cred(
        forward_headers, _effective_ingress_gateway_credential(request.headers)
    )

    rec = {
        "raw_path": request.scope.get("raw_path", b"").decode("ascii", "replace"),
        "entity_path": entity_path,
        "bound_path": bound,
        "outbound_url": outbound_url,
        "forwarded_authorization": _get_header_ci(forward_headers, "Authorization"),
        "hop_forward_headers": forward_headers,
    }
    async with httpx.AsyncClient(follow_redirects=False, trust_env=False, timeout=10.0) as client:
        resp = await client.request(request.method, outbound_url, content=await request.body(),
                                    headers=forward_headers)
    rec["backend_status"] = resp.status_code
    rec["backend_body"] = resp.text
    rec["backend_headers"] = {k.lower(): v for k, v in resp.headers.items()}
    LAST.clear()
    LAST.update(rec)
    with open(WORKDIR + "/hop-records.jsonl", "a") as fh:
        fh.write(json.dumps(rec) + "\\n")
    return Response(content=resp.content, status_code=resp.status_code,
                    media_type=resp.headers.get("content-type", "text/plain"))

@app.get("/proof/last")
async def proof_last():
    return LAST

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=__HOP_PORT__, log_level="warning")
''')
    (out / "hop_app.py").write_text(render("".join(parts)))

    front = r'''
worker_processes 1;
error_log __WORKDIR__/front-error.log info;
pid __WORKDIR__/front-nginx.pid;
events { worker_connections 1024; }
http {
    access_log __WORKDIR__/front-access.log;
    client_body_temp_path __WORKDIR__/nginx-temp/front-client;
    proxy_temp_path __WORKDIR__/nginx-temp/front-proxy;
    fastcgi_temp_path __WORKDIR__/nginx-temp/front-fastcgi;
    uwsgi_temp_path __WORKDIR__/nginx-temp/front-uwsgi;
    scgi_temp_path __WORKDIR__/nginx-temp/front-scgi;
    server {
        listen 127.0.0.1:__FRONT_PORT__;
        # Same shape as NginxConfigService._create_generic_proxy_block():
        # location /gateway/skill/proxy-demo/ and proxy_pass with a URI.
        location /gateway/skill/proxy-demo/ {
            set $generic_backend_url "http://127.0.0.1:__BACKEND_PORT__/v1?fixed=operator";
            set $generic_proxy_kind "skill";
            set $entity_path "skills/proxy-demo";
            proxy_set_header X-Upstream-Url $generic_backend_url;
            proxy_pass http://127.0.0.1:__HOP_PORT__/proxy/skill/skills/proxy-demo/;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Internal-Token-Generic "proof-token";
            proxy_set_header Authorization $http_authorization;
            proxy_pass_request_headers on;
        }
    }
}
'''
    front = render(front)
    (out / "front.conf").write_text(front)

    backend = r'''
worker_processes 1;
error_log __WORKDIR__/backend-error.log info;
pid __WORKDIR__/backend-nginx.pid;
events { worker_connections 1024; }
http {
    log_format proof '$request_method uri=$uri raw=$request_uri auth="$http_authorization"';
    access_log __WORKDIR__/backend-access.log proof;
    client_body_temp_path __WORKDIR__/nginx-temp/back-client;
    proxy_temp_path __WORKDIR__/nginx-temp/back-proxy;
    fastcgi_temp_path __WORKDIR__/nginx-temp/back-fastcgi;
    uwsgi_temp_path __WORKDIR__/nginx-temp/back-uwsgi;
    scgi_temp_path __WORKDIR__/nginx-temp/back-scgi;
    server {
        listen 127.0.0.1:__BACKEND_PORT__;
        location /admin {
            add_header X-Backend-Section "admin" always;
            add_header X-Seen-Uri $uri always;
            add_header X-Seen-Request-Uri $request_uri always;
            add_header X-Seen-Auth $http_authorization always;
            return 200 "ADMIN_REACHED uri=$uri raw=$request_uri\n";
        }
        location /v1 {
            add_header X-Backend-Section "v1" always;
            add_header X-Seen-Uri $uri always;
            add_header X-Seen-Request-Uri $request_uri always;
            add_header X-Seen-Auth $http_authorization always;
            return 200 "V1_REACHED uri=$uri raw=$request_uri\n";
        }
        location / {
            add_header X-Backend-Section "other" always;
            return 200 "OTHER_REACHED uri=$uri raw=$request_uri\n";
        }
    }
}
'''
    backend = render(backend)
    (out / "backend.conf").write_text(backend)
    print(f"built harness in {out} from {repo}")


if __name__ == "__main__":
    main()
