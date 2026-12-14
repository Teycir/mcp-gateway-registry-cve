#!/usr/bin/env python3
"""Build the local end-to-end proof harness (v0.3.1 — real credential vending, stateful backend, privilege ladder).

Extracts the real guard, URL-building, header-merging, token mint/verify and
credential-vending code from the target repository at the tested commit, then
writes three local services into the work directory:

- ``hop_app.py``    — the auth-server generic-proxy hop. Runs the REAL
  ``/proxy/{entity_type}/{entity_path}`` handler logic, the REAL
  ``verify_generic_proxy_token`` dependency, the REAL
  ``_vend_generic_upstream_headers`` client (HTTP POST to the vend service),
  and the REAL ``guarded_async_client`` egress transport.
- ``vend_app.py``   — the registry side. Serves the REAL
  ``vend_generic_upstream_headers`` function (AST-extracted verbatim from
  ``registry/api/egress_auth_routes.py``) behind the REAL
  ``validate_internal_auth`` service-token gate. The only substitution is the
  entity repository: an in-memory document stands in for the DocumentDB skill
  repo (infrastructure, not security logic).
- ``front.conf`` / ``backend.conf`` — nginx configs mirroring the generated
  generic-proxy location block and a TLS backend with a credential-gated
  ``/admin`` resource.

Substitutions (all infrastructure, none of the security decision logic):
- MongoDB/DocumentDB repositories -> in-memory entity document.
- The consumed-jti replay store -> in-memory set (same single-use semantics).
- ``/validate`` token minting -> ``mint_tokens.py`` calls the REAL
  ``mint_generic_proxy_token``; nginx injects the minted token per HTTP method,
  mirroring ``auth_request_set`` plumbing.
- Prometheus metrics calls -> no-op stubs.
"""
from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path


def extract(path: Path, funcs, assigns, classes=(), strip_decorators=frozenset()):
    tree = ast.parse(path.read_text())
    nodes = []
    found = set()
    for node in tree.body:
        name = None
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in funcs:
            name = node.name
            if node.name in strip_decorators:
                node.decorator_list = []
        elif isinstance(node, ast.ClassDef) and node.name in classes:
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
    missing = (set(funcs) | set(assigns) | set(classes)) - found
    if missing:
        raise SystemExit(f"missing in {path}: {sorted(missing)}")
    return nodes


def module_source(nodes) -> str:
    return ast.unparse(ast.Module(body=nodes, type_ignores=[]))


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
    ap.add_argument("--backend-port", type=int, default=18082, help="local backend nginx port (TLS)")
    ap.add_argument("--app-port", type=int, default=18084, help="local stateful backend app port")
    ap.add_argument("--vend-port", type=int, default=18083, help="local registry vend port")
    ap.add_argument("--tokens-file", default="", help="tokens.json written by mint_tokens.py")
    args = ap.parse_args()
    repo = Path(args.repo).resolve()
    out = Path(args.workdir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for sub in ("front-client", "front-proxy", "front-fastcgi", "front-uwsgi", "front-scgi",
                "back-client", "back-proxy", "back-fastcgi", "back-uwsgi", "back-scgi"):
        (out / "nginx-temp" / sub).mkdir(parents=True, exist_ok=True)

    def render(template: str) -> str:
        return (template.replace("__WORKDIR__", str(out))
                .replace("__FRONT_PORT__", str(args.front_port))
                .replace("__HOP_PORT__", str(args.hop_port))
                .replace("__BACKEND_PORT__", str(args.backend_port))
                .replace("__APP_PORT__", str(args.app_port))
                .replace("__VEND_PORT__", str(args.vend_port)))

    # ------------------------------------------------------------------ #
    # AST extraction: real code pulled verbatim from the target checkout.   #
    # ------------------------------------------------------------------ #

    # auth_server/server.py — generic-proxy hop helpers + vend client.
    server_funcs = [
        "_pop_header_ci", "_get_header_ci", "_bearer_value", "_is_safe_generic_registered_header",
        "_select_forwarded_generic_request_headers", "_strip_generic_internal_headers",
        "_merge_generic_upstream_headers", "_effective_ingress_gateway_credential",
        "_assert_generic_authorization_not_gateway_cred", "_assert_outbound_host_pinned",
        "_build_generic_outbound_url",
        "_vend_generic_upstream_headers", "_egress_vend_timeout_seconds",
        "_read_bounded", "_read_generic_max_body_bytes", "_generic_tls_verify",
        "_get_generic_proxy_semaphore", "_read_generic_acquire_timeout_seconds",
        "_acquire_generic_proxy_slot", "_select_forwarded_generic_response_headers",
    ]
    server_assigns = [
        "_HOP_BY_HOP_HEADERS", "_FORWARDED_GENERIC_REQUEST_HEADERS", "_GENERIC_INTERNAL_STRIP_HEADERS",
        "_EGRESS_VEND_TIMEOUT_HEADROOM_SECONDS", "_EGRESS_VEND_TIMEOUT_FALLBACK_SECONDS",
        "_GENERIC_PROXY_METHODS", "_GATEWAY_SET_SECURITY_HEADERS", "_FORWARDED_GENERIC_RESPONSE_HEADERS",
        "_generic_proxy_semaphore", "_generic_proxy_stream_semaphore",
    ]
    server_nodes = extract(repo / "auth_server/server.py", server_funcs, server_assigns)

    # auth_server/internal_request_token.py — REAL mint + verify (no stubs).
    token_funcs = [
        "_ttl_seconds", "_generic_ttl_seconds", "_leeway_seconds", "_get_secret_key",
        "_mint_internal_token", "_decode_internal_token", "mint_generic_proxy_token",
        "verify_generic_proxy_token", "_norm_path",
    ]
    token_assigns = [
        "_ISSUER", "MCP_PROXY_AUDIENCE", "MCP_PROXY_TOKEN_USE",
        "MCP_REGISTRY_UI_AUDIENCE", "MCP_REGISTRY_UI_TOKEN_USE",
        "GENERIC_PROXY_AUDIENCE", "GENERIC_PROXY_TOKEN_USE",
        "INTERNAL_TOKEN_MAX_BYTES", "VALIDATE_RESPONSE_HEADER_BUDGET", "_MIN_TTL_SECONDS",
    ]
    token_classes = ["InternalTokenTooLargeError"]
    token_nodes = extract(
        repo / "auth_server/internal_request_token.py",
        token_funcs, token_assigns, token_classes,
    )

    # registry/api/egress_auth_routes.py — the REAL vend endpoint function and
    # its real pydantic models. Decorators are stripped; the ASGI binding is
    # lab glue (see vend_app.py).
    vend_nodes = extract(
        repo / "registry/api/egress_auth_routes.py",
        ["vend_generic_upstream_headers"],
        set(),
        classes=["GenericUpstreamHeadersRequest", "GenericUpstreamHeadersResponse"],
        strip_decorators={"vend_generic_upstream_headers"},
    )

    # ------------------------------------------------------------------ #
    # Shared boot: stub ONLY the Mongo-backed jti replay store.            #
    # ------------------------------------------------------------------ #
    boot = '''"""Shared lab boot: substitute infrastructure that needs MongoDB.

registry.auth.internal_replay_store.consume_jti is the ONLY stubbed piece of
the internal-token path: the real implementation inserts into a DocumentDB
collection. This in-memory set keeps the same accept-once/reject-replay
semantics for the duration of the proof. Everything else -- JWT minting,
signature verification, derived-key checks, audience/issuer/token_use
binding -- is the real registry code.
"""
import sys
import types

_mod = types.ModuleType("registry.auth.internal_replay_store")
_seen_jti: set = set()


async def consume_jti(jti, ttl_seconds):
    if not jti or jti in _seen_jti:
        return False
    _seen_jti.add(jti)
    return True


_mod.consume_jti = consume_jti
sys.modules["registry.auth.internal_replay_store"] = _mod
'''
    (out / "proof_boot.py").write_text(boot)

    # ------------------------------------------------------------------ #
    # mint_tokens.py — real mint_generic_proxy_token per HTTP method.      #
    # ------------------------------------------------------------------ #
    mint = '''#!/usr/bin/env python3
"""Mint REAL generic-proxy tokens (auth_server/internal_request_token.py).

Stands in for the /validate -> nginx auth_request_set plumbing: one token per
HTTP method, exactly as /validate mints per request. Writes tokens.json for
make_harness.py to embed in the front nginx map.
"""
import json
import sys
from pathlib import Path

REPO = sys.argv[1]
OUT = Path(sys.argv[2])
UPSTREAM = sys.argv[3]
sys.path.insert(0, REPO)

from auth_server.internal_request_token import mint_generic_proxy_token

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
# Credential-privilege ladder: admin key, read-only key, no stored credential.
ENTITIES = [
    ("proxy-demo", True),
    ("proxy-demo-ro", True),
    ("proxy-demo-open", False),
]
tokens = {}
for slug, has_upstream_auth in ENTITIES:
    tokens[slug] = {
        m: mint_generic_proxy_token(
            subject="proof-user",
            scopes=[f"skill:{slug}"],
            entity_type="skill",
            registered_path=f"skills/{slug}",
            upstream_url=UPSTREAM,
            http_method=m,
            streaming=False,
            has_upstream_auth=has_upstream_auth,
        )
        for m in METHODS
    }
OUT.write_text(json.dumps(tokens, indent=2))
print(f"minted {sum(len(v) for v in tokens.values())} real generic-proxy tokens "
      f"for {len(tokens)} entities -> {OUT}")
'''
    (out / "mint_tokens.py").write_text(mint)

    # ------------------------------------------------------------------ #
    # hop_app.py — the auth-server generic-proxy hop.                      #
    # ------------------------------------------------------------------ #
    hop_header = f'''"""Local proof hop app (v0.3.1). All security logic is extracted verbatim
from the target repo; only infrastructure (jti replay store, metrics,
/vend HTTP transport endpoint) is substituted."""
import asyncio
import json
import logging
import os
import re
import sys
import time
import types
from typing import Mapping
from pathlib import Path

WORKDIR = "{out}"
sys.path.insert(0, WORKDIR)
sys.path.insert(0, "{repo}")
import proof_boot  # noqa: F401  (stubs the Mongo jti replay store first)

import httpx
import jwt as pyjwt
import urllib.parse
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from starlette import status

from registry.auth.internal import generate_internal_token
from registry.utils.url_guard import (
    PROXY_PROFILE,
    guarded_async_client,
    post_with_reconnect,
    shared_plain_async_client,
)
from registry.exceptions import UrlValidationError
from registry.common.log_redaction import redact_url
from registry.auth.resource_binding import MCP_TRANSPORT_SEGMENTS, mcp_proxy_route_binding

logger = logging.getLogger("proof-hop")
logging.basicConfig(filename=WORKDIR + "/hop.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

# Deployment config the extracted code reads off `settings`. Only values,
# never logic: the vend URL is this lab's vend_app, TLS verify off for the
# self-signed lab backend (the real gateway_generic_tls_verify knob).
settings = types.SimpleNamespace(
    egress_registry_internal_url="http://127.0.0.1:{args.vend_port}",
    gateway_generic_tls_verify=False,
    generic_proxy_max_body_bytes=10 * 1024 * 1024,
    gateway_generic_max_concurrency=32,
    gateway_generic_stream_max_concurrency=8,
    gateway_generic_acquire_timeout_seconds=5.0,
    gateway_generic_stream_max_duration_seconds=3600.0,
    gateway_generic_stream_max_bytes=100 * 1024 * 1024,
    gateway_generic_stream_read_timeout_seconds=3600.0,
)

# Observability substitutions (metrics are not security logic).
def record_egress_conn_reset(site: str) -> None:
    pass

def record_generic_proxy_slot_rejected(pool: str) -> None:
    pass

class _UpstreamStreamTruncated(Exception):
    pass

# The feature latch the real startup self-check would set; this lab asserts it.
_generic_proxy_feature_active = True
'''
    hop_parts = [hop_header]
    hop_parts.append("\n# --- extracted from auth_server/server.py ---\n")
    hop_parts.append(module_source(server_nodes))
    hop_parts.append("\n# --- extracted from auth_server/internal_request_token.py ---\n")
    hop_parts.append(module_source(token_nodes))
    hop_parts.append('''

app = FastAPI()
LAST = {}

@app.api_route("/proxy/{entity_type}/{entity_path:path}", methods=_GENERIC_PROXY_METHODS,
               dependencies=[Depends(verify_generic_proxy_token)])
async def generic_proxy(entity_type: str, entity_path: str, request: Request):
    """Mirrors the real generic_proxy handler (unary path), verbatim logic."""
    if not _generic_proxy_feature_active:
        raise HTTPException(status_code=503, detail="Generic proxy feature is not active")

    claims = request.state.generic_proxy_claims
    upstream_url = claims["upstream_url"]
    bound_registered_path = claims.get("server", "")

    outbound_url = _build_generic_outbound_url(
        upstream_url, entity_path, bound_registered_path,
        request.query_params.multi_items(),
    )
    _assert_outbound_host_pinned(outbound_url, upstream_url)

    request_body = await request.body()
    max_body_bytes = _read_generic_max_body_bytes()
    incoming_headers = dict(request.headers)
    forward_headers = _select_forwarded_generic_request_headers(incoming_headers)
    forward_headers = _strip_generic_internal_headers(forward_headers)
    verify = _generic_tls_verify()
    streaming = bool(claims.get("streaming"))

    if claims.get("has_upstream_auth"):
        generic_token = request.headers.get("X-Internal-Token-Generic", "")
        vended = await _vend_generic_upstream_headers(
            generic_token, entity_type, bound_registered_path
        )
        if vended is None:
            raise HTTPException(status_code=502, detail="Upstream auth unavailable")
        vended_defaults, overridable_names = vended
        _merge_generic_upstream_headers(
            forward_headers, incoming_headers, vended_defaults, overridable_names
        )
        _assert_generic_authorization_not_gateway_cred(
            forward_headers, _effective_ingress_gateway_credential(request.headers)
        )

    logger.info("generic_proxy: type=%s path=/%s method=%s streaming=%s outbound=%s",
                entity_type, entity_path, request.method, streaming, outbound_url)

    if streaming:
        raise HTTPException(status_code=501, detail="streaming not exercised in this proof")

    semaphore = _get_generic_proxy_semaphore()
    await _acquire_generic_proxy_slot(semaphore)
    try:
        try:
            async with guarded_async_client(
                profile=PROXY_PROFILE, timeout=30.0,
                follow_redirects=False, verify=verify,
            ) as client:
                async with client.stream(
                    request.method, outbound_url,
                    content=request_body, headers=forward_headers,
                ) as upstream_response:
                    body_bytes = await _read_bounded(upstream_response, max_body_bytes)
                    status_code = upstream_response.status_code
                    content_type = upstream_response.headers.get(
                        "content-type", "application/octet-stream")
                    upstream_headers = dict(upstream_response.headers)
        except HTTPException:
            raise
        except UrlValidationError as exc:
            logger.warning("generic_proxy: egress blocked: %s", exc.reason)
            raise HTTPException(status_code=502, detail="Upstream not permitted") from exc
        except httpx.TimeoutException as exc:
            raise HTTPException(status_code=504, detail="Upstream timed out") from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail="Upstream error") from exc
    finally:
        semaphore.release()

    response_headers = _select_forwarded_generic_response_headers(upstream_headers)
    response_headers.update(_GATEWAY_SET_SECURITY_HEADERS)

    rec = {
        "raw_path": request.scope.get("raw_path", b"").decode("ascii", "replace"),
        "entity_path": entity_path,
        "bound_path": bound_registered_path,
        "outbound_url": outbound_url,
        "method": request.method,
        "forwarded_headers": {k.lower(): v for k, v in forward_headers.items()},
        "vended_headers": vended_defaults if claims.get("has_upstream_auth") else {},
        "backend_status": status_code,
        "backend_body": body_bytes.decode("utf-8", "replace"),
    }
    LAST.clear()
    LAST.update(rec)
    with open(WORKDIR + "/hop-records.jsonl", "a") as fh:
        fh.write(json.dumps(rec) + "\\n")

    return Response(content=body_bytes, status_code=status_code,
                    media_type=content_type, headers=response_headers)

@app.get("/proof/last")
async def proof_last():
    return LAST

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=__HOP_PORT__, log_level="warning")
''')
    (out / "hop_app.py").write_text(render("".join(hop_parts)))

    # ------------------------------------------------------------------ #
    # vend_app.py — the registry vend endpoint (real function + real gate). #
    # ------------------------------------------------------------------ #
    vend_header = f'''"""Local proof registry vend service (v0.3.1).

Serves the REAL ``vend_generic_upstream_headers`` function extracted verbatim
from registry/api/egress_auth_routes.py, behind the REAL
``validate_internal_auth`` service-token dependency. The entity repository is
the ONLY substitution: an in-memory document stands in for the DocumentDB skill
repository (infrastructure, not security logic). The stored credential was
produced by the REAL ``build_custom_headers_storage_fields`` encryption path.
"""
import json
import logging
import sys
import types
from typing import Annotated, Any
from urllib.parse import urlparse

WORKDIR = "{out}"
sys.path.insert(0, WORKDIR)
sys.path.insert(0, "{repo}")
import proof_boot  # noqa: F401

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from registry.auth.internal import validate_internal_auth
from registry.auth.proxied_token import verify_generic_proxy_token
from registry.common.log_redaction import redact_url
from registry.schemas.proxy_mixin import resolve_proxy_target
from registry.utils.credential_encryption import (
    build_custom_headers_storage_fields,
    decrypt_custom_headers,
    validate_custom_header_name,
)
from registry.utils.url_guard import normalize_url_identity

logger = logging.getLogger("proof-vend")
logging.basicConfig(filename=WORKDIR + "/vend.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

# The registered entity documents, built through the REAL write path:
# plaintext operator headers -> validate_custom_headers -> Fernet encrypt.
# X-API-Key is the supported fixed-credential header; a fixed Authorization
# is rejected by the real validator ("may only be a caller-overridable
# header"), which is why this fixture uses an API key.
#
# Three entities form the credential-privilege ladder:
#   proxy-demo      -> admin key (full /admin* access at the backend)
#   proxy-demo-ro   -> read-only key (GET /admin* only; writes -> 403)
#   proxy-demo-open -> no stored credential (vend returns empty; backend 403)
def _entity_doc(slug, header_pairs):
    fields = build_custom_headers_storage_fields([
        {{"name": name, "value": value, "overridable": False}}
        for name, value in header_pairs
    ])
    return {{
        "path": "/skills/" + slug,
        "is_proxied": True,
        "is_enabled": True,
        "proxy_target_url": "https://127.0.0.1:{args.backend_port}/v1?fixed=operator",
        "custom_headers_encrypted": fields["custom_headers_encrypted"],
        "custom_header_names": fields["custom_header_names"],
        "custom_header_overridable_names": fields["custom_header_overridable_names"],
        "custom_headers_updated_at": fields["custom_headers_updated_at"],
    }}


ENTITY_DOCS = {{
    "/skills/proxy-demo": _entity_doc("proxy-demo", [
        ("X-API-Key", "OPERATOR-API-KEY-7f3d-synthetic"),
    ]),
    "/skills/proxy-demo-ro": _entity_doc("proxy-demo-ro", [
        ("X-API-Key", "READONLY-API-KEY-7f3d-synthetic"),
    ]),
    "/skills/proxy-demo-open": _entity_doc("proxy-demo-open", []),
}}


class _InMemoryRepo:
    """Stands in for SkillRepositoryBase (DocumentDB)."""
    async def get(self, path):
        return ENTITY_DOCS.get(path)


def _proxyable_repo_for(entity_type: str):
    """Substitute for the real factory (Mongo-backed); returns the fixture."""
    return _InMemoryRepo()


# --- extracted verbatim from registry/api/egress_auth_routes.py ---
'''
    vend_src_literal = repr(module_source(vend_nodes))
    vend_app_src = vend_header.replace(
        "# --- extracted verbatim from registry/api/egress_auth_routes.py ---\n",
        f"VEND_SRC = {vend_src_literal}\n",
    ) + '''
VEND_NS = {
    "HTTPException": HTTPException,
    "status": status,
    "logger": logger,
    "Annotated": Annotated,
    "Any": Any,
    "BaseModel": BaseModel,
    "Field": Field,
    "Depends": Depends,
    "Header": Header,
    "urlparse": urlparse,
    "validate_internal_auth": validate_internal_auth,
    "verify_generic_proxy_token": verify_generic_proxy_token,
    "resolve_proxy_target": resolve_proxy_target,
    "normalize_url_identity": normalize_url_identity,
    "redact_url": redact_url,
    "validate_custom_header_name": validate_custom_header_name,
    "decrypt_custom_headers": decrypt_custom_headers,
    "_proxyable_repo_for": _proxyable_repo_for,
}
exec(compile(VEND_SRC, "egress_auth_routes.py", "exec"), VEND_NS)

GenericUpstreamHeadersRequest = VEND_NS["GenericUpstreamHeadersRequest"]
GenericUpstreamHeadersResponse = VEND_NS["GenericUpstreamHeadersResponse"]
vend_generic_upstream_headers = VEND_NS["vend_generic_upstream_headers"]

app = FastAPI()


@app.post(
    "/_egress_internal/generic-upstream-headers",
    response_model=GenericUpstreamHeadersResponse,
)
async def vend_endpoint(
    body: GenericUpstreamHeadersRequest,
    request: Request,
):
    """Lab binding for the real vend function: real service-token gate, real
    function, real models; only the HTTP route wiring is ours."""
    caller = await validate_internal_auth(request)
    return await vend_generic_upstream_headers(
        body=body,
        _caller=caller,
        x_internal_token=request.headers.get("X-Internal-Token-Generic"),
    )


@app.get("/proof/entity")
async def proof_entity():
    """Public view of the fixtures (secrets stay encrypted)."""
    return {
        path: {
            "path": doc["path"],
            "is_proxied": doc["is_proxied"],
            "proxy_target_url": doc["proxy_target_url"],
            "custom_header_names": doc["custom_header_names"],
            "custom_header_overridable_names": doc["custom_header_overridable_names"],
            "custom_headers_encrypted": doc["custom_headers_encrypted"],
        }
        for path, doc in ENTITY_DOCS.items()
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=__VEND_PORT__, log_level="warning")
'''
    (out / "vend_app.py").write_text(render(vend_app_src))

    # ------------------------------------------------------------------ #
    # backend_app.py — stateful credential-gated backend (v0.3.1).           #
    #                                                                     #
    # Stands in for a real upstream REST service: it holds mutable state,   #
    # enforces the operator X-API-Key on /admin*, and performs its own       #
    # percent-decode + dot-segment normalization — the same class of         #
    # behavior as Go net/http, Python frameworks and most API gateways.     #
    # In "nginx" mode it sits behind the TLS nginx normalizer; in "python"   #
    # mode it IS the backend (TLS + normalization in one process), giving a  #
    # second, independent backend implementation for the same proof.        #
    # ------------------------------------------------------------------ #
    backend_app = r'''#!/usr/bin/env python3
"""Stateful synthetic upstream backend for the MCPGW-GP-01 proof (v0.3.1).

Holds real mutable state so the proof can demonstrate an actual unauthorized
modification (not just reachability of a write route). Gates /admin* on the
operator X-API-Key — the same header the real vend decrypts — and returns 403
without it. Normalizes the request path itself (percent-decode once, then
dot-segment resolution), matching common framework/backend behavior.

Usage: backend_app.py <port> [--tls cert.pem key.pem] [--workdir DIR]
Workdir defaults to $PROOF_WORKDIR, then the current directory.
"""
import json
import os
import posixpath
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

OPERATOR_KEY = "OPERATOR-API-KEY-7f3d-synthetic"
READONLY_KEY = "READONLY-API-KEY-7f3d-synthetic"
STATE = {"items": [{"id": "USR-0001", "role": "admin"},
                   {"id": "USR-0002", "role": "admin"}]}
LOCK = threading.Lock()
LOG = None


def log_line(line):
    if LOG:
        LOG.write(line + "\n")
        LOG.flush()


def normalize(path):
    """Decode once and resolve dot segments, like typical HTTP frameworks."""
    decoded = unquote(path)
    normalized = posixpath.normpath("/" + decoded.lstrip("/"))
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    return normalized


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def _send(self, status, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _route(self):
        parts = urlsplit(self.path)
        raw_path = parts.path
        path = normalize(raw_path)
        method = self.command
        api_key = self.headers.get("X-API-Key", "-")
        log_line(f'{method} uri={path} raw={self.path} xapikey="{api_key}"')

        if path.startswith("/admin"):
            if api_key == READONLY_KEY:
                if method not in ("GET", "HEAD"):
                    return self._send(403, "ADMIN_FORBIDDEN read-only credential\n",
                                      "text/plain")
            elif api_key != OPERATOR_KEY:
                return self._send(403, "ADMIN_FORBIDDEN missing operator credential\n",
                                  "text/plain")
            with LOCK:
                if path == "/admin" and method == "GET":
                    return self._send(200, json.dumps({
                        "synthetic_admin_records": STATE["items"],
                        "uri": path}) + "\n")
                if path == "/admin/items" and method == "GET":
                    return self._send(200, json.dumps({
                        "items": STATE["items"], "uri": path}) + "\n")
                if path == "/admin/items" and method == "POST":
                    length = int(self.headers.get("Content-Length") or 0)
                    try:
                        payload = json.loads(self.rfile.read(length) or b"{}")
                    except Exception:
                        payload = {}
                    item = {"id": payload.get("id", f"ITEM-{len(STATE['items']) + 1}"),
                            "role": payload.get("role", "user"),
                            "note": "SYNTHETIC-STATE-ENTRY"}
                    STATE["items"].append(item)
                    return self._send(200, json.dumps({
                        "synthetic_admin_write": "state_changed",
                        "method": method, "uri": path,
                        "item": item}) + "\n")
                if path.startswith("/admin/items/") and method == "DELETE":
                    item_id = path.rsplit("/", 1)[-1]
                    before = len(STATE["items"])
                    STATE["items"] = [i for i in STATE["items"]
                                      if i.get("id") != item_id]
                    return self._send(200, json.dumps({
                        "synthetic_admin_write": "state_changed" if len(STATE["items"]) < before else "no_such_item",
                        "method": method, "uri": path, "id": item_id}) + "\n")
                return self._send(404, json.dumps({"error": "no such admin route",
                                                   "uri": path}) + "\n")

        if path.startswith("/v1"):
            return self._send(200, f"V1_REACHED uri={path} raw={self.path} "
                                   f"method={method}\n", "text/plain")
        return self._send(200, f"OTHER_REACHED uri={path} raw={self.path}\n",
                          "text/plain")

    do_GET = _route
    do_POST = _route
    do_DELETE = _route
    do_PUT = _route
    do_PATCH = _route
    do_HEAD = _route
    do_OPTIONS = _route


def main():
    global LOG
    port = int(sys.argv[1])
    rest = sys.argv[2:]
    workdir = os.environ.get("PROOF_WORKDIR") or os.getcwd()
    cert = key = None
    i = 0
    while i < len(rest):
        if rest[i] == "--tls" and i + 2 < len(rest):
            cert, key = rest[i + 1], rest[i + 2]
            i += 3
        elif rest[i] == "--workdir" and i + 1 < len(rest):
            workdir = rest[i + 1]
            i += 2
        else:
            i += 1
    LOG = open(os.path.join(workdir, "backend-app.log"), "a")
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
    log_line(f"backend_app listening on 127.0.0.1:{port} tls={bool(cert)}")
    server.serve_forever()


if __name__ == "__main__":
    main()
'''
    (out / "backend_app.py").write_text(backend_app)

    # ------------------------------------------------------------------ #
    # front.conf — nginx generic-proxy location + per-method token map.    #
    # ------------------------------------------------------------------ #
    tokens_json = {}
    if args.tokens_file:
        tokens_json = json.loads(Path(args.tokens_file).read_text())
    methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    entities = ["proxy-demo", "proxy-demo-ro", "proxy-demo-open"]
    map_blocks = []
    location_blocks = []
    for slug in entities:
        var = "generic_token_" + slug.replace("-", "_")
        lines = "\n".join(
            f'        {method} "{tokens_json.get(slug, {}).get(method, "UNSET")}";'
            for method in methods
        )
        map_blocks.append(
            f'    # /validate mints a fresh generic-proxy token per request bound to the HTTP\n'
            f'    # method; this map mirrors that for entity {slug} (one token per method).\n'
            f'    map $request_method ${var} {{\n{lines}\n        default "UNSET";\n    }}'
        )
        location_blocks.append(f'''
        location /gateway/skill/{slug}/ {{
            set $generic_backend_url "https://127.0.0.1:__BACKEND_PORT__/v1?fixed=operator";
            set $generic_proxy_kind "skill";
            set $entity_path "skills/{slug}";
            proxy_set_header X-Upstream-Url $generic_backend_url;
            proxy_pass http://127.0.0.1:__HOP_PORT__/proxy/skill/skills/{slug}/;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Internal-Token-Generic ${var};
            proxy_set_header Authorization $http_authorization;
            proxy_pass_request_headers on;
        }}''')
    token_maps = "\n\n".join(map_blocks)
    locations = "\n".join(location_blocks)
    front = f'''
worker_processes 1;
error_log __WORKDIR__/front-error.log info;
pid __WORKDIR__/front-nginx.pid;
events {{ worker_connections 1024; }}
http {{
    access_log __WORKDIR__/front-access.log;
    client_body_temp_path __WORKDIR__/nginx-temp/front-client;
    proxy_temp_path __WORKDIR__/nginx-temp/front-proxy;
    fastcgi_temp_path __WORKDIR__/nginx-temp/front-fastcgi;
    uwsgi_temp_path __WORKDIR__/nginx-temp/front-uwsgi;
    scgi_temp_path __WORKDIR__/nginx-temp/front-scgi;

{token_maps}

    server {{
        listen 127.0.0.1:__FRONT_PORT__;
        # Same shape as NginxConfigService._create_generic_proxy_block():
        # location /gateway/skill/<entity>/ and proxy_pass with a URI.{locations}
    }}
}}
'''
    (out / "front.conf").write_text(render(front))

    # ------------------------------------------------------------------ #
    # backend.conf — TLS nginx normalizer in front of the stateful app.     #
    #                                                                     #
    # nginx terminates TLS and normalizes the request URI (the demonstrated   #
    # escaping layer), then proxy_pass with a URI part forwards the          #
    # NORMALIZED path to backend_app.py, which holds the credential-gated     #
    # mutable state. proxy_pass_request_headers keeps X-API-Key intact.       #
    # ------------------------------------------------------------------ #
    backend = r'''
worker_processes 1;
error_log __WORKDIR__/backend-error.log info;
pid __WORKDIR__/backend-nginx.pid;
events { worker_connections 1024; }
http {
    log_format proof '$request_method uri=$uri raw=$request_uri xapikey="$http_x_api_key" auth="$http_authorization"';
    access_log __WORKDIR__/backend-access.log proof;
    client_body_temp_path __WORKDIR__/nginx-temp/back-client;
    proxy_temp_path __WORKDIR__/nginx-temp/back-proxy;
    fastcgi_temp_path __WORKDIR__/nginx-temp/back-fastcgi;
    uwsgi_temp_path __WORKDIR__/nginx-temp/back-uwsgi;
    scgi_temp_path __WORKDIR__/nginx-temp/back-scgi;

    server {
        listen 127.0.0.1:__BACKEND_PORT__ ssl;
        ssl_certificate     __WORKDIR__/backend-cert.pem;
        ssl_certificate_key __WORKDIR__/backend-key.pem;
        ssl_protocols       TLSv1.2 TLSv1.3;

        location / {
            proxy_pass http://127.0.0.1:__APP_PORT__/;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_pass_request_headers on;
        }
    }
}
'''
    (out / "backend.conf").write_text(render(backend))
    print(f"built harness in {out} from {repo}")


if __name__ == "__main__":
    main()
