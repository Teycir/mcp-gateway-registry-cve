"""Local proof hop app. Guard helpers are extracted from the target repo."""
import json
import logging
from typing import Mapping
import httpx, jwt as pyjwt, urllib.parse, re
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from starlette import status

WORKDIR = "/tmp/mcp-gateway-registry-proof"
logger = logging.getLogger("proof-hop")
logging.basicConfig(filename=WORKDIR + "/hop.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")

CLAIMS = {
    "entity_type": "skill",
    "server": "skills/proxy-demo",
    "upstream_url": "http://127.0.0.1:18082/v1?fixed=operator",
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

# --- extracted from auth_server/server.py ---
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade', 'host', 'content-length'})

def _bearer_value(header: str | None) -> str:
    """Return a header's bearer token value (scheme + whitespace stripped).

    Module-level twin of the nested helper in the /validate handler, reused by the
    generic hop's equal-token guard so a duplicate that differs only by the
    ``Bearer `` prefix or surrounding whitespace is still caught.
    """
    if not header:
        return ''
    value = header.strip()
    if value.lower().startswith('bearer '):
        value = value[len('bearer '):].strip()
    return value

def _get_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    """Return an HTTP header value regardless of the caller's casing."""
    lower = name.lower()
    return next((value for key, value in headers.items() if key.lower() == lower), None)

def _pop_header_ci(headers: dict[str, str], name: str) -> None:
    """Remove every entry of ``headers`` whose name case-insensitively equals ``name``.

    HTTP header names are case-insensitive (RFC 9110 5.1), but a plain dict is not:
    a caller-sent ``x-api-key`` and an operator-injected ``X-Api-Key`` would both
    survive an ``update()`` and BOTH be sent upstream. Callers use this to drop any
    caller-cased copy before injecting the operator's value, so the operator's
    header is the only one on the wire.
    """
    lower = name.lower()
    for key in [k for k in headers if k.lower() == lower]:
        del headers[key]

def _merge_generic_upstream_headers(forward_headers: dict[str, str], incoming: dict[str, str], vended_defaults: dict[str, str], overridable_names: list[str]) -> None:
    """Merge operator defaults and explicitly allowed caller headers.

    ``forward_headers`` contains only the safe generic protocol baseline. Fixed
    operator headers are authoritative. For every safe name explicitly vended as
    overridable, a caller value is re-admitted and wins over an operator default.
    The local name check is a backstop against malformed stored registrations.
    """
    caller_ci = {key.lower(): value for key, value in incoming.items()}
    safe_overridable: dict[str, str] = {}
    for name in overridable_names:
        lower = name.lower()
        if not _is_safe_generic_registered_header(lower):
            continue
        safe_overridable.setdefault(lower, name)
        caller_value = caller_ci.get(lower)
        if caller_value is not None:
            _pop_header_ci(forward_headers, name)
            forward_headers[name] = caller_value
    overridable_lower = set(safe_overridable)
    caller_names_lower = set(caller_ci)
    for name, value in vended_defaults.items():
        lower = name.lower()
        if not _is_safe_generic_registered_header(lower):
            continue
        if lower in overridable_lower and lower in caller_names_lower:
            continue
        _pop_header_ci(forward_headers, name)
        forward_headers[name] = value

def _assert_generic_authorization_not_gateway_cred(forward_headers: dict[str, str], ingress_gateway_credential: str | None) -> None:
    """Reject (401) if the outbound Authorization equals the gateway credential.

    A2A parity (see the /validate equal-token guard): a caller must not be able to
    make the gateway forward its OWN gateway bearer (presented as X-Authorization)
    to a registrant-controlled backend via an overridable Authorization slot, where
    it could be replayed against the gateway. Compares bearer VALUES so a duplicate
    differing only by scheme/whitespace is caught. Fail closed.
    """
    if not ingress_gateway_credential:
        return
    outbound = _get_header_ci(forward_headers, 'Authorization')
    if outbound and _bearer_value(outbound) == _bearer_value(ingress_gateway_credential):
        logger.warning('generic_proxy: outbound Authorization duplicates the gateway credential; refusing so the gateway credential cannot leak to the backend.')
        raise HTTPException(status_code=401, detail='Authorization must not duplicate the gateway credential')
_GENERIC_INTERNAL_STRIP_HEADERS: frozenset[str] = frozenset({'authorization', 'x-authorization', 'proxy-authorization', 'cookie', 'x-user', 'x-username', 'x-scopes', 'x-auth-method', 'x-groups', 'x-client-id', 'x-user-pool-id', 'x-region', 'x-original-url', 'x-original-method', 'x-server-name', 'x-tool-name', 'x-entity-path', 'x-internal-token', 'x-internal-token-generic', 'x-internal-token-registry', 'x-generic-proxy-kind', 'x-generic-streaming', 'x-generic-has-upstream-auth', 'x-resolved-upstream', 'x-resolved-generic-upstream', 'x-upstream-url', 'x-body', 'x-body-uninspectable'})
_FORWARDED_GENERIC_REQUEST_HEADERS: frozenset[str] = frozenset({'accept', 'accept-language', 'content-language', 'content-type', 'if-match', 'if-modified-since', 'if-none-match', 'if-unmodified-since', 'range'})

def _is_safe_generic_registered_header(lower_name: str) -> bool:
    """Return whether a vended registered header may cross the generic hop."""
    if lower_name == 'authorization':
        return True
    return lower_name not in _GENERIC_INTERNAL_STRIP_HEADERS and lower_name not in _HOP_BY_HOP_HEADERS

def _select_forwarded_generic_request_headers(incoming: Mapping[str, str]) -> dict[str, str]:
    """Select only the safe generic caller protocol baseline."""
    return {key: value for key, value in incoming.items() if key.lower() in _FORWARDED_GENERIC_REQUEST_HEADERS}

def _effective_ingress_gateway_credential(incoming: Mapping[str, str]) -> str | None:
    """Mirror /validate precedence for the credential that authenticated ingress."""
    return _get_header_ci(incoming, 'X-Authorization') or _get_header_ci(incoming, 'Authorization')

def _strip_generic_internal_headers(headers: dict[str, str]) -> dict[str, str]:
    """Drop every gateway-internal header (case-insensitively) from ``headers``.

    Returns a new dict; used by the generic hop as the egress backstop so the
    caller's identity and the gateway's signed internal tokens never reach a
    registrant-controlled backend, independent of the registration denylist.
    """
    return {k: v for k, v in headers.items() if k.lower() not in _GENERIC_INTERNAL_STRIP_HEADERS}

def _assert_outbound_host_pinned(outbound_url: str, pinned_upstream: str) -> None:
    """Assert the constructed outbound URL stays on the pinned upstream.

    Rejecting a literal '..' in the sub-path is NOT sufficient: httpx/urljoin can
    still resolve dot segments or other tricks after the string join. After
    building the outbound URL, its scheme/host/port MUST equal the pinned base's —
    this enforces that the sub-path append did not escape the cryptographically
    pinned host (SSRF confinement). Raises 400 on mismatch.
    """
    out = urlparse(outbound_url)
    base = urlparse(pinned_upstream)
    if (out.scheme, out.hostname, out.port) != (base.scheme, base.hostname, base.port):
        logger.warning('generic_proxy: outbound host escaped pin (outbound=%s://%s:%s base=%s://%s:%s)', out.scheme, out.hostname, out.port, base.scheme, base.hostname, base.port)
        raise HTTPException(status_code=400, detail='Proxy target host mismatch')

def _build_generic_outbound_url(upstream_url: str, entity_path: str, bound_registered_path: str, caller_query_items: list[tuple[str, str]] | None=None) -> str:
    """Build the final confined outbound URL, including caller query items.

    The route subpath is appended only to the registered URL's path. The
    registered query string is retained byte-for-byte and its keys are fixed:
    caller items with the same key are ignored. Non-conflicting caller items are
    appended in their original order, including duplicate and blank values.

    Confinement (SSRF): the sub-path is the route's entity_path with the bound
    registered prefix removed. Reject any sub-path segment that is '..' or that
    contains a scheme ('://') or userinfo ('@') before appending, then assert
    post-build host equality at the call site. The pinned host is never replaced.
    """
    norm_route = entity_path.strip('/')
    norm_bound = bound_registered_path.strip('/')
    if norm_route == norm_bound:
        sub = ''
    elif norm_bound and norm_route.startswith(norm_bound + '/'):
        sub = norm_route[len(norm_bound) + 1:]
    else:
        raise HTTPException(status_code=400, detail='Entity path outside bound prefix')
    if sub and ('..' in sub.split('/') or '://' in sub or '@' in sub):
        logger.warning('generic_proxy: illegal sub-path %r', sub)
        raise HTTPException(status_code=400, detail='Illegal sub-path')
    parsed = urllib.parse.urlsplit(upstream_url)
    outbound_path = parsed.path
    if sub:
        outbound_path = outbound_path.rstrip('/') + '/' + sub
    registered_keys = {urllib.parse.unquote_plus(component.partition('=')[0]).casefold() for component in re.split('[&;]', parsed.query) if component}
    caller_items = [(key, value) for key, value in caller_query_items or [] if key.casefold() not in registered_keys]
    caller_query = urllib.parse.urlencode(caller_items)
    outbound_query = parsed.query
    if caller_query:
        outbound_query = f'{outbound_query}&{caller_query}' if outbound_query else caller_query
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, outbound_path, outbound_query, parsed.fragment))
# --- extracted from auth_server/internal_request_token.py ---
def _norm_path(value: str) -> str:
    """Normalize a route/claim path for comparison: strip leading/trailing '/'."""
    return (value or '').strip('/')

async def verify_generic_proxy_token(request: Request) -> None:
    """FastAPI dependency on the generic_proxy handler (/proxy/{entity_type}/{path}).

    Fail-closed, mirroring verify_mcp_proxy_token, EXCEPT the traversal guard
    binds the entity_type AND the FULL registered path (both claims set by
    mint_generic_proxy_token), read from the two route params ``entity_type`` and
    ``entity_path``. Rejects (401) unless:
      - a valid, unexpired, GENERIC_PROXY_AUDIENCE / GENERIC_PROXY_TOKEN_USE token;
      - an upstream binding is present;
      - claims["method"] exactly matches the normalized request method;
      - claims["entity_type"] == route entity_type (blocks cross-type replay,
        e.g. a skill token used on an /a2a_agent/ route); AND
      - the route entity_path equals the bound registered path OR is a sub-path
        strictly UNDER it (``<registered>/...``) — a sub-resource of the bound
        entity is allowed, a sibling/escape is not; ``..`` segments are rejected.
    On success the claims are stashed on ``request.state.generic_proxy_claims``.

    SECURITY ASSUMPTIONS (enforced by nginx, not this function):
    - nginx MUST strip any client-supplied ``X-Internal-Token*`` header and set
      ``X-Internal-Token-Generic`` from the /validate-minted value only. The
      entire fail-closed model collapses if a client can inject this header.
    - the downstream generic handler MUST normalize the post-bound path remainder
      before appending it to the pinned ``upstream_url`` (this guard rejects ``..``
      segments, but path normalization on the upstream append is the handler's job).
    """
    try:
        _get_secret_key()
    except ValueError:
        logger.error('SECRET_KEY not set, cannot verify generic-proxy token')
        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail='Internal server configuration error')
    token = request.headers.get('X-Internal-Token-Generic')
    if not token:
        logger.warning('generic_proxy: missing X-Internal-Token-Generic (rejecting)')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Missing internal proxy token')
    try:
        claims = _decode_internal_token(token, audience=GENERIC_PROXY_AUDIENCE)
    except pyjwt.ExpiredSignatureError:
        logger.warning('generic_proxy: expired internal token')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Internal proxy token expired')
    except pyjwt.InvalidTokenError as exc:
        logger.warning(f'generic_proxy: invalid internal token: {exc}')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Invalid internal proxy token')
    if claims.get('token_use') != GENERIC_PROXY_TOKEN_USE:
        logger.warning('generic_proxy: wrong token_use in internal token')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Invalid internal proxy token')
    if not claims.get('upstream_url'):
        logger.warning('generic_proxy: internal token missing upstream binding')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Internal proxy token missing upstream')
    bound_method = str(claims.get('method') or '').upper()
    request_method = str(request.method or '').upper()
    if not bound_method or not request_method or bound_method != request_method:
        logger.warning('generic_proxy: method claim/request mismatch (claim=%r request=%r)', bound_method, request_method)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Method claim/request mismatch')
    route_entity_type = request.path_params.get('entity_type') or ''
    if claims.get('entity_type') != route_entity_type:
        logger.warning(f'generic_proxy: entity_type claim/path mismatch (claim={claims.get('entity_type')!r} path={route_entity_type!r})')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Entity-type claim/path mismatch')
    bound = _norm_path(claims.get('server', ''))
    route_path = _norm_path(request.path_params.get('entity_path') or '')
    if '..' in route_path.split('/'):
        logger.warning(f'generic_proxy: dot-dot segment in entity path {route_path!r}')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Illegal path segment')
    if not bound or not (route_path == bound or route_path.startswith(bound + '/')):
        logger.warning(f'generic_proxy: entity path/claim mismatch (claim={bound!r} path={route_path!r})')
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail='Entity path claim/path mismatch')
    request.state.generic_proxy_claims = claims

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
        fh.write(json.dumps(rec) + "\n")
    return Response(content=resp.content, status_code=resp.status_code,
                    media_type=resp.headers.get("content-type", "text/plain"))

@app.get("/proof/last")
async def proof_last():
    return LAST

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=18081, log_level="warning")
