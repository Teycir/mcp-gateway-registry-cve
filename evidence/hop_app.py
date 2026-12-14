"""Local proof hop app (v0.2). All security logic is extracted verbatim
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

WORKDIR = "/tmp/mcp-gateway-registry-proof"
sys.path.insert(0, WORKDIR)
sys.path.insert(0, "/home/teycir/Repos/mcp-gateway-registry")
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
    egress_registry_internal_url="http://127.0.0.1:18083",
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

# --- extracted from auth_server/server.py ---
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset({'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailers', 'transfer-encoding', 'upgrade', 'host', 'content-length'})

async def _read_bounded(response: httpx.Response, max_bytes: int, *, partial_on_truncation: bool=False) -> bytes:
    """Read upstream body in chunks, enforcing an upper size bound.

    Args:
        response: Streaming upstream response to read.
        max_bytes: Refuse the body once it exceeds this many bytes.
        partial_on_truncation: When True, an upstream that closes a chunked
            stream without its terminating chunk raises
            `_UpstreamStreamTruncated` carrying what arrived. When False the
            httpx error propagates untouched, which is what callers that
            cannot use a partial body want.

    Raises:
        HTTPException: 413 if total bytes exceed max_bytes.
        _UpstreamStreamTruncated: only when partial_on_truncation is True.
    """
    size = 0
    chunks: list[bytes] = []
    try:
        async for chunk in response.aiter_bytes():
            size += len(chunk)
            if size > max_bytes:
                raise HTTPException(status_code=413, detail=f'Upstream response exceeded {max_bytes} bytes; refusing to buffer.')
            chunks.append(chunk)
    except httpx.RemoteProtocolError as exc:
        if not partial_on_truncation:
            raise
        raise _UpstreamStreamTruncated(b''.join(chunks)) from exc
    return b''.join(chunks)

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
_EGRESS_VEND_TIMEOUT_HEADROOM_SECONDS = 5.0
_EGRESS_VEND_TIMEOUT_FALLBACK_SECONDS = 12.5

def _egress_vend_timeout_seconds() -> float:
    """HTTP timeout for the registry egress-token vend call, sized to outlast the
    registry's transient Vault-retry budget (+ headroom). See the module note on
    ``_EGRESS_VEND_TIMEOUT_HEADROOM_SECONDS``."""
    try:
        from registry.secrets.openbao.store import transient_retry_budget_seconds
        return transient_retry_budget_seconds() + _EGRESS_VEND_TIMEOUT_HEADROOM_SECONDS
    except Exception as exc:
        logger.warning('vend timeout: could not read transient_retry_budget_seconds (%s); falling back to %.1fs -- verify the registry retry-budget coupling was not decoupled by a refactor', type(exc).__name__, _EGRESS_VEND_TIMEOUT_FALLBACK_SECONDS)
        return _EGRESS_VEND_TIMEOUT_FALLBACK_SECONDS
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

async def _vend_generic_upstream_headers(generic_token: str, entity_type: str, registered_path: str) -> tuple[dict[str, str], list[str]] | None:
    """Fetch a proxied entity's decrypted upstream headers + caller allowlist.

    Forwards the verified X-Internal-Token-Generic; the registry re-verifies it,
    re-derives entity_type/server/upstream from the signed claims, runs the
    upstream cross-check, decrypts the entity's custom headers, and returns them.

    Returns ``(defaults, overridable_names)`` -- the operator-injected header
    values (possibly empty) and the caller passthrough allowlist (possibly empty)
    -- or None on a transport/registry error. The caller FAILS CLOSED on None: it
    must not forward the request unauthenticated when the entity was flagged as
    having upstream auth but the vend failed.
    """
    from registry.auth.internal import generate_internal_token
    base = settings.egress_registry_internal_url.rstrip('/')
    try:
        service_token = generate_internal_token(subject='auth-server', purpose='generic-upstream-headers-vend')
    except ValueError as exc:
        logger.error('generic upstream-headers vend: cannot mint internal service token (%s)', type(exc).__name__)
        return None
    try:
        try:
            from observability.meters import record_egress_conn_reset
        except ImportError:
            from auth_server.observability.meters import record_egress_conn_reset
        from registry.utils.url_guard import post_with_reconnect, shared_plain_async_client
        client = shared_plain_async_client()
        resp = await post_with_reconnect(client, f'{base}/_egress_internal/generic-upstream-headers', json={'entity_type': entity_type, 'registered_path': registered_path}, headers={'Authorization': f'Bearer {service_token}', 'X-Internal-Token-Generic': generic_token, 'Content-Type': 'application/json'}, timeout=_egress_vend_timeout_seconds(), on_reset=lambda: record_egress_conn_reset('generic-headers-vend'))
    except httpx.HTTPError as exc:
        logger.error('generic upstream-headers vend: registry unreachable (%s)', type(exc).__name__)
        return None
    if resp.status_code != 200:
        logger.warning(f'generic upstream-headers vend: registry returned {resp.status_code}')
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    headers = data.get('headers')
    if not isinstance(headers, dict):
        return None
    defaults = {str(k): str(v) for k, v in headers.items() if isinstance(k, str)}
    raw_overridable = data.get('overridable_names')
    overridable = [str(n) for n in raw_overridable if isinstance(n, str)] if isinstance(raw_overridable, list) else []
    return (defaults, overridable)
_GENERIC_PROXY_METHODS: list[str] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']
_FORWARDED_GENERIC_RESPONSE_HEADERS: frozenset[str] = frozenset({'location', 'content-type', 'content-length', 'content-encoding', 'content-language', 'content-disposition', 'content-range', 'accept-ranges', 'cache-control', 'etag', 'last-modified', 'vary', 'age', 'expires', 'www-authenticate', 'retry-after', 'mcp-session-id', 'x-mcp-session-id'})
_GATEWAY_SET_SECURITY_HEADERS: dict[str, str] = {'Content-Security-Policy': "default-src 'none'; sandbox; frame-ancestors 'none'", 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY'}
_generic_proxy_semaphore: asyncio.Semaphore | None = None
_generic_proxy_stream_semaphore: asyncio.Semaphore | None = None

def _get_generic_proxy_semaphore() -> asyncio.Semaphore:
    """Return the process-wide unary generic-hop semaphore (lazy init)."""
    global _generic_proxy_semaphore
    if _generic_proxy_semaphore is None:
        cap = getattr(settings, 'gateway_generic_max_concurrency', 32)
        _generic_proxy_semaphore = asyncio.Semaphore(max(1, int(cap)))
    return _generic_proxy_semaphore

def _read_generic_acquire_timeout_seconds() -> float:
    """Bound how long a request may wait for either generic concurrency pool."""
    try:
        return max(float(getattr(settings, 'gateway_generic_acquire_timeout_seconds', 5.0)), 0.1)
    except (TypeError, ValueError):
        return 5.0

async def _acquire_generic_proxy_slot(semaphore: asyncio.Semaphore, *, pool: str='buffered') -> None:
    """Acquire a generic concurrency slot within the configured queue bound."""
    try:
        await asyncio.wait_for(semaphore.acquire(), timeout=_read_generic_acquire_timeout_seconds())
    except TimeoutError as exc:
        record_generic_proxy_slot_rejected(pool)
        raise HTTPException(status_code=503, detail='Generic proxy is at capacity', headers={'Retry-After': '1'}) from exc

def _read_generic_max_body_bytes() -> int:
    """Response-buffer cap for the generic hop (generic_proxy_max_body_bytes)."""
    minimum = 1024
    try:
        value = getattr(settings, 'generic_proxy_max_body_bytes', None)
        if value is not None:
            return max(int(value), minimum)
    except (TypeError, ValueError):
        pass
    return 10 * 1024 * 1024

def _generic_tls_verify() -> bool | str:
    """Resolve the generic hop's httpx verify= from gateway_generic_tls_verify.

    Returns True (verify against system store), False (disabled — logged loud at
    startup), or a filesystem path to a custom CA bundle.
    """
    raw = str(getattr(settings, 'gateway_generic_tls_verify', 'true')).strip()
    if raw.lower() == 'true':
        return True
    if raw.lower() == 'false':
        return False
    return raw

def _select_forwarded_generic_response_headers(upstream_headers: Mapping[str, str], *, preserve_body_framing: bool=False) -> dict[str, str]:
    """Select safe response headers with framing matched to body handling.

    Buffered responses use ``aiter_bytes`` (decoded), so stale upstream length,
    encoding, and range metadata is dropped and Starlette recomputes framing.
    Streaming responses use raw bytes and may explicitly preserve that metadata.
    """
    decoded_body_framing = {'content-length', 'content-encoding', 'content-range'}
    selected: dict[str, str] = {}
    for key, value in upstream_headers.items():
        lower = key.lower()
        if lower in decoded_body_framing and (not preserve_body_framing):
            continue
        if lower in _FORWARDED_GENERIC_RESPONSE_HEADERS:
            selected[key] = value
    return selected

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
_ISSUER: str = 'mcp-auth-server'
MCP_PROXY_AUDIENCE: str = 'mcp-proxy'
MCP_PROXY_TOKEN_USE: str = 'mcp-proxy'
MCP_REGISTRY_UI_AUDIENCE: str = 'mcp-registry-ui'
MCP_REGISTRY_UI_TOKEN_USE: str = 'mcp-registry-ui'
INTERNAL_TOKEN_MAX_BYTES: int = 40 * 1024
VALIDATE_RESPONSE_HEADER_BUDGET: int = 60 * 1024
GENERIC_PROXY_AUDIENCE: str = 'generic-proxy'
GENERIC_PROXY_TOKEN_USE: str = 'generic-proxy'
_MIN_TTL_SECONDS: int = 5

def _ttl_seconds() -> int:
    raw = os.environ.get('INTERNAL_TOKEN_TTL_SECONDS', '30')
    try:
        candidate = int(raw)
    except ValueError:
        logger.warning(f'Invalid INTERNAL_TOKEN_TTL_SECONDS={raw!r}; using default 30')
        return 30
    if candidate < _MIN_TTL_SECONDS:
        logger.warning(f'INTERNAL_TOKEN_TTL_SECONDS={candidate} below floor; clamping to {_MIN_TTL_SECONDS}')
        return _MIN_TTL_SECONDS
    return candidate

def _generic_ttl_seconds() -> int:
    """TTL for the generic-proxy token (GENERIC_PROXY_TOKEN_TTL_SECONDS).

    Falls back to the shared INTERNAL_TOKEN_TTL_SECONDS when unset, so a single
    knob covers both hops unless an operator tunes the generic hop separately.
    Clamped to the same floor as the mcp-proxy TTL.
    """
    raw = os.environ.get('GENERIC_PROXY_TOKEN_TTL_SECONDS')
    if raw is None:
        return _ttl_seconds()
    try:
        candidate = int(raw)
    except ValueError:
        logger.warning(f'Invalid GENERIC_PROXY_TOKEN_TTL_SECONDS={raw!r}; using default 30')
        return 30
    if candidate < _MIN_TTL_SECONDS:
        logger.warning(f'GENERIC_PROXY_TOKEN_TTL_SECONDS={candidate} below floor; clamping to {_MIN_TTL_SECONDS}')
        return _MIN_TTL_SECONDS
    return candidate

def _leeway_seconds() -> int:
    raw = os.environ.get('INTERNAL_TOKEN_LEEWAY_SECONDS', '5')
    try:
        return max(0, int(raw))
    except ValueError:
        logger.warning(f'Invalid INTERNAL_TOKEN_LEEWAY_SECONDS={raw!r}; using default 5')
        return 5

class InternalTokenTooLargeError(RuntimeError):
    """A minted internal token is too large to carry through nginx's /validate buffer.

    Distinct from the ``ValueError`` an empty subject raises: that one means "no
    token for this caller" and /validate still answers 200, while this one is a
    server-side configuration limit that /validate reports as a 500 so it is not
    mistaken for a credential failure.
    """

def _get_secret_key() -> str:
    secret_key = os.environ.get('SECRET_KEY')
    if not secret_key:
        raise ValueError('SECRET_KEY environment variable not set')
    return secret_key

def _mint_internal_token(audience: str, subject: str, scopes: list[str], extra_claims: dict | None=None, ttl_seconds: int | None=None) -> str:
    """Mint a short-lived HS256 internal JWT signed with SECRET_KEY.

    Args:
        audience: The intended verifier (e.g. "mcp-proxy").
        subject: The validated caller identity (becomes ``sub``).
        scopes: The validated entitlements (becomes ``scopes``, a JSON array).
        extra_claims: Audience-specific claims (e.g. ``server``/``upstream_url``).
        ttl_seconds: Explicit TTL; defaults to ``_ttl_seconds()`` (the shared
            INTERNAL_TOKEN_TTL_SECONDS). The generic hop passes its own knob.

    Returns:
        Encoded JWT string.

    Raises:
        ValueError: If ``SECRET_KEY`` is unset or ``subject`` is empty.
        InternalTokenTooLargeError: If the encoded token exceeds
            ``INTERNAL_TOKEN_MAX_BYTES``. An oversized token would overflow nginx's
            /validate header buffer, so refusing here fails closed with a clear log
            line instead of an opaque nginx 500.
    """
    if not subject:
        raise ValueError('Cannot mint internal token with empty subject')
    secret_key = _get_secret_key()
    now = int(time.time())
    base_claims: dict = {'iss': _ISSUER, 'aud': audience, 'sub': subject, 'scopes': list(scopes or []), 'iat': now, 'exp': now + (ttl_seconds if ttl_seconds is not None else _ttl_seconds())}
    claims: dict = {**(extra_claims or {}), **base_claims}
    token = pyjwt.encode(claims, secret_key, algorithm='HS256')
    if len(token) > INTERNAL_TOKEN_MAX_BYTES:
        groups = claims.get('groups')
        raise InternalTokenTooLargeError(f"{audience} token is {len(token)} bytes ({len(claims['scopes'])} scopes, {(len(groups) if isinstance(groups, list) else 0)} groups), over the {INTERNAL_TOKEN_MAX_BYTES}-byte limit; reduce this identity's groups or scopes (map fewer IdP groups, or trim the REGISTRY_API_KEYS entry)")
    return token

def _decode_internal_token(token: str, audience: str) -> dict:
    """Decode and validate an internal JWT. Raises ``pyjwt`` errors on failure."""
    secret_key = _get_secret_key()
    return pyjwt.decode(token, secret_key, algorithms=['HS256'], issuer=_ISSUER, audience=audience, leeway=_leeway_seconds(), options={'verify_signature': True, 'verify_exp': True, 'verify_iat': True, 'verify_iss': True, 'verify_aud': True})

def mint_generic_proxy_token(subject: str, scopes: list[str], entity_type: str, registered_path: str, upstream_url: str, http_method: str, streaming: bool=False, has_upstream_auth: bool=False) -> str:
    """Mint the per-request /proxy/{entity_type}/{path} token in /validate's 200 path.

    Binds BOTH the entity_type AND the FULL registered path as two distinct
    claims (unlike mcp-proxy, which binds only the first path segment): registered
    paths are multi-segment (e.g. ``skills/proxy-demo``), so binding only the
    first segment would let a token for one skill be replayed against a sibling.
    The verifier checks entity_type exactly and requires the route's entity path
    to equal the bound path or be a sub-path UNDER it (no sibling escape).

    ``upstream_url`` is the resolved backend the generic hop forwards to,
    cryptographically pinned so the handler ignores forgeable headers.

    ``http_method`` binds the exact normalized ingress verb so a token minted for
    a safe method cannot be replayed with a state-changing method.

    ``streaming`` binds the entity's proxy_streaming opt-in into the token so the
    hop streams only on the signed claim, never on a forgeable inbound header;
    runtime concurrency, duration, and byte limits bound the stream.

    ``has_upstream_auth`` binds whether the entity has registered upstream auth
    headers, so the hop vends + injects them (from the registry's internal
    endpoint) only on the signed claim.

    Raises:
        ValueError: The subject is empty or ``SECRET_KEY`` is unset.
        InternalTokenTooLargeError: The minted token exceeds
            ``INTERNAL_TOKEN_MAX_BYTES`` (see ``_mint_internal_token``).
    """
    method = http_method.strip().upper()
    if not method:
        raise ValueError('http_method is required for a generic proxy token')
    return _mint_internal_token(audience=GENERIC_PROXY_AUDIENCE, subject=subject, scopes=scopes, extra_claims={'entity_type': entity_type, 'server': registered_path, 'upstream_url': upstream_url, 'method': method, 'streaming': bool(streaming), 'has_upstream_auth': bool(has_upstream_auth), 'token_use': GENERIC_PROXY_TOKEN_USE}, ttl_seconds=_generic_ttl_seconds())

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
        fh.write(json.dumps(rec) + "\n")

    return Response(content=body_bytes, status_code=status_code,
                    media_type=content_type, headers=response_headers)

@app.get("/proof/last")
async def proof_last():
    return LAST

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=18081, log_level="warning")
