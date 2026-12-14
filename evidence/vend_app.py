"""Local proof registry vend service (v0.2).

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

WORKDIR = "/tmp/mcp-gateway-registry-proof"
sys.path.insert(0, WORKDIR)
sys.path.insert(0, "/home/teycir/Repos/mcp-gateway-registry")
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
        {"name": name, "value": value, "overridable": False}
        for name, value in header_pairs
    ])
    return {
        "path": "/skills/" + slug,
        "is_proxied": True,
        "is_enabled": True,
        "proxy_target_url": "https://127.0.0.1:18082/v1?fixed=operator",
        "custom_headers_encrypted": fields["custom_headers_encrypted"],
        "custom_header_names": fields["custom_header_names"],
        "custom_header_overridable_names": fields["custom_header_overridable_names"],
        "custom_headers_updated_at": fields["custom_headers_updated_at"],
    }


ENTITY_DOCS = {
    "/skills/proxy-demo": _entity_doc("proxy-demo", [
        ("X-API-Key", "OPERATOR-API-KEY-7f3d-synthetic"),
    ]),
    "/skills/proxy-demo-ro": _entity_doc("proxy-demo-ro", [
        ("X-API-Key", "READONLY-API-KEY-7f3d-synthetic"),
    ]),
    "/skills/proxy-demo-open": _entity_doc("proxy-demo-open", []),
}


class _InMemoryRepo:
    """Stands in for SkillRepositoryBase (DocumentDB)."""
    async def get(self, path):
        return ENTITY_DOCS.get(path)


def _proxyable_repo_for(entity_type: str):
    """Substitute for the real factory (Mongo-backed); returns the fixture."""
    return _InMemoryRepo()


VEND_SRC = 'class GenericUpstreamHeadersRequest(BaseModel):\n    """Body for POST /internal/generic-upstream-headers.\n\n    entity_type + registered_path identify the proxied entity whose stored\n    upstream headers are vended. Identity and the pinned upstream are NOT trusted\n    from the body -- they are re-derived from the forwarded generic-proxy token.\n    """\n    entity_type: str\n    registered_path: str\n\nclass GenericUpstreamHeadersResponse(BaseModel):\n    """Decrypted upstream auth headers for the generic hop to inject on egress.\n\n    ``headers`` is empty only when the live, exactly matched entity has no stored\n    operator defaults (for example, it has only valid caller-overridable slots\n    on HTTPS, or has no credential-header configuration at all).\n    Missing/inactive/targetless entities and credential failures are errors,\n    never empty successful responses.\n\n    ``overridable_names`` is the caller passthrough allowlist (the entity\'s\n    ``custom_header_overridable_names``): on egress the hop forwards a\n    caller-supplied header ONLY if its name is in this set, and lets the caller\'s\n    value win over an operator default of the same name. Names only, no secret --\n    they gate which caller headers survive; they never carry a value.\n    """\n    headers: dict[str, str] = Field(default_factory=dict)\n    overridable_names: list[str] = Field(default_factory=list)\n\nasync def vend_generic_upstream_headers(body: GenericUpstreamHeadersRequest, _caller: Annotated[str, Depends(validate_internal_auth)], x_internal_token: Annotated[str | None, Header(alias=\'X-Internal-Token-Generic\')]=None) -> GenericUpstreamHeadersResponse:\n    """Vend an entity\'s decrypted static upstream headers for the generic hop.\n\n    Security model (mirrors POST /internal/egress-token):\n    - validate_internal_auth gates the caller (auth_server presents a fresh\n      internal service token) -- bound to the internal network.\n    - The forwarded X-Internal-Token-Generic is RE-VERIFIED here; the entity\n      identity (entity_type/server) and the pinned upstream come from the\n      verified claims, never from the request body.\n    - The token\'s upstream_url is cross-checked against the entity\'s registered\n      effective target, so a forged X-Resolved-Generic-Upstream (minted via a\n      direct /validate call) cannot cause headers to be vended for an\n      attacker-controlled host.\n    - The plaintext header VALUES leave the registry ONLY over this internal,\n      service-token-gated hop; they are never rendered into nginx or logged.\n\n    Missing, inactive, targetless, mismatched, or undecryptable entities fail\n    closed with a non-2xx response. An empty 200 is reserved for a live entity\n    that genuinely has no configured upstream credential headers.\n    """\n    if not x_internal_token:\n        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail=\'missing X-Internal-Token-Generic\')\n    claims = verify_generic_proxy_token(x_internal_token)\n    entity_type = claims.get(\'entity_type\') or \'\'\n    registered_path = claims.get(\'server\') or \'\'\n    token_upstream = claims.get(\'upstream_url\') or \'\'\n    if body.entity_type != entity_type or body.registered_path != registered_path:\n        logger.warning(\'generic upstream-headers: body/token mismatch (body=%s/%s token=%s/%s); refusing\', body.entity_type, body.registered_path, entity_type, registered_path)\n        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=\'entity mismatch\')\n    path = registered_path if registered_path.startswith(\'/\') else \'/\' + registered_path\n    repo = _proxyable_repo_for(entity_type)\n    entity = await repo.get(path)\n    if entity is None:\n        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=\'proxied entity not found\')\n    doc = entity.model_dump() if hasattr(entity, \'model_dump\') else dict(entity)\n    effective_target = resolve_proxy_target(entity_type, doc)\n    if not effective_target:\n        raise HTTPException(status.HTTP_409_CONFLICT, detail=\'proxied entity is inactive or has no target\')\n    try:\n        token_target = normalize_url_identity(token_upstream)\n        registered_target = normalize_url_identity(effective_target)\n    except Exception as exc:\n        logger.warning(\'generic upstream-headers REFUSED: invalid target identity for %s/%s: %s\', entity_type, registered_path, type(exc).__name__)\n        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=\'upstream not registered for this entity\') from exc\n    if token_target != registered_target:\n        logger.warning(\'generic upstream-headers REFUSED: token target %r does not exactly match registered target %r for %s/%s\', redact_url(token_upstream), redact_url(effective_target), entity_type, registered_path)\n        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=\'upstream not registered for this entity\')\n    from registry.constants import CALLER_OVERRIDABLE_RESERVED_HEADER_NAMES, RESERVED_CUSTOM_HEADER_NAMES\n\n    def _allowed_upstream_name(name: str) -> bool:\n        lower = name.lower()\n        return lower not in RESERVED_CUSTOM_HEADER_NAMES or lower in CALLER_OVERRIDABLE_RESERVED_HEADER_NAMES\n    raw_registered = doc.get(\'custom_header_names\') or []\n    raw_overridable = doc.get(\'custom_header_overridable_names\') or []\n    raw_encrypted = doc.get(\'custom_headers_encrypted\') or []\n    if not isinstance(raw_registered, list) or not isinstance(raw_overridable, list):\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credential metadata is invalid\')\n    try:\n        registered_names = [validate_custom_header_name(name) for name in raw_registered]\n        overridable_names = [validate_custom_header_name(name) for name in raw_overridable]\n    except ValueError as exc:\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credential metadata is invalid\') from exc\n    registered_names = [name for name in registered_names if _allowed_upstream_name(name)]\n    overridable_names = [name for name in overridable_names if _allowed_upstream_name(name)]\n    registered_lower = [name.lower() for name in registered_names]\n    overridable_lower_list = [name.lower() for name in overridable_names]\n    if len(set(registered_lower)) != len(registered_lower) or len(set(overridable_lower_list)) != len(overridable_lower_list) or (not set(overridable_lower_list).issubset(registered_lower)):\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credential metadata is invalid\')\n    has_credential_headers = bool(raw_encrypted or registered_names or overridable_names)\n    if has_credential_headers and urlparse(registered_target).scheme != \'https\':\n        logger.warning(\'generic upstream-headers REFUSED: credential headers configured for non-HTTPS target on %s/%s\', entity_type, registered_path)\n        raise HTTPException(status.HTTP_403_FORBIDDEN, detail=\'upstream credential headers require an HTTPS target\')\n    try:\n        decrypted = decrypt_custom_headers(raw_encrypted, strict=True)\n    except ValueError as exc:\n        logger.error(\'generic upstream-headers REFUSED: stored credential decryption failed for %s/%s: %s\', entity_type, registered_path, exc)\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credentials are unavailable\') from exc\n    allowed_decrypted = [header for header in decrypted if _allowed_upstream_name(header[\'name\'])]\n    decrypted_lower_list = [header[\'name\'].lower() for header in allowed_decrypted]\n    if len(set(decrypted_lower_list)) != len(decrypted_lower_list):\n        logger.error(\'generic upstream-headers REFUSED: duplicate stored credential names for %s/%s\', entity_type, registered_path)\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credential metadata is invalid\')\n    headers = {header[\'name\']: header[\'value\'] for header in allowed_decrypted}\n    unexpected_headers = sorted((name for name in headers if name.lower() not in set(registered_lower)))\n    if unexpected_headers:\n        logger.error(\'generic upstream-headers REFUSED: inconsistent stored credential names for %s/%s\', entity_type, registered_path)\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credential metadata is invalid\')\n    overridable_lower = {name.lower() for name in overridable_names}\n    expected_fixed = {name.lower(): name for name in registered_names if name.lower() not in overridable_lower}\n    decrypted_lower = {name.lower() for name in headers}\n    missing_fixed = [name for lower, name in expected_fixed.items() if lower not in decrypted_lower]\n    if missing_fixed:\n        logger.error(\'generic upstream-headers REFUSED: missing stored fixed header values for %s/%s: %s\', entity_type, registered_path, sorted(missing_fixed))\n        raise HTTPException(status.HTTP_500_INTERNAL_SERVER_ERROR, detail=\'stored upstream credentials are incomplete\')\n    logger.info(\'generic upstream-headers vended for %s/%s: defaults=%s overridable=%s\', entity_type, registered_path, sorted(headers.keys()), sorted(overridable_names))\n    return GenericUpstreamHeadersResponse(headers=headers, overridable_names=overridable_names)'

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
    uvicorn.run(app, host="127.0.0.1", port=18083, log_level="warning")
