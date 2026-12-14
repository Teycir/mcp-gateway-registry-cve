#!/usr/bin/env python3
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
