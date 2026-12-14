"""Shared lab boot: substitute infrastructure that needs MongoDB.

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
