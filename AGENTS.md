# AGENTS.md

Entry point for agents working with `mcp-gateway-registry-cve`. Machine-readable facts are in [`advisory.json`](advisory.json); this file says where things are and how to treat them. Facts come from this repository's own files and the local proof, current as of 2026-12-15.

## Summary

- **Title:** mcp-gateway-registry: generic proxy encoded path traversal reaches sibling paths with stored upstream credentials (MCPGW-GP-01)
- **Product:** agentic-community/mcp-gateway-registry (generic proxy) (https://github.com/agentic-community/mcp-gateway-registry)
- **Issue:** Generic-proxy path checks reject only literal `..` segments after ASGI decoding. Double-encoded dot segments (`%252e%252e`) become `%2e%2e` in `entity_path`, pass token and handler path checks, and leave the registered base path after backend normalization while the operator's stored upstream credential is attached.
- **Affected:** `agentic-community/mcp-gateway-registry` HEAD `426369ac0e3ac118181a105ae951700a4f590005` (`1.40.0-10-g426369ac`, 2026-12-14). Other versions sharing the generic-proxy guard code are not systematically verified. `gateway_generic_proxy_enabled` defaults to `false`.
- **Fix status:** No fix recorded; current HEAD still affected (code review + local end-to-end proof).
- **CVE:** none assigned or requested.
- **Disclosure:** No vendor notification sent. Target `SECURITY.md` asks for reports to `aws-security@amazon.com`; do not send without explicit user approval. Repository is public on GitHub at https://github.com/Teycir/mcp-gateway-registry-cve (made public 2026-12-15).
- **Status:** Confirmed locally 2026-12-15 (v0.3.2: real `vend_generic_upstream_headers` + stateful backend proving actual state mutation + credential-privilege ladder, reproduced on two backend implementations); local proof only; no remote deployment tested; GitHub repository created private 2026-12-14T23:05:51Z, made public 2026-12-15.

## Findings

| ID | Finding | Severity | CVSS 3.1 | Status |
|---|---|---|---|---|
| MCPGW-GP-01 | Generic-proxy encoded path traversal reaches sibling paths on the target host with stored upstream credentials | High (configuration-dependent; feature off by default) | 8.2 provisional `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N` | Confirmed locally; no vendor contact; no CVE |

- MCPGW-GP-01: conservative read-only alternative 7.1 with `I:L`. v0.3.2 proof exercised the REAL vend path (token re-verify, repository lookup, Fernet decrypt) with a fixed `X-API-Key` header: GET `/admin` returned synthetic records and a state sequence proved actual mutation (POST persisted `PWN-001`, DELETE removed it, verified by re-reads) — reproduced with `BACKEND_IMPL=nginx` and `BACKEND_IMPL=python`. `pocs/check_path_guards.py` is a unit-level regression check. Requires `gateway_generic_proxy_enabled=true`, an authorized caller for an entity with stored upstream headers on an HTTPS target and a path-scoped target URL, and a backend that normalizes decoded dot segments.
- OBS-01 (informational): `auth_server/server.py:11734` logs request-derived `entity_path` without escaping. Hardening note; not claimed as a verified finding.

## Where to look

Read in this order: `advisory.json`, `README.md`, `PRIORITY.md`, `cve-submission/advisory.md`.

| Path | Contents |
|---|---|
| `PRIORITY.md` | Authorship / first-disclosure record (no public timestamp or CVE yet) |
| `README.md` | Overview: timeline, findings table, proof summary, reproduce steps |
| `cve-submission/` | Draft advisory, report, manifest and PoC copies (not submitted) |
| `disclosure/` | Vendor/CNA contact log and empty sent/received/draft trees |
| `evidence/` | Captured transcripts, logs, generated harness and proof artifacts |
| `pocs/` | Portable local proof scripts (authorised lab use only) |
| `priority-anchors/` | Placeholder; add anchors after public release |
| `submission/` | Placeholder; no submissions filed |

## Integrity

Checksum manifest, regenerated and checked with `sha256sum -c` on 2026-12-15 (v0.3.2 evidence set, 21 files):

- `evidence/SHA256SUMS.txt`: paths are repository-root-relative. Verify from the repository root with `sha256sum -c evidence/SHA256SUMS.txt`, **not** from inside `evidence/`.

Do not edit, rename or regenerate evidence files covered by the checksum manifest. If you regenerate them, update `evidence/SHA256SUMS.txt` and record why.

## Rules

- `advisory.json` and this repository's files are the source of truth for CVE ID, CVSS and status. A null or empty CVE means none is recorded here. Never infer or invent a CVE ID or score.
- The repository is public as of 2026-12-15; still do not send vendor emails, CNA submissions or additional public posts without explicit user approval. vendor emails, CNA submissions or public posts without explicit user approval.
- No remote or live testing against third-party deployments. The PoCs in `pocs/` bind loopback only and use synthetic data and a synthetic operator credential.
- Do not claim that the target's default configuration is exploitable: generic proxy is disabled by default and requires stored upstream headers on a path-scoped target.
- Do not edit, rename or regenerate files covered by a checksum manifest, or archived/sent disclosure material (`disclosure/`).
- PoCs are research artefacts for authorised testing of systems you own or have permission to test. Do not run them against third parties.
