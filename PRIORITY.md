# Priority record — mcp-gateway-registry generic-proxy encoded path traversal

Citation-ready statement of authorship and disclosure record. This repository is
public on GitHub since 2026-12-15; no vendor notice, vendor notice, CNA case or CVE record
exists yet. Update this file only when a real event is recorded.

| Field | Value |
|---|---|
| Finding | Generic-proxy encoded path traversal reaches sibling paths on the target host with stored upstream credentials |
| Finding ID | MCPGW-GP-01 |
| Affected | `agentic-community/mcp-gateway-registry` HEAD `426369ac0e3ac118181a105ae951700a4f590005` (`1.40.0-10-g426369ac`, 2026-12-14) |
| Reporter | Teycir (<https://github.com/Teycir>) |
| Public report | Published as research repository <https://github.com/Teycir/mcp-gateway-registry-cve> (local checkout `/home/teycir/Repos/mcp-gateway-registry-cve`) |
| Vendor notified | Not yet notified; target `SECURITY.md` asks for reports to `aws-security@amazon.com`; sending requires explicit user approval |
| This repository public | Yes — made public 2026-12-15 (created private 2026-12-14T23:05:51Z) |
| CVE | none assigned or requested |
| CNA | none filed |
| Advisory source | `cve-submission/advisory.md` |

## Basis for priority

- The local proof and repository commit history record the finding and the
  reproduction dates (2026-12-14 v0.1; 2026-12-15 v0.2/v0.3/v0.3.1 with real credential
  vending).
- The GitHub repository was created private 2026-12-14T23:05:51Z and made public 2026-12-15.
- No vendor notice has been sent yet, so no first-disclosure claim beyond local
  repository creation is made.
- After any approved vendor notice or public release, capture the sent message
  under `disclosure/sent/` and add independent timestamps under
  `priority-anchors/`.

## Independent timestamps

- None yet. This repository has not been made public, and no Wayback or
  Software Heritage snapshot exists.

## Not claimed

- No CVE ID, no GHSA, no CNA case, and no vendor acknowledgement.
- Severity ratings are the reporter's own and are not vendor-confirmed.
