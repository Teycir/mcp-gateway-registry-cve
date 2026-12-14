# Priority record — mcp-gateway-registry generic-proxy encoded path traversal

Citation-ready statement of authorship and disclosure record. This repository is
private on GitHub; no public snapshot, vendor notice, CNA case or CVE record
exists yet. Update this file only when a real event is recorded.

| Field | Value |
|---|---|
| Finding | Generic-proxy encoded path traversal reaches sibling paths on the target host with stored upstream credentials |
| Finding ID | MCPGW-GP-01 |
| Affected | `agentic-community/mcp-gateway-registry` HEAD `426369ac0e3ac118181a105ae951700a4f590005` (`1.40.0-10-g426369ac`, 2026-12-14) |
| Reporter | Teycir (<https://github.com/Teycir>) |
| Public report | Not published; private repository <https://github.com/Teycir/mcp-gateway-registry-cve> (local checkout `/home/teycir/Repos/mcp-gateway-registry-cve`) |
| Vendor notified | Not yet notified; target `SECURITY.md` asks for reports to `aws-security@amazon.com`; sending requires explicit user approval |
| This repository public | No — private GitHub repository created 2026-12-14T23:05:51Z |
| CVE | none assigned or requested |
| CNA | none filed |
| Advisory source | `cve-submission/advisory.md` |

## Basis for priority

- The local proof and repository commit history record the finding and the
  reproduction date (2026-12-14).
- The GitHub repository is private and was created 2026-12-14T23:05:51Z.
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
