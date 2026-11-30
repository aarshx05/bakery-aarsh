# Sentry SSRF Audit Report — Subagent 1

## Executive Summary

**No confirmed SSRF vulnerabilities found in Sentry's Python codebase.**

Sentry implements a robust, defense-in-depth SSRF protection architecture centered on `SafeSession` with IP validation at socket connect time. All user-facing URL fetch paths route through this protection layer. The few raw `requests` usages are limited to hardcoded domains or URLs from cryptographically signed payloads.

## Architecture Overview

### Core Protection: SafeSession Stack

```
safe_urlopen() / fetch_file()
  └─ SafeSession
       └─ BlacklistAdapter (mounted for http:// and https:// only)
            └─ SafePoolManager
                 └─ SafeHTTPConnectionPool
                      └─ SafeHTTPConnection._new_conn()
                           └─ safe_create_connection()
                                └─ is_safe_hostname() → DNS resolve → IP check
```

**Key properties:**
- IP check at **socket connect time**, not pre-request — redirects to internal IPs are also blocked
- `SENTRY_DISALLOWED_IPS` covers: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`
- `ensure_fqdn()` appends `.` to hostnames to prevent DNS search domain abuse
- `file://` scheme raises `InvalidSchema` (no adapter mounted)
- `safe_urlopen()` defaults to `allow_redirects=False`
- No `urllib.request.urlopen`, `httpx`, or `aiohttp` in runtime code

---

## Coverage Matrix

| # | Location | Input Source | Guard | Redirect | Verdict |
|---|----------|-------------|-------|----------|---------|
| 1 | `sentry/http.py:safe_urlopen()` | Various callers | SafeSession | Default OFF | **SAFE** |
| 2 | `sentry/http.py:fetch_file()` | Source map URLs, etc. | SafeSession | ON (socket-level IP check) | **SAFE** |
| 3 | `sentry/sentry_apps/tasks/service_hooks.py` | ServiceHook.url (user-configured) | `safe_urlopen()` | OFF | **SAFE** |
| 4 | `sentry/utils/sentry_apps/webhooks.py` | Sentry App webhook_url | `safe_urlopen()` | OFF | **SAFE** |
| 5 | `sentry/sentry_apps/external_requests/utils.py` | Sentry App URI + webhook_url | `safe_urlopen()` + netloc validation | OFF | **SAFE** |
| 6 | `sentry/sentry_apps/external_requests/issue_link_requester.py` | URI path appended to webhook_url | `safe_urlopen()` + netloc check | OFF | **SAFE** |
| 7 | `sentry/sentry_apps/external_requests/select_requester.py` | URI path appended to webhook_url | `safe_urlopen()` + netloc check | OFF | **SAFE** |
| 8 | `sentry/shared_integrations/client/base.py` | Integration base_url + path | `build_session()` → SafeSession | ON for GET | **SAFE** |
| 9 | `sentry/shared_integrations/client/proxy.py` | Silo-to-silo proxy | Subnet signature + SafeSession | Via base client | **SAFE** |
| 10 | `sentry/integrations/api/endpoints/integration_proxy.py` | `base_url` header + proxy_path | Subnet signature validation | N/A | **SAFE** |
| 11 | `sentry/integrations/gitlab/client.py` | Self-hosted GitLab base_url | IntegrationProxyClient → SafeSession | Via base client | **SAFE** |
| 12 | `sentry/integrations/grafana/client.py` | Grafana stack URL | Strict `https://<stack>.grafana.net` + `safe_urlopen` | OFF | **SAFE** |
| 13 | `sentry/sentry_apps/api/endpoints/project_legacy_webhooks.py` | Legacy webhook URL | `is_valid_url()` DNS check at store + `safe_urlopen` at fetch | OFF | **SAFE** |
| 14 | `sentry/uptime/autodetect/tasks.py` | Autodetected URLs from events | `safe_urlopen()` | ON (socket-level IP check) | **SAFE** |
| 15 | `sentry/lang/javascript/errormapping.py` | Hardcoded React GitHub URLs | `build_session()` → SafeSession | N/A | **SAFE** |
| 16 | `sentry/lang/javascript/processing.py` | Source map URLs | Delegated to Symbolicator (Rust) | N/A | **OUT OF SCOPE** (separate service) |
| 17 | `sentry/lang/native/sources.py` | Custom symbol source config | Delegated to Symbolicator (Rust) | N/A | **OUT OF SCOPE** (separate service) |
| 18 | `sentry/integrations/utils/atlassian_connect.py` | Atlassian Connect key_id | Raw `requests.get` to hardcoded `connect-install-keys.atlassian.com` | Default ON | **LOW RISK** — domain hardcoded, key_id is path component from JWT header |
| 19 | `sentry/integrations/slack/webhooks/action.py` | Slack response_url | Raw `requests.post` | N/A | **LOW RISK** — URL from Slack-signed payload (signing secret required) |
| 20 | `sentry/middleware/integrations/tasks.py` | Slack/Discord response_url | Raw `requests.post` | N/A | **LOW RISK** — URL from signed payload |
| 21 | `sentry/uptime/rdap/query.py` | IANA bootstrap → RDAP provider URL | Raw `requests.get` | Default ON | **LOW RISK** — URL base from IANA bootstrap JSON, addr is resolved IP |
| 22 | Various settings-based URLs | `settings.SENTRY_*` config | Settings-controlled (not attacker input) | Varies | **N/A** — not attacker-reachable |

---

## Scheme Analysis

| Scheme | Exploitable? | Reason |
|--------|-------------|--------|
| `http://` / `https://` | Mitigated | SafeSession IP check at socket level |
| `file://` | No | `requests` raises `InvalidSchema` — no adapter mounted |
| `gopher://` / `dict://` / other | No | Same — no adapter mounted |
| DNS rebinding | Mitigated | IP checked at connect time, not just at resolution |
| Redirect to internal IP | Mitigated | Socket-level check catches post-redirect connections |

## Raw `requests` Usage (Non-SafeSession)

Three categories of raw `requests` usage identified — none exploitable:

1. **Hardcoded domain** (`atlassian_connect.py`): Fetches from `connect-install-keys.atlassian.com/{key_id}`. The domain is hardcoded; `key_id` comes from a JWT header and is a path component only. An attacker would need to compromise Atlassian's key infrastructure.

2. **Signed-payload URLs** (`slack/webhooks/action.py`, `middleware/integrations/tasks.py`): POST to `response_url` from Slack/Discord signed payloads. Requires compromise of the Slack/Discord signing secret.

3. **IANA bootstrap** (`uptime/rdap/query.py`): Fetches from RDAP provider URLs resolved via IANA's bootstrap registry. The provider URL base comes from `data.iana.org/rdap/ipv4.json` (hardcoded), and the path component is a resolved IP address.

## Out-of-Scope Surfaces

- **Symbolicator** (Rust service): Performs its own URL fetching for source maps and debug symbols. This is a separate codebase and service with its own SSRF protections. Worth auditing separately.
- **Build-time utilities**: One `urllib.request.urlopen` found in a build script — not runtime code.

## Recommendations

1. **Symbolicator audit**: The Rust-based Symbolicator service handles source map and symbol fetching independently. Its SSRF protections should be audited separately.
2. **Raw requests consolidation**: The 3-4 raw `requests` usages could be migrated to `safe_urlopen` for defense-in-depth, though current risk is low due to hardcoded domains / signed payloads.
3. **RDAP query hardening**: `uptime/rdap/query.py` line 62 uses raw `requests.get` with a URL partially derived from external JSON (IANA bootstrap). While the IANA bootstrap URL is hardcoded, the resolved RDAP provider URL comes from cached external data. Consider using `safe_urlopen` here.

## Confirmed Vulnerabilities

**None.**

The Python codebase's SSRF protections are comprehensive. The SafeSession architecture with socket-level IP checking is correctly applied to all user-facing URL fetch paths.
