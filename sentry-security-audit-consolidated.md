# Sentry Security Audit — Consolidated Report

**Date**: 2026-11-30
**Scope**: getsentry/sentry Python codebase (source-only analysis)
**Classification**: Authorized defensive security research / Bug bounty
**Auditor**: Automated static analysis

---

## Executive Summary

**No confirmed exploitable vulnerabilities found across all four audit slices.**

Sentry's Python codebase demonstrates mature, defense-in-depth security architecture across all examined areas. The SSRF protections are comprehensive (SafeSession with socket-level IP validation), access control uses systematic permission enforcement (convert_args + check_object_permissions + scope_map), template rendering relies on Django auto-escaping, and query construction uses structured builders rather than string formatting.

Several security hardening observations are noted below, but none represent confirmed exploitable vulnerabilities.

---

## Slice 1: SSRF

### Architecture
Core protection via `SafeSession` → `BlacklistAdapter` → `SafeHTTPConnectionPool` → `safe_create_connection()` with IP check at **socket connect time** (not just pre-request DNS resolution). This defeats redirect-based SSRF, DNS rebinding, and all non-HTTP schemes.

### Coverage Matrix (22 fetch sites audited)

| Category | Sites | Guard | Verdict |
|----------|-------|-------|---------|
| Core HTTP (`safe_urlopen`, `fetch_file`) | 2 | SafeSession | SAFE |
| Sentry Apps (webhooks, external requests) | 5 | safe_urlopen + netloc validation | SAFE |
| Integration clients (all) | 6 | IntegrationProxyClient → SafeSession | SAFE |
| Uptime monitoring | 1 | safe_urlopen | SAFE |
| Source maps / symbols | 2 | Delegated to Symbolicator (Rust) | OUT OF SCOPE |
| Raw requests (hardcoded domains) | 1 | Atlassian CDN, path-only user input | LOW RISK |
| Raw requests (signed payloads) | 2 | Slack/Discord signing secret required | LOW RISK |
| Raw requests (IANA bootstrap) | 1 | IANA bootstrap URL hardcoded | LOW RISK |
| Settings-based URLs | 2+ | Not attacker-reachable | N/A |

### Scheme Analysis
- `http://`/`https://`: Mitigated by SafeSession IP check at socket level
- `file://`: Not exploitable — `requests` raises `InvalidSchema` (no adapter mounted)
- `gopher://`/`dict://`/etc.: Same — no adapter mounted
- DNS rebinding: Mitigated — IP checked at connect time
- Redirect to internal IP: Mitigated — socket-level check catches post-redirect connections

### Finding: None confirmed

---

## Slice 2: Access Control / IDOR / Token Scopes

### Architecture
- **Organization scoping**: `OrganizationEndpoint.convert_args()` resolves org by slug/ID, then calls `check_object_permissions(request, organization_context)`. All org-scoped endpoints inherit this.
- **Project scoping**: `ProjectEndpoint.convert_args()` filters projects by `organization__slug__id_or_slug`, preventing cross-org project access, then calls `check_object_permissions(request, project)`.
- **Team scoping**: `TeamPermission.has_object_permission()` checks `has_team_permission()` with scope_map.
- **Scope enforcement**: `scope_map` dict on each Permission class maps HTTP methods to required scopes (`org:read`, `project:write`, etc.). Checked via `request.access.has_scope()`.
- **SCIM**: `OrganizationSCIMMemberDetails` inherits from both `SCIMEndpoint` and `OrganizationMemberEndpoint`, getting both SCIM token auth and org-scoping.

### Object Lookups
Examined all `Model.objects.get(id=...)` / `.filter(id=...)` in API endpoints:
- Project lookups always filter by organization
- Team lookups include `organization=organization`
- ServiceHooks, DebugFiles, etc. include `project_id=project.id`
- User lookups use `request.user.id` (self-scoped)

### Shared Issue Links
`SharedGroupDetailsEndpoint`:
- `permission_classes = ()` — intentional, share_id acts as bearer token
- Uses `SharedGroupSerializer` which excludes sensitive fields (user, tags, contexts, SDK, extra data, breadcrumbs)
- Validates org slug matches if provided
- Respects `disable_shared_issues` org flag
- Share tokens are looked up via `Group.objects.from_share_id()` — not brutable

### Invite Tokens
- Generated with `secrets.token_hex(nbytes=32)` = 256 bits of entropy
- Validation checks both `member_id` and `token` match
- Checks `invite_approved` status

### Finding: None confirmed

---

## Slice 3: Stored XSS + Ingestion/Query Injection

### Event Data Rendering
Sentry's UI is primarily a React SPA consuming JSON APIs. Event data flows:
1. SDK → Event ingestion → Stored in nodestore/Postgres
2. API endpoints serialize event data → JSON response
3. React frontend renders JSON data with React's auto-escaping

**Server-side rendering paths examined:**
- Email notifications: `interface.to_email_html(event)` uses `render_to_string()` (Django templates with auto-escaping) → `mark_safe()` applied to already-escaped HTML
- Error page embed: User-controllable options go through `json.dumps_htmlsafe()` (Django's `JSONEncoderForHTML` escaping `<`, `>`, `&`, `'` as Unicode escapes)
- All `mark_safe()` usages verified:
  - `error_page_embed.py`: JSON-encoded values → safe
  - `notifications/utils/__init__.py`: Django template output → safe
  - `templatetags/sentry_helpers.py`: Static choices → safe
  - `utils/json.py:dumps_htmlsafe`: Uses `JSONEncoderForHTML` → safe
  - `web/forms/accounts.py`: Static HTML string → safe
  - `web/frontend/debug/*.py`: Debug views only → not user-facing

### Markdown in Comments
Sentry's issue activity/comments are rendered by the React frontend, not server-side. Any markdown processing happens client-side with React's built-in XSS protection.

### Query Injection (Snuba/ClickHouse)
- Search queries parsed via `event_search` module → `ParsedTerms`
- `QueryBuilder.resolve_conditions()` converts parsed terms to typed `WhereType` conditions
- No string formatting or interpolation in query construction
- Uses structured `snuba_sdk` query builder
- Raw SQL in Django ORM: `.extra(select=...)` uses hardcoded SQL fragments, not user input

### CORS
- `api/base.py`: Origin validated via `is_valid_origin(origin, allowed=allowed_origins)` before `add_cors_headers()` reflects it
- `error_page_embed.py`: Origin checked via `is_valid_origin(origin, key.project)` before continuing

### Finding: None confirmed

---

## Slice 4: Auth + Sink Sweep

### SAML/SSO
- Uses `python3-saml` (OneLogin) library
- `strict: True` mode enabled by default
- Assertion signature validation via `auth.process_response()` + `auth.get_errors()`
- **Hardening note**: `wantAssertionsSigned` and `wantMessagesSigned` default to `False`. With `strict: True`, the library validates signatures when present but may accept unsigned assertions if the IdP sends them without signing. This is a defense-in-depth gap but not directly exploitable without IdP misconfiguration.

### 2FA
- Sudo middleware: Users without usable passwords (SSO-only) automatically get sudo privileges — intentional design (they can't be prompted for a password they don't have)
- API tokens: Separate auth path, doesn't bypass 2FA for sensitive operations that require session-based sudo

### Session Handling
- Django's standard session framework with signed cookies
- `SudoMiddleware` from `django-sudo` handles elevated privilege sessions
- Agent tokens explicitly denied sudo (`is_agent_auth(request.auth)` → `return False`)

### Organization Invite
- Token: `secrets.token_hex(32)` — 256-bit entropy, not predictable
- Validation: Both `member_id` and `token` required, `invite_approved` checked
- Invite endpoint uses `permission_classes = ()` — intentional, token acts as bearer
- Role assignment: Set at invite creation by org admin, not controllable by invitee

### Sink Sweep

| Sink | Instances | Attacker-Reachable? | Verdict |
|------|-----------|-------------------|---------|
| `subprocess.call/Popen/run` | 6 | No — build scripts, docker utils, test helpers only | SAFE |
| `pickle.loads` | 5 | No — internal Redis buffer/nodestore/digest data only | SAFE |
| `yaml.load` | 1 | No — uses `SafeLoader` via `safe_load = partial(yaml.load, Loader=SafeLoader)` | SAFE |
| `eval()`/`exec()` | 0 | N/A | SAFE |
| `ast.literal_eval` | 1 | Limited — `ai_monitoring/message_normalizer.py`, safe by design | SAFE |
| Raw SQL (`cursor.execute`) | ~15 | No — parameterized queries or hardcoded SQL, no user string interpolation | SAFE |
| `.extra(select=...)` | ~10 | No — hardcoded SQL fragments like `COALESCE(date_released, date_added)` | SAFE |
| `open()` with user path | 0 | N/A | SAFE |
| CRLF in response headers | 0 | N/A — CORS headers use validated origins | SAFE |

### Finding: None confirmed

---

## Hardening Recommendations (Non-Vulnerability)

1. **SAML assertion signing defaults**: Consider defaulting `wantAssertionsSigned` to `True` for new SAML configurations. Currently defaults to `False`, which means the SP will accept unsigned assertions unless the admin explicitly enables this.

2. **Raw `requests` consolidation**: 3-4 usages of raw `requests.get/post` (Atlassian CDN, Slack/Discord response_url, IANA RDAP bootstrap) could be migrated to `safe_urlopen` for defense-in-depth, though current risk is low.

3. **Symbolicator SSRF surface**: The Rust-based Symbolicator service handles source map and debug symbol fetching independently. Its SSRF protections should be audited in the Symbolicator codebase separately.

4. **Pickle in Redis buffer/nodestore**: While not directly attacker-reachable, `pickle.loads` on Redis/nodestore data represents a serialization risk if those data stores are ever compromised. Consider migrating to safer serialization (JSON, msgpack).

---

## Out-of-Scope Surfaces (Noted for Future Audit)

- **Symbolicator** (Rust): Source map/symbol URL fetching — separate SSRF surface
- **Relay** (Rust): Event ingestion and PII scrubbing
- **Sentry frontend** (React/TypeScript): Client-side XSS vectors
- **getsentry** (closed-source SaaS layer): Additional SaaS-specific endpoints
- **Third-party dependencies**: Supply chain / dependency vulnerabilities

---

## Methodology

### Tools & Techniques
- Static source code analysis of Python codebase
- Pattern-based grep for dangerous sinks and patterns
- Manual code review of authentication/authorization flows
- Data flow tracing from input sources to output sinks

### Files Examined
- Core HTTP: `sentry/net/socket.py`, `sentry/net/http.py`, `sentry/http.py`
- Config: `sentry/conf/server.py` (SENTRY_DISALLOWED_IPS)
- API framework: `sentry/api/base.py`, `sentry/api/bases/*.py`
- All integration clients: `sentry/integrations/*/client.py`, `sentry/shared_integrations/client/*.py`
- SAML auth: `sentry/auth/providers/saml2/provider.py`
- SCIM: `sentry/core/endpoints/scim/members.py`, `sentry/core/endpoints/scim/utils.py`
- Notifications: `sentry/notifications/utils/__init__.py`, `sentry/interfaces/*.py`
- Search/Query: `sentry/search/events/builder/base.py`, `sentry/snuba/discover.py`
- Webhooks: `sentry/sentry_apps/tasks/service_hooks.py`, `sentry/utils/sentry_apps/webhooks.py`
- 144+ API endpoint files scanned for access control patterns
- All non-test `*.py` files scanned for dangerous sinks

### Limitations
- Source-only analysis — no dynamic testing on a live stack was performed
- Closed-source `getsentry` SaaS layer not examined
- Rust services (Symbolicator, Relay) not examined
- React frontend not examined for client-side XSS
- Race conditions and timing attacks not tested (requires dynamic analysis)

---

## Verdict

**No findings for submission to Sentry's bug bounty program.**

The Sentry Python codebase demonstrates strong security practices across SSRF prevention, access control, output encoding, and authentication. The SafeSession architecture, systematic permission framework, Django auto-escaping, and structured query builders form effective defense-in-depth layers. The hardening recommendations above are defense-in-depth improvements, not exploitable vulnerabilities.
