# Tier: Business (also usable on Enterprise)

- **Plan:** Business (Enterprise can use the same tier; Enterprise additionally allows the `Log` action)
- **Machine-readable:** [`rules-business.json`](rules-business.json)
- **Custom rules:** the 3 base custom rules, unchanged (Business allows 100).
- **Rate-limit rules:** 2 enabled, 1 optional disabled (Business allows 5).

## Rate-limit rules

Business rate-limit expressions may use the request method, so these count **POST** (or write) requests only.

### 1. Rate limit POST login and register — Block

Replaces the Free base login rule. If the Free rule is already deployed, update it instead of adding a second login rule.

```
( http.request.method eq "POST" and http.request.uri.path in {"/login" "/login/" "/register" "/register/"} and not cf.client.bot )
```

- 10 requests / 60 s / IP (`cf.colo.id`, `ip.src`), mitigation timeout 600 s. Starting values; review in Security Events. Soft start: deploy with Managed Challenge instead of Block, then switch to Block once it looks clean. For rate limiting rules on Free/Pro/Business, a Managed Challenge requires `"mitigation_timeout": 0` (request throttling: the challenge applies only to requests above the limit).

### 2. Rate limit POST password reset — Block

```
( http.request.method eq "POST" and ( http.request.uri.path in {"/forgot-password" "/forgot-password/" "/reset-password" "/password/reset"} or starts_with(http.request.uri.path, "/reset-password/") ) and not cf.client.bot )
```

- 5 requests / 60 s / IP, mitigation timeout 600 s. Starting values; review in Security Events. Soft start: deploy with Managed Challenge instead of Block, then switch to Block once it looks clean. For rate limiting rules on Free/Pro/Business, a Managed Challenge requires `"mitigation_timeout": 0` (request throttling: the challenge applies only to requests above the limit).

### 3. Rate limit API write requests — Block, **off by default**

```
( http.request.method in {"POST" "PUT" "PATCH" "DELETE"} and starts_with(http.request.uri.path, "/api/") and not cf.client.bot )
```

- 300 requests / 60 s / IP, mitigation timeout 60 s. Starting values; review in Security Events. Soft start: deploy with Managed Challenge instead of Block, then switch to Block once it looks clean. For rate limiting rules on Free/Pro/Business, a Managed Challenge requires `"mitigation_timeout": 0` (request throttling: the challenge applies only to requests above the limit).
- Only for APIs where one client IP should not exceed that rate. Server-to-server integrations or payment webhooks under `/api/` can hit it.

## Managed rules

Same as Pro:

- **Cloudflare Managed Ruleset** (`efb7b8c949ac4650a09736fc376e9aee`): deploy with default actions.
- **Cloudflare OWASP Core Ruleset** (`4814384a9e5d4991b9815dcfc25d2f1f`): optional, off by default; conservative start PL1, score threshold 60 ("Low - 60 and higher"), Managed Challenge.

## Optional, off by default

- **Super Bot Fight Mode:** add Skip rules for webhook/API paths before enabling.
- **Leaked credentials:** see `rules-business.json`.
