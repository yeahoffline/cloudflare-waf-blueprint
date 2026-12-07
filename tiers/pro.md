# Tier: Pro

- **Plan:** Pro
- **Machine-readable:** [`rules-pro.json`](rules-pro.json)
- **Custom rules:** the 3 base custom rules, unchanged (Pro allows 20).
- **Rate-limit rules:** 2 of 2 Pro slots.

## Rate-limit rules

Pro rate-limit expressions can use Path and Verified Bot (also Host, URI, Full URI, Query) but **not** the request method. So neither rule is POST-only.

### 1. Rate limit login and register — Block

Replaces the Free base login rule (5 per 10 s). If the Free rule is already deployed, update it instead of adding a second login rule.

```
( http.request.uri.path in {"/login" "/login/" "/register" "/register/"} and not cf.client.bot )
```

- 10 requests / 60 s / IP (`cf.colo.id`, `ip.src`), mitigation timeout 600 s. Starting values; review in Security Events. Soft start: deploy with Managed Challenge instead of Block, then switch to Block once it looks clean. For rate limiting rules on Free/Pro/Business, a Managed Challenge requires `"mitigation_timeout": 0` (request throttling: the challenge applies only to requests above the limit).

### 2. Rate limit password reset — Block

```
( http.request.uri.path in {"/forgot-password" "/forgot-password/" "/reset-password" "/password/reset"} and not cf.client.bot )
```

- 5 requests / 60 s / IP, mitigation timeout 600 s. Starting values; review in Security Events. Soft start: deploy with Managed Challenge instead of Block, then switch to Block once it looks clean. For rate limiting rules on Free/Pro/Business, a Managed Challenge requires `"mitigation_timeout": 0` (request throttling: the challenge applies only to requests above the limit).
- Adjust the paths to the app.

## Managed rules

- **Cloudflare Managed Ruleset** (`efb7b8c949ac4650a09736fc376e9aee`): deploy with default actions. Phase `http_request_firewall_managed`.
- **Cloudflare OWASP Core Ruleset** (`4814384a9e5d4991b9815dcfc25d2f1f`): optional, **off by default**. If enabled, start conservative: paranoia level PL1, score threshold 60 (dashboard label "Low - 60 and higher"), action Managed Challenge. Cloudflare's docs say OWASP is prone to false positives and adds only marginal benefit on top of the Cloudflare Managed Ruleset.

## Optional, off by default

- **Super Bot Fight Mode** (included on Pro): can challenge API, mobile app, and webhook traffic. Add a Skip rule for webhook/API paths before enabling it.
- **Leaked credentials:** detection is available; acting on it needs a custom rule, e.g. `(cf.waf.credential_check.username_and_password_leaked and not cf.client.bot)` with Managed Challenge.
