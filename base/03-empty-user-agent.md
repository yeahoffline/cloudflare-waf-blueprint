# Challenge empty User-Agent

- **Name:** Challenge empty User-Agent
- **Action:** Managed Challenge (`managed_challenge`)
- **Phase:** `http_request_firewall_custom`
- **Default:** enabled (base)
- **Ref:** `empty-user-agent`

## Expression

```
(
  http.user_agent eq ""
  and not cf.client.bot
  and not starts_with(http.request.uri.path, "/api/")
  and not http.request.uri.path eq "/api"
  and not starts_with(http.request.uri.path, "/webhooks/")
  and not http.request.uri.path eq "/webhooks"
  and not starts_with(http.request.uri.path, "/wc-api/")
  and not http.request.uri.path eq "/wc-api"
  and not starts_with(http.request.uri.path, "/wp-json/")
  and not http.request.uri.path eq "/wp-json"
  and not starts_with(http.request.uri.path, "/.well-known/")
  and not http.request.uri.path eq "/.well-known"
)
```

## Notes

- Empty User-Agent strings are almost never used by real browsers. This is a Managed Challenge, not a hard block, so a real client can still pass.
- `and not cf.client.bot` is required on every challenge rule in this blueprint so verified crawlers are not challenged.
- `/api`, `/webhooks`, `/wc-api/` and `/wp-json/` (WooCommerce and WordPress REST payment callbacks), and `/.well-known/` are excluded because some machines call those paths without a User-Agent.
- Singular webhook paths are **not** excluded by default. If the app receives payment or integration callbacks on paths such as `/webhook` or `/stripe/webhook`, add `and not starts_with(http.request.uri.path, "/webhook")` (or the exact path) before applying. See `addons/api-webhooks.md`.
- The legacy WooCommerce callback form `/?wc-api=<callback>` has path `/`, so a path exception cannot single it out. If a shop uses it, watch Security Events for challenged callbacks.
- This will not stop a scanner that sends a normal User-Agent. That is acceptable for a first line of defense.
