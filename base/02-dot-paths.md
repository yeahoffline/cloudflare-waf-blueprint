# Block hidden dot-paths except well-known

- **Name:** Block hidden dot-paths except well-known
- **Action:** Block (`block`)
- **Phase:** `http_request_firewall_custom`
- **Default:** enabled (base)
- **Ref:** `dot-paths`

## Expression

```
(
  http.request.uri.path contains "/."
  and not starts_with(http.request.uri.path, "/.well-known/")
  and not http.request.uri.path eq "/.well-known"
)
```

## Notes

- Matches `/.git`, `/.env`, `/.htaccess`, and paths such as `/app/.env`.
- Always allow the standard ACME and metadata prefix `/.well-known/` (and the exact path `/.well-known`). Certificate renewals break if you block that prefix.
- This is stricter than a list of named dotfiles and simpler than a long allow-list. If a legitimate app serves another `/.something` path at the origin, add an exception here before enabling the rule.
