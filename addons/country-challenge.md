# Add-on: Country challenge (optional)

- **Default:** off
- **Extra custom-rule slot:** 1
- **Ref:** `country-challenge`
- **Action:** Managed Challenge (`managed_challenge`)

There is no country rule in the base set. A country challenge is easy to get wrong (travelers, VPNs, partners, and crawlers). Only enable it if the human supplies the country list and accepts that some real users will see a challenge.

## Expression

```
(
  ip.src.country in {"XX" "YY"}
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

Replace `XX` and `YY` with [ISO 3166-1 alpha-2](https://en.wikipedia.org/wiki/ISO_3166-1_alpha-2) codes for countries you do not serve. Do not ship this add-on with a copied default list.

Keep `and not cf.client.bot` and the `/api`, `/webhooks`, `/wc-api/`, `/wp-json/`, and `/.well-known/` exceptions (same list as the base empty User-Agent rule). Extend those exceptions with `addons/api-webhooks.md` when needed.

Headless clients can sometimes solve a Managed Challenge and reuse the cookie. A hard Block on countries is a stronger and more disruptive choice; do not switch to Block unless the human asks for it.
