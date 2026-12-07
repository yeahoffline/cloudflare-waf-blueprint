# Add-on: API and webhook exceptions

- **Default:** off (guidance only — edit the challenge rules you already have)
- **Extra custom-rule slot:** no
- **Tiers:** works on Free, Pro, and Business

Use this when the app has machine-called paths that may arrive with an empty User-Agent, or that must not be challenged (payment webhooks, native apps, cron callbacks).

The base empty User-Agent rule already excludes `/api`, `/webhooks`, `/wc-api/`, `/wp-json/`, and `/.well-known/`. It does **not** exclude singular webhook paths such as `/webhook` or `/stripe/webhook`; add those if the app uses them (example below). The country-challenge add-on uses the same exception list.

## How to extend a challenge rule

Add further `and not` path exceptions, for example:

```
and not starts_with(http.request.uri.path, "/hooks/")
and not starts_with(http.request.uri.path, "/stripe/webhook")
and not http.request.uri.path eq "/stripe/webhook"
```

WooCommerce and WordPress REST paths (`/wp-json/`, `/wc-api/`) are already exempt in the base empty User-Agent rule and in the country-challenge add-on. Only add them to other challenge rules you create yourself.

Only add prefixes the app actually uses. Do not exclude `/` or a broad `/app/` path.

The legacy WooCommerce callback form `/?wc-api=<callback>` has path `/`. A path exception cannot single it out; check the gateway's configured callback URL.

## Paid-tier features that can affect webhooks

- **Rate limits on paid tiers:** do not include webhook paths in login or API-write rate limits.
- **Super Bot Fight Mode (Pro+):** can challenge webhook senders. Add a custom rule with the Skip action for the Super Bot Fight Mode phase (`http_request_sbfm`) on those paths.
- **Bot Fight Mode (Free):** cannot be skipped by custom rules.

Do not weaken the scanner or dot-path **Block** rules for webhooks. Those rules should still stop `/.env` and `/wp-admin` probes on API hostnames (unless the zone is WordPress; see [`wordpress.md`](wordpress.md)).

After you edit an expression, run `python3 scripts/validate-expressions.py` and confirm with the human before applying it to a production zone.
