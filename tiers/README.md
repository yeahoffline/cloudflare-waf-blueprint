# Plan tiers

The base rules in [`../base/`](../base/) are written for the **Free** plan and stay unchanged. The paid tiers build on them: same three custom rules, plus what a paid plan adds.

| Tier | File | Use for zone plan |
| --- | --- | --- |
| Free | [`../base/rules.json`](../base/rules.json) | Free |
| Pro | [`rules-pro.json`](rules-pro.json), [`pro.md`](pro.md) | Pro |
| Business | [`rules-business.json`](rules-business.json), [`business.md`](business.md) | Business, Enterprise |

Add-ons in [`../addons/`](../addons/) work on every tier.

## Plan limits (verified on developers.cloudflare.com, 2026-12-07)

| Feature | Free | Pro | Business | Enterprise |
| --- | --- | --- | --- | --- |
| Custom rules | 5 | 20 | 100 | 1,000 |
| Rate-limiting rules | 1 | 2 | 5 | 100 (contract) |
| Rate-limit expression fields | Path, Verified Bot | Host, URI, Path, Full URI, Query, Verified Bot | + Method, Source IP, User Agent | more |
| Rate-limit counting period | 10 s | up to 1 min | up to 10 min | longer |
| Rate-limit mitigation timeout | 10 s | up to 1 h | up to 1 day | longer |
| `matches` (regex) in custom rules | No | No | Yes | Yes |
| `Log` action | No | No | No | Yes |
| Free Managed Ruleset | Yes | Yes | Yes | Yes |
| Cloudflare Managed Ruleset | No | Yes | Yes | Yes |
| Cloudflare OWASP Core Ruleset | No | Yes | Yes | Yes |
| Leaked credentials detection | Yes (password) | Yes (password, user+password) | Yes | Yes (all fields) |
| Bot Fight Mode | Yes | — | — | — |
| Super Bot Fight Mode | No | Yes | Yes | Yes |

Sources:

- Custom rules: https://developers.cloudflare.com/waf/custom-rules/
- Rate limiting rules: https://developers.cloudflare.com/waf/rate-limiting-rules/
- Managed rules: https://developers.cloudflare.com/waf/managed-rules/
- Traffic detections (leaked credentials): https://developers.cloudflare.com/waf/detections/
- Super Bot Fight Mode: https://developers.cloudflare.com/bots/get-started/super-bot-fight-mode/

**POST-only login rate limit:** only on **Business** and Enterprise, because Pro rate-limit expressions cannot use the request method. On Pro the login rate limit stays path-based, as on Free.
