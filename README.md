# Cloudflare WAF blueprint

A small, permissive first-line set of Cloudflare WAF rules you can apply to most projects, plus optional add-ons per project type.

This is not a complete security program. It only stops common scanner noise at the edge so it never reaches origin. Secure the application itself as well.

> **Test before production.** Try these rules on a test or staging zone first, validate each write with `dry_run=true` (see `AGENTS.md`), and watch Security Events after enabling. The base scanner rule blocks WordPress paths (`/wp-admin`, `/wp-content`, `/wp-json`, and others): for WordPress or WooCommerce sites use the WordPress scanner expression from [`addons/wordpress.md`](addons/wordpress.md). Thresholds in the paid tiers are starting values.

The expressions in this repository were written for this blueprint. They are inspired by a public discussion of Cloudflare WAF practice, but they are not a copy of anyone else's rules (the source gist has no license). See [Credits](#credits).

License: [MIT](LICENSE), copyright 2026 Frank Gasser. Repository: https://github.com/yeahoffline/cloudflare-waf-blueprint

## What you get

- **Base rules** (Free plan): 3 custom rules and 1 rate-limit rule, leaving 2 custom-rule slots free (Free allows 5 custom rules and 1 rate-limit rule).
- **Add-ons** you turn on only when they fit the project (WordPress, Laravel/PHP, SPA/Vite, extra API/webhook exceptions, optional country challenge, optional hosting-ASN challenge).
- **Plan tiers:** the base set fits Free. [`tiers/`](tiers/) adds **Pro** and **Business** options (paid plans: longer rate-limit windows, a password-reset rate limit, POST-only on Business, Cloudflare Managed Ruleset).
- **`base/rules.json`**, **`tiers/rules-pro.json`**, **`tiers/rules-business.json`**: machine-readable rules an agent or script can apply through the Cloudflare Rulesets API.
- **`AGENTS.md`**: step-by-step instructions for an AI agent (API, official Cloudflare MCP, optional Terraform). Agents must confirm with a human before applying anything to a production zone.

## How to apply (dashboard)

1. Open the zone in the Cloudflare dashboard → **Security** → **Security rules** (custom rules and rate limiting).
2. Create each base custom rule below. Paste the expression, set the action, and keep the default order: scanner paths, then dot-paths, then empty User-Agent.
3. Create the rate-limit rule in **Rate limiting rules**. On the Free plan the counting period and mitigation timeout are both 10 seconds.
4. Before you enable a rule, adjust paths so they match *this* app (especially login and register URLs).
5. If the project is WordPress, a PHP app, or a Vite/SPA, read the matching file in `addons/` *before* you paste the scanner rule.
6. Watch **Security Events** for a day and loosen anything that hits real users.

Rules-as-code (API, official Cloudflare MCP, or Terraform) is documented in [`AGENTS.md`](AGENTS.md). Use `base/rules.json` as the source. Putting a phase entry point under Terraform or replacing it with `PUT` can overwrite rules already in the zone — read existing rules first and merge.

## Base rules

These three custom rules plus one rate-limit rule are the default for every non-WordPress project. Full expressions are in `base/` and in `base/rules.json`.

| Order | Name | Action | What it does |
| --- | --- | --- | --- |
| 1 | Scanner paths and sensitive extensions | Block | Blocks exact scanner prefixes (`/wp-login`, `/wp-admin`, `/xmlrpc.php`, `/phpmyadmin`, and similar) and a short list of sensitive extensions (`.env`, `.sql`, `.pem`, backups, and so on). Does **not** use a broad `contains "wp-"` match. |
| 2 | Block hidden dot-paths except well-known | Block | Blocks paths that contain `/.` (for example `/.git` or `/.env`), but always allows `/.well-known/` for ACME and other standard probes. |
| 3 | Challenge empty User-Agent | Managed Challenge | Challenges requests with an empty User-Agent, except `/api`, `/webhooks`, `/wc-api/`, `/wp-json/`, `/.well-known/`, and verified bots (`cf.client.bot`). |
| — | *(2 slots left free)* | — | Use for an add-on such as the Laravel/PHP rule or a country challenge, or leave empty. |
| RL | Rate limit login and register | Block | 5 requests / 10 seconds / IP to `/login` and `/register` (and trailing-slash variants). Change the paths to match your app. |

The rate-limit expression is written for the **Free** plan, which allows only Path and Verified Bot fields in a rate-limit expression. It therefore does not filter on `POST`. On Business or Enterprise you can add `and http.request.method eq "POST"`. The Free plan also cannot use the `Log` action (Enterprise) or the `matches` regex operator (Business or Enterprise).

Challenge rules always include `and not cf.client.bot` so known-good crawlers (Google, and others Cloudflare verifies) are not challenged.

## Plan tiers

| Tier | For zone plan | Custom rules | Rate-limit rules | Managed rules |
| --- | --- | --- | --- | --- |
| Free (base) | Free | 3 base rules | 1: login/register, 5 / 10 s / IP | Free Managed Ruleset (Cloudflare default) |
| [Pro](tiers/pro.md) | Pro | 3 base rules, unchanged | 2: login/register 10 / 60 s, password reset 5 / 60 s (path-based; Pro cannot filter on method) | Cloudflare Managed Ruleset; OWASP optional, off |
| [Business](tiers/business.md) | Business, Enterprise | 3 base rules, unchanged | 2: POST login/register 10 / 60 s, POST password reset 5 / 60 s; optional API-write limit, off | Cloudflare Managed Ruleset; OWASP optional, off |

See [`tiers/README.md`](tiers/README.md) for the full plan-limit table with doc links. Agents pick the tier by reading the zone plan via the API; see [`AGENTS.md`](AGENTS.md).

## Add-ons

Turn these on only when they match the project. Details are in `addons/`.

| Add-on | When to use | Slot? |
| --- | --- | --- |
| [api-webhooks](addons/api-webhooks.md) | Extra path exceptions on challenge rules | No (edits existing rules) |
| [spa-vite](addons/spa-vite.md) | JavaScript SPAs and Vite builds | No (guidance; already followed in base) |
| [wordpress](addons/wordpress.md) | WordPress or WooCommerce (keeps `/my-account/`, `/checkout/`, `/wp-json/wc/`, `/wc-api/` reachable) | No (removes `/wp-*` blocks; moves the rate limit to `wp-login`) |
| [laravel-php](addons/laravel-php.md) | PHP/Laravel apps that only expose `index.php` | Optional extra custom rule |
| [country-challenge](addons/country-challenge.md) | You want a Managed Challenge for countries you do not serve | 1 custom slot, optional, off by default |
| [hosting-asn](addons/hosting-asn.md) | Challenge traffic from specific hosting ASNs | 1 custom slot, **risky**, off by default |

## Caveats

- For WordPress or WooCommerce, never apply the base scanner rule as-is; use the WordPress scanner expression ([`addons/wordpress.md`](addons/wordpress.md)).
- Review every expression against the real routes of the zone. Login paths in particular vary (`/auth/login`, `/wp-login.php`, `/account/signin`).
- A per-IP login limit can affect a shared office network. Distributed guessing can stay under 5 requests / 10 seconds / IP.
- Do not block all of `/.well-known/` — certificate renewal uses it.
- Do not use `contains "wp-"`; hashed frontend filenames have accidentally matched that pattern and taken a site down.
- Country and ASN challenges can block real users, VPNs, CI, and webhooks. They are add-ons, not base.
- On Free, custom rules are capped at 5 and rate-limit rules at 1. Each expression should stay under 4,096 characters. This blueprint stays well under those caps.
- Existing dashboard or Terraform rules must be preserved. Replacing a phase entry point overwrites them.

## Credits

- Discussion that prompted this blueprint: [Venelin K. on X](https://x.com/venelinkochev/status/2129871775760633982) and the follow-up [gist of example WAF expressions](https://gist.github.com/venelinkochev/edd66069714167b3475bc1285232b976). The gist has no license, so this repository uses original expressions and credits the idea only.
- Useful cautions from that thread, among others: exclude `/.well-known/` (ACME), avoid broad `wp-` substring matches on Vite/SPA assets, exclude verified bots with `cf.client.bot`, and treat hosting-ASN lists as risky.
- Cloudflare docs: [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/), [custom rules](https://developers.cloudflare.com/waf/custom-rules/), [rate limiting rules](https://developers.cloudflare.com/waf/rate-limiting-rules/), [Managed Rules](https://developers.cloudflare.com/waf/managed-rules/), [`cf.client.bot`](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.client.bot/).

## Validate locally

```sh
python3 scripts/validate-expressions.py
```

The script checks expressions, actions, and rate-limit values in the JSON files, the expression code blocks in `base/*.md` and `addons/*.md`, and `examples/terraform/*.tf`. It does not call Cloudflare. Run `python3 scripts/validate-expressions.py --self-test` to confirm the validator rejects broken rules.
