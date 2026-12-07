# Add-on: WordPress (and WooCommerce)

- **Default:** off
- **Extra custom-rule slot:** no
- **Modifies:** `scanner-paths` and `rate-limit-login-register`
- **Tiers:** works on Free, Pro, and Business

The base scanner rule blocks `/wp-login`, `/wp-admin`, `/wp-includes`, `/wp-content`, `/wp-config`, `/wp-cron`, `/wp-json`, and xmlrpc. That is correct for sites that are *not* WordPress. On a real WordPress or WooCommerce site those paths are the application. Applying the base scanner rule as-is will take the site down.

## What to change

1. From the scanner-paths expression, **remove** every `starts_with` / `in` matcher for `/wp-login`, `/wp-admin`, `/wp-includes`, `/wp-content`, `/wp-config`, `/wp-cron`, `/wp-json`, `/xmlrpc.php`, and `/xmlrpc`. Keep the sensitive-extension list, phpMyAdmin, phpinfo, cgi-bin, phpunit, and the `passwd` / `environ` probes.

   Resulting scanner expression for WordPress:

   ```
   (
     http.request.uri.path.extension in {"env" "bak" "old" "orig" "swp" "sql" "key" "pem" "tfstate" "log"}
     or starts_with(http.request.uri.path, "/phpmyadmin")
     or http.request.uri.path in {"/phpinfo.php" "/phpinfo" "/info.php" "/test.php"}
     or starts_with(http.request.uri.path, "/cgi-bin/")
     or starts_with(http.request.uri.path, "/vendor/phpunit/")
     or http.request.uri.path contains "/etc/passwd"
     or http.request.uri.path contains "/proc/self/environ"
   )
   ```

2. Point the login rate-limit rule at WordPress login instead of `/login` and `/register`:

   ```
   (
     http.request.uri.path in {"/wp-login.php" "/wp-login.php/" "/wp-login" "/wp-login/"}
     and not cf.client.bot
   )
   ```

   - Free: 5 requests / 10 seconds / IP, mitigation timeout 10 seconds.
   - Pro: 10 requests / 60 seconds / IP, mitigation timeout 600 seconds.
   - Business: add `http.request.method eq "POST" and` at the start; 10 requests / 60 seconds / IP, mitigation 600 seconds.

   The machine-readable versions for all three plans are in `base/rules.json` under `addons.wordpress.rate_limiting_by_plan` (`free`, `pro`, `business`).

   On Business this also counts `POST` to `wp-login.php?action=lostpassword` (the lost-password form posts to `wp-login.php`). Keep the threshold loose enough for real users.

3. `/xmlrpc.php` is used by Jetpack and some mobile apps. Leave it unblocked if you need those; otherwise you may keep a Block or Challenge just for `/xmlrpc.php` after you confirm it is unused.

## WooCommerce (shop) specifics

WooCommerce runs on WordPress, so apply the WordPress changes above. Then make sure these stay reachable:

| Path | Used for | Must not be blocked or challenged |
| --- | --- | --- |
| `/my-account/` (or a translated slug) | Customer login, registration, account | Yes |
| `/checkout/` (or a translated slug) | Checkout | Yes |
| `/cart/` | Cart | Yes |
| `/wp-json/wc/` | WooCommerce REST API and Store API (blocks checkout, apps, integrations) | Yes |
| `/wp-json/wc/store/` | Store API used by block-based cart/checkout | Yes |
| `/wc-api/<callback>/` or `/?wc-api=<callback>` | WooCommerce API callbacks used by payment gateways (IPN/webhooks) | Yes |
| `/wp-admin/admin-ajax.php` | AJAX for cart, checkout, and product pages | Yes |

Checks against this blueprint:

- **Scanner rule:** after step 1 above, no `/wp-*` matcher is left, so `/wp-json/wc/` and `/wp-admin/admin-ajax.php` are not matched. Do not re-add `/wp-json` or `/wp-admin`.
- **Dot-path rule:** only matches paths containing `/.`; none of the Woo paths above contain it. Leave as is.
- **Empty User-Agent challenge:** the base rule already exempts `/wp-json/` and `/wc-api/` (since 0.2.0), so WooCommerce REST and gateway callbacks with an empty User-Agent are not challenged. No extra exception is needed for those paths. Payment gateways that use other callback paths (singular `/webhook`, `/stripe/webhook`, or a plugin-specific path) are not covered; add them with [`api-webhooks.md`](api-webhooks.md).

  The legacy callback form `/?wc-api=<callback>` has path `/`, so a path exception cannot single it out. If the shop uses that form, check Security Events for challenged callbacks, or disable the empty User-Agent rule on that zone.
- **Rate limit:** keep it on `/wp-login.php` only. Do **not** add `/my-account/`, `/checkout/`, or `/cart/` to any rate-limit rule. On WooCommerce the customer login form is on `/my-account/`, and so are page loads; rate-limiting it can lock out shoppers, especially behind shared IPs.
- **Paid tiers, password-reset rule:** the default paths (`/forgot-password`, `/reset-password`, `/password/reset`) are not WooCommerce paths, so they do not match a Woo shop. Leave that rule disabled unless the shop has its own reset path. WordPress lost-password uses `wp-login.php?action=lostpassword`.
- **Super Bot Fight Mode / Bot Fight Mode:** can challenge payment gateway callbacks and API integrations. Do not enable without checking Security Events; Super Bot Fight Mode (Pro+) can be skipped for specific paths.
- **OWASP Core Ruleset (paid tiers):** can flag admin/editor or checkout POSTs. Keep it off, or use the conservative settings and watch for false positives.

Confirm the edited expressions with the human before applying them to a production WordPress or WooCommerce zone.
