# Scanner paths and sensitive extensions

- **Name:** Scanner paths and sensitive extensions
- **Action:** Block (`block`)
- **Phase:** `http_request_firewall_custom`
- **Default:** enabled (base)
- **Ref:** `scanner-paths`

> **WARNING: breaks WordPress and WooCommerce.** This expression blocks `/wp-login`, `/wp-admin`, `/wp-includes`, `/wp-content`, `/wp-config`, `/wp-cron`, `/wp-json`, and xmlrpc. Before applying it, ask whether the site is WordPress or WooCommerce. If it is, use the WordPress scanner expression in [`../addons/wordpress.md`](../addons/wordpress.md) (`addons.wordpress.scanner_paths_expression_wordpress` in `rules.json`) instead.

## Expression

```
(
  http.request.uri.path.extension in {"env" "bak" "old" "orig" "swp" "sql" "key" "pem" "tfstate" "log"}
  or starts_with(http.request.uri.path, "/wp-login")
  or starts_with(http.request.uri.path, "/wp-admin")
  or starts_with(http.request.uri.path, "/wp-includes")
  or starts_with(http.request.uri.path, "/wp-content")
  or starts_with(http.request.uri.path, "/wp-config")
  or starts_with(http.request.uri.path, "/wp-cron")
  or starts_with(http.request.uri.path, "/wp-json")
  or http.request.uri.path in {"/xmlrpc.php" "/xmlrpc"}
  or starts_with(http.request.uri.path, "/xmlrpc.php")
  or starts_with(http.request.uri.path, "/phpmyadmin")
  or http.request.uri.path in {"/phpinfo.php" "/phpinfo" "/info.php" "/test.php"}
  or starts_with(http.request.uri.path, "/cgi-bin/")
  or starts_with(http.request.uri.path, "/vendor/phpunit/")
  or http.request.uri.path contains "/etc/passwd"
  or http.request.uri.path contains "/proc/self/environ"
)
```

## Notes

- This is a short, exact-prefix list. It is meant to drop obvious scanner probes, not to describe every bad path on the internet.
- Sensitive extensions are limited to files that should almost never be public (env files, keys, SQL dumps, editor swap files, Terraform state, logs, and simple backups). The rule does **not** block `.php`, `.zip`, `.json`, or `.yml` in the base set, because many real apps serve those.
- WordPress and phpMyAdmin paths use `starts_with` or an exact `in` set. Do not change these to `contains "wp-"` — see `addons/spa-vite.md`.
- If the zone is WordPress or WooCommerce, do not use this rule as-is. Follow `addons/wordpress.md`.
- Path traversal probes such as `/etc/passwd` are matched with `contains`, which is intentional.
