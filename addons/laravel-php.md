# Add-on: Laravel and PHP

- **Default:** off
- **Extra custom-rule slot:** 1 (optional)
- **Ref:** `php-extensions`
- **Tiers:** works on Free, Pro, and Business

The base scanner rule does **not** block `.php` files, so a normal Laravel front controller at `/index.php` keeps working. Use this add-on only when you are sure the app has no other public PHP scripts (`/index.php` and `/index.php/...` only, which covers many Laravel and Livewire setups).

## Expression

```
(
  http.request.uri.path.extension in {"php" "php7" "php8" "phtml" "phar"}
  and not http.request.uri.path in {"/index.php"}
  and not starts_with(http.request.uri.path, "/index.php/")
)
```

- **Action:** Block (`block`)
- **Phase:** `http_request_firewall_custom`

## Laravel paths to check

| Path | What it is | Base + this add-on |
| --- | --- | --- |
| `/login`, `/register` | Default auth routes in Laravel starter kits (Breeze, Jetstream, Fortify) | Covered by the base login rate limit. Adjust if the app uses other paths. |
| `/forgot-password`, `/reset-password`, `/reset-password/{token}` | Default password-reset routes in current Laravel starter kits | Not in base. The Pro and Business tiers include a password-reset rate limit with these paths (enabled in the tier files). |
| `/password/reset` | Older Laravel auth scaffolding | Included in the paid-tier password-reset paths (enabled in the tier files). |
| `/livewire/`, e.g. `/livewire/update` | Livewire AJAX endpoint | Not matched by the base rules. Do not add a rate limit here: Livewire sends many requests per page interaction. |
| `/storage/` | Public files via `php artisan storage:link` (`public/storage` → `storage/app/public`) | Not matched. Do not block. |
| `/vendor/` | Composer dependencies. Laravel serves assets from `public/`, not from `vendor/`. The base scanner blocks only `/vendor/phpunit/`. | Keep it that way; do not broaden to all of `/vendor/` without checking. |
| `/build/`, `/js/`, `/css/` | Compiled frontend assets (Vite) | Not matched. |

## Notes

- If you have other entry points (`/health.php`, a real `/xmlrpc.php` you meant to keep, a plugin script), add them to the exception list or do not enable this rule.
- Leave this off on WordPress. WordPress serves many `.php` paths on purpose.
- You can still use the base scanner rule. This add-on only tightens PHP extensions.
- Do not enable this and the WordPress add-on on the same zone.
- The base dot-path rule blocks `/.env`. Laravel must never serve `.env` from `public/` anyway; this just stops the probes at the edge.
