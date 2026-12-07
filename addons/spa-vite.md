# Add-on: SPA and Vite

- **Default:** already followed by the base rules (guidance)
- **Extra custom-rule slot:** no

Frontend builds (Vite, webpack, and similar) often emit hashed filenames such as `url-CZoJwp-5.js`. A rule that uses `http.request.uri.path contains "wp-"` can match that hash, block the asset, and break the site after a deploy.

## What to do

- Keep the base scanner rule. It uses `starts_with` on exact prefixes such as `/wp-login` and `/wp-admin`, not a substring match on `wp-`.
- Never "improve" the scanner rule by adding `contains "wp-"` or `contains "wp-"`.
- If you write a tighter custom rule, match a full path segment or a prefix with a slash (`/wp-admin`, `/wp-login`), not a bare token.
- This add-on does not change `base/rules.json`.
