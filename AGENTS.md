# Agent instructions for the Cloudflare WAF blueprint

This file is for an AI agent (or a human following the same steps) that has been asked to apply the rules in this repository to a Cloudflare zone.

Language: English only.

## Hard rules

1. **Confirm with the human before applying anything to a production zone.** Show the zone name, the plan, the rules you will add or change, and any existing rules that will remain. Wait for an explicit yes for that zone. A general "set this up" is not approval to change production.
2. **Do not use `PUT` on a phase entry point unless you have first read the existing rules and included them in the body.** A `PUT` to `/zones/{zone_id}/rulesets/phases/{phase}/entrypoint` replaces the entire ruleset. Terraform has the same trap: a `cloudflare_ruleset` resource for a phase entry point wants exclusive control of that phase. Import or merge first.
3. **Do not create, rotate, or paste API tokens or account credentials in chat.** Ask the human to create a least-privilege token in the dashboard (or to connect the official Cloudflare MCP with OAuth) and to store the token in a secret field or environment variable.
4. **Do not call Cloudflare unless the human asked you to apply or inspect rules for a named zone.** This repository is the source of rules; reading or writing a live zone is a separate, confirmed step.
5. Start from the **base rules**. Add a paid tier or add-ons only when the human has chosen them for that project. **Exception: WordPress/WooCommerce.** The base `scanner-paths` rule blocks `/wp-login`, `/wp-admin`, `/wp-includes`, `/wp-content`, `/wp-config`, `/wp-cron`, `/wp-json`, and xmlrpc. For a WordPress or WooCommerce site, replace its expression with `scanner_paths_expression_wordpress` (WordPress add-on) and point the login rate limit at `wp-login.php`.
6. **Before applying, ask whether the site is WordPress or WooCommerce.** Do not assume. If it is, the WordPress scanner expression is mandatory (see `addons/wordpress.md`).
7. **Back up before changing anything.** Before the first write, `GET` both phase entry points (custom and rate limit), save the full responses to files, and show them to the human. See [Backup and rollback](#backup-and-rollback).
8. Prefer a **staging or non-production zone first**. The Free, Pro, and Business plans cannot use the `log` action (that action is Enterprise). When `log` is not available, a staging zone is the dry run.

## Source of truth

- Machine-readable base rules (Free): [`base/rules.json`](base/rules.json)
- Paid tiers: [`tiers/rules-pro.json`](tiers/rules-pro.json), [`tiers/rules-business.json`](tiers/rules-business.json)
- Human-readable rule files: [`base/`](base/)
- Add-ons: [`addons/`](addons/)
- Local validation (no network): `python3 scripts/validate-expressions.py`

`base/rules.json` uses Cloudflare API field names (`description`, `action`, `expression`, `ratelimit`). Actions are `block` and `managed_challenge`.

**Not API fields:** the blueprint keys `notes`, `replaces`, and `tier`, and any other metadata key (`slots_*`, `enabled_by_default`, `must_stay_reachable`, and so on), are documentation. In both `base/rules.json` and `tiers/rules-*.json`, remove `notes` and `replaces` from every rule (and other non-rule keys at the top level, such as `addons` in `base/rules.json`) before you send it to the API. Send only the rule fields the Rulesets API accepts: `action`, `action_parameters`, `expression`, `description`, `enabled`, `ratelimit`.

## Before you apply

1. Identify the zone (name or zone ID) and its plan (Free, Pro, Business, Enterprise). If you cannot see the plan, ask.
2. On Free, stay within 5 custom rules and 1 rate-limit rule. The base set uses 3 custom slots and the 1 rate-limit slot, and leaves 2 custom slots free.
3. Ask which add-ons apply (WordPress, Laravel/PHP, extra webhook paths, country list, and so on). Do not guess.
4. Adjust login and register paths in the rate-limit rule so they match the app. The defaults are `/login` and `/register` only.
5. Run `python3 scripts/validate-expressions.py` on the copy you will apply.
6. Read the existing `http_request_firewall_custom` and `http_ratelimit` phase entry points (see below), save both responses as the backup, and show the human the backup and a merge plan.
7. Confirm whether the site is WordPress or WooCommerce (hard rule 6).

## Pick the tier (detect the zone plan)

Machine-readable sources per tier:

| Tier | File | Zone plans |
| --- | --- | --- |
| Free | [`base/rules.json`](base/rules.json) | `free` |
| Pro | [`tiers/rules-pro.json`](tiers/rules-pro.json) | `pro` |
| Business | [`tiers/rules-business.json`](tiers/rules-business.json) | `business`, `enterprise` |

1. Read the zone: `GET /client/v4/zones/{zone_id}` and look at `result.plan.legacy_id`. Its values are `free`, `pro`, `business`, `enterprise`. Needs **Zone: Read**.
2. If `plan.legacy_id` is missing, ask the human which plan the zone is on. Do not use the zone subscription endpoint; it needs billing permissions, which this job does not request. Do not guess a paid tier.
3. Map: `free` → Free; `pro` → Pro; `business` or `enterprise` → Business.
4. Tell the human the detected plan and the tier file you propose. Confirm before applying.
5. Upgrading a zone that already has the Free base: keep the 3 base custom rules. **Update** the existing login/register rate-limit rule to the tier version (expression and thresholds) instead of adding a second login rule. Then add the tier's extra rate-limit rules if the human agrees.

Plan limits that decide what is allowed (see [`tiers/README.md`](tiers/README.md)):

- Custom rules: Free 5, Pro 20, Business 100.
- Rate-limit rules: Free 1, Pro 2, Business 5.
- Rate-limit expression with request method (`http.request.method`): Business and Enterprise only. Pro cannot use it, so the Pro login rule is path-based.
- Rate-limit period / mitigation: Free 10 s / 10 s; Pro up to 1 min / 1 h; Business up to 10 min / 1 day.

## Managed rulesets (paid tiers)

Managed rulesets are deployed by adding an `execute` rule to the zone entry point of phase `http_request_firewall_managed`:

- Cloudflare Managed Ruleset ID: `efb7b8c949ac4650a09736fc376e9aee` (Pro and above). Deploy with default actions.
- Cloudflare OWASP Core Ruleset ID: `4814384a9e5d4991b9815dcfc25d2f1f` (Pro and above). Optional, off by default.

Steps:

1. `GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_managed/entrypoint` and check which managed rulesets are already executed.
2. If the Cloudflare Managed Ruleset is not deployed, add it with `POST /client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules` and body `{"action":"execute","action_parameters":{"id":"efb7b8c949ac4650a09736fc376e9aee"},"expression":"true","description":"Execute the Cloudflare Managed Ruleset"}`. If the entry point does not exist (`404`), create it with `POST /client/v4/zones/{zone_id}/rulesets`.
3. Do not `PUT` the managed entry point unless the body contains all existing execute rules plus the new one.
4. Enable OWASP only if the human asks. Use the conservative settings in the tier file (PL1, score threshold 60, Managed Challenge).

Docs: https://developers.cloudflare.com/waf/managed-rules/deploy-api/ and https://developers.cloudflare.com/waf/managed-rules/reference/owasp-core-ruleset/configure-api/

## (a) Cloudflare API

Docs: [Create a custom rule via API](https://developers.cloudflare.com/waf/custom-rules/create-api/), [Create a rate limiting rule via API](https://developers.cloudflare.com/waf/rate-limiting-rules/create-api/), [Rulesets API](https://developers.cloudflare.com/ruleset-engine/rulesets-api/).

### Token (least privilege)

Create a token at the Cloudflare API tokens page. Scope it to the target zone(s) when the dashboard allows, not to every zone in the account.

Minimum permissions:

- **Zone: Read** — list zones and confirm you have the right one
- **Zone WAF: Edit** (API name: `Zone WAF Write`) — custom rules and rate-limit rules at zone level

Do not request account-level WAF, Users, or billing permissions for this job.

Pass the token as `Authorization: Bearer $CLOUDFLARE_API_TOKEN`. Never print it.

### Read, then add (do not replace)

Custom rules live in the zone phase entry point for `http_request_firewall_custom`. Rate-limit rules live in `http_ratelimit`.

1. Resolve `ZONE_ID` with `GET /client/v4/zones?name={example.com}`.
2. Read existing custom rules:

   `GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`

   A `404` means the entry point does not exist yet. A `200` returns the ruleset `id` and the current `rules` array. Keep every existing rule.
3. Read existing rate-limit rules the same way, with phase `http_ratelimit`.
4. Compare descriptions and expressions with `base/rules.json`. Skip a blueprint rule that is already present (same description or clearly the same expression). Do not delete or rewrite an existing rule unless the human asked you to replace it.
5. If the custom entry point **does not exist**, create it once with `POST /client/v4/zones/{zone_id}/rulesets` and a `rules` array that contains only the base custom rules (`kind`: `zone`, `phase`: `http_request_firewall_custom`).
6. If the entry point **exists**, add missing base rules one at a time with:

   `POST /client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules`

   That appends a rule. It does not wipe the list. Repeat for `http_ratelimit` (Free allows only one rate-limit rule — if one already exists, stop and ask the human whether to change it).
7. Use `PUT /client/v4/zones/{zone_id}/rulesets/phases/{phase}/entrypoint` only when the human has approved a full replacement **and** the body includes the merged list of existing rules plus the new ones. If you omit an existing rule, it is deleted.

Validate before writing (dry run):

- The Rulesets API accepts `?dry_run=true` on supported `POST`, `PUT`, `PATCH`, and `DELETE` operations. A dry run checks expression syntax, fields, actions, permissions, plan entitlements, and quotas, and does not create, update, or publish anything. See [Validate rule changes before deployment](https://developers.cloudflare.com/ruleset-engine/rulesets-api/dry-run/). Send each planned write with `dry_run=true` first, and show the result to the human.
- **Soft start:** for rules whose action is `block` (scanner, dot-paths, rate limits), consider deploying them first with `"action": "managed_challenge"` on a production zone, review Security Events for a day or two, then switch to `block` once the human agrees. For rate limiting rules on Free, Pro, and Business, a challenge action requires `"mitigation_timeout": 0` in `ratelimit`.
- Enterprise: you may also create rules first with `"action": "log"`, watch Security Events, then switch to `block` or `managed_challenge`. `log` is not available on Free, Pro, or Business.

After a successful apply, tell the human to watch Security Events and to keep ACME (`/.well-known/`) and login paths in mind.

## (b) Official Cloudflare MCP server

There is **no dedicated WAF or rulesets MCP server**. The [official Cloudflare API MCP server](https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/) at `https://mcp.cloudflare.com/mcp` can still do this job, because it can call the entire Cloudflare API (including zone rulesets and phase entry points) through its Code Mode tools.

Tools: `search` (local OpenAPI spec only, no API calls), `execute` (authenticated `cloudflare.request()`), `docs`, and `whoami`. Product-specific MCP servers in that catalog (docs, browser, CASB, and so on) do not replace this for WAF.

Connection: the human signs in with OAuth (preferred) or provides an API token as a bearer secret, not in chat. Grant only the same least-privilege permissions as above. OAuth starts with limited read scopes; if a write call returns `insufficient_scope`, ask the human to approve the prompt or reconnect with Zone WAF edit access. Do not treat `GET /user/tokens/verify` failures on an OAuth session as a broken connection (see the MCP docs).

Steps inside MCP, after the human has confirmed the zone:

1. `whoami` and, if needed, `GET /zones?name=...` via `execute` to get the zone ID.
2. `search` the spec for `/zones/{zone_id}/rulesets` and the phase `entrypoint` operations if you need the exact schema.
3. `execute` the same read-then-POST flow as in section (a). Show the current entry point rules to the human before any write.
4. Never `PUT` the entry point without a merged rule list and an explicit yes.

If the official MCP is not connected, do not scrape cookies or call `api.cloudflare.com` with a pasted token unless the human has already set that token in the environment for this task. Fall back to giving them the dashboard steps in the README, or the API requests in section (a) for them to run.

## (c) Terraform (optional)

Official examples: [WAF custom rules with Terraform](https://developers.cloudflare.com/terraform/additional-configurations/waf-custom-rules/) and [rate limiting rules with Terraform](https://developers.cloudflare.com/terraform/additional-configurations/rate-limiting-rules/). A starter file lives in [`examples/terraform/`](examples/terraform/).

Use one `cloudflare_ruleset` resource per zone per phase (`kind = "zone"`, phases `http_request_firewall_custom` and `http_ratelimit`). Copy expressions from `base/rules.json`.

**Existing rulesets:** Terraform assumes it owns the phase entry point. If the zone already has custom or rate-limit rules, import them first (Cloudflare documents `cf-terraforming` for this) or the next apply may destroy them. Same confirmation rule as above: show the plan and wait for a yes before applying to production.

Required token permission: **Zone WAF Write**. Pin the provider version and review the plan.

## Backup and rollback

Before the first write in a zone:

1. `GET /client/v4/zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint`
2. `GET /client/v4/zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint`
3. Save both full responses (including `404` bodies) to files, for example `backup-<zone>-custom-<timestamp>.json` and `backup-<zone>-ratelimit-<timestamp>.json`, outside this repository. Do not commit them.
4. Show both responses to the human, together with the list of rules you plan to add or change, and wait for the explicit yes.

Keep a list of every rule you add or change in this run (ruleset ID, rule ID returned by the API, ref, old values for changed rules).

Rollback (only after the human agrees):

- **Rules added in this run:** set them to `"enabled": false` (`PATCH /client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}`), or delete them (`DELETE /client/v4/zones/{zone_id}/rulesets/{ruleset_id}/rules/{rule_id}`).
- **Rules changed in this run:** restore the previous `expression`, `action`, `enabled`, and `ratelimit` values from the backup.
- **Full restore:** restore a phase entry point from the backup with `PUT /client/v4/zones/{zone_id}/rulesets/phases/{phase}/entrypoint`, using the saved `rules` array. This replaces the whole entry point, so it also removes any rule someone else added after the backup. Compare first.
- After rollback, `GET` both entry points again and show the human that they match the backup (or the expected state).

## After applying

- Confirm the new rules appear in the dashboard or in a fresh GET of both entry points.
- Ask the human to watch Security Events for false positives (ACME, logins, APIs, admin paths).
- Do not enable the hosting-ASN or country add-ons unless the human supplied the countries or ASNs and accepted the risk.
