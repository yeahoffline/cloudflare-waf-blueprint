# Optional Terraform example

This example shows how the base rules can be declared with the `cloudflare_ruleset` resource. It is not applied by default.

Official docs: [WAF custom rules](https://developers.cloudflare.com/terraform/additional-configurations/waf-custom-rules/) and [rate limiting rules](https://developers.cloudflare.com/terraform/additional-configurations/rate-limiting-rules/).

## Warnings

- Terraform assumes it owns the zone phase entry point. If the zone already has custom or rate-limit rules, import them first (Cloudflare documents `cf-terraforming`) or this configuration can destroy them on apply.
- Confirm the plan with a human before applying to a production zone.
- Copy expressions from `../../base/rules.json` if this example has drifted.
- Required token permission: Zone WAF Write. The provider is pinned with `required_providers` (`cloudflare/cloudflare`, `~> 5.0`) in `rulesets.tf`.
- **WordPress/WooCommerce:** the scanner-paths expression in `rulesets.tf` blocks `/wp-admin`, `/wp-content`, `/wp-json`, `/wp-cron`, and xmlrpc. For WordPress or WooCommerce sites, replace it with `addons.wordpress.scanner_paths_expression_wordpress` from `../../base/rules.json` before planning.

## Backup and rollback

1. **State backup:** before the first `apply`, copy the state file (`cp terraform.tfstate terraform.tfstate.before-waf-blueprint`) or note the remote state version. If the phase entry points already exist in the zone, also save the result of `GET /zones/{zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint` and `GET /zones/{zone_id}/rulesets/phases/http_ratelimit/entrypoint` (dashboard export or API) and show it to the human.
2. **Plan:** run `terraform plan -out=waf-blueprint.tfplan` and show the full plan to the human. Check that no existing rule is destroyed or replaced. Apply only after an explicit yes: `terraform apply waf-blueprint.tfplan`.
3. **Revert:** restore the previous configuration (revert the blueprint rules in git or remove the blueprint resources from the configuration), run `terraform plan`, show it, and apply after a yes. If Terraform state is broken, restore the copied state file first. As a last resort, restore the saved entry point responses through the API or dashboard.
