# Optional example only. Import existing phase entry points before apply,
# or this resource can overwrite rules already in the zone.
# Confirm with a human before applying to production.
#
# WARNING: the scanner-paths expression below blocks /wp-login, /wp-admin,
# /wp-includes, /wp-content, /wp-config, /wp-cron, /wp-json, and xmlrpc.
# It breaks WordPress and WooCommerce sites. Before applying, check whether
# the site is WordPress/WooCommerce; if it is, replace scanner-paths with
# addons.wordpress.scanner_paths_expression_wordpress from base/rules.json.
#
# Back up the Terraform state and the existing entry points before apply;
# see README.md in this directory.

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
  }
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Target zone ID. Do not commit real IDs if this directory is reused in a public repo."
}

resource "cloudflare_ruleset" "zone_custom_firewall" {
  zone_id     = var.cloudflare_zone_id
  name        = "Zone entry point for custom WAF rules"
  description = "Cloudflare WAF blueprint (custom rules)"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = [
    {
      ref         = "scanner-paths"
      description = "Scanner paths and sensitive extensions"
      expression  = <<-EOT
      ( http.request.uri.path.extension in {"env" "bak" "old" "orig" "swp" "sql" "key" "pem" "tfstate" "log"} or starts_with(http.request.uri.path, "/wp-login") or starts_with(http.request.uri.path, "/wp-admin") or starts_with(http.request.uri.path, "/wp-includes") or starts_with(http.request.uri.path, "/wp-content") or starts_with(http.request.uri.path, "/wp-config") or starts_with(http.request.uri.path, "/wp-cron") or starts_with(http.request.uri.path, "/wp-json") or http.request.uri.path in {"/xmlrpc.php" "/xmlrpc"} or starts_with(http.request.uri.path, "/xmlrpc.php") or starts_with(http.request.uri.path, "/phpmyadmin") or http.request.uri.path in {"/phpinfo.php" "/phpinfo" "/info.php" "/test.php"} or starts_with(http.request.uri.path, "/cgi-bin/") or starts_with(http.request.uri.path, "/vendor/phpunit/") or http.request.uri.path contains "/etc/passwd" or http.request.uri.path contains "/proc/self/environ" )
    EOT
      action      = "block"
      enabled     = true
    },
    {
      ref         = "dot-paths"
      description = "Block hidden dot-paths except well-known"
      expression  = <<-EOT
      ( http.request.uri.path contains "/." and not starts_with(http.request.uri.path, "/.well-known/") and not http.request.uri.path eq "/.well-known" )
    EOT
      action      = "block"
      enabled     = true
    },
    {
      ref         = "empty-user-agent"
      description = "Challenge empty User-Agent"
      expression  = <<-EOT
      ( http.user_agent eq "" and not cf.client.bot and not starts_with(http.request.uri.path, "/api/") and not http.request.uri.path eq "/api" and not starts_with(http.request.uri.path, "/webhooks/") and not http.request.uri.path eq "/webhooks" and not starts_with(http.request.uri.path, "/wc-api/") and not http.request.uri.path eq "/wc-api" and not starts_with(http.request.uri.path, "/wp-json/") and not http.request.uri.path eq "/wp-json" and not starts_with(http.request.uri.path, "/.well-known/") and not http.request.uri.path eq "/.well-known" )
    EOT
      action      = "managed_challenge"
      enabled     = true
    }
  ]
}

resource "cloudflare_ruleset" "zone_rate_limit" {
  zone_id     = var.cloudflare_zone_id
  name        = "Zone entry point for rate limiting rules"
  description = "Cloudflare WAF blueprint (rate limiting)"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules = [
    {
      ref         = "rate-limit-login-register"
      description = "Rate limit login and register"
      expression  = <<-EOT
      ( http.request.uri.path in {"/login" "/login/" "/register" "/register/"} and not cf.client.bot )
    EOT
      action      = "block"
      enabled     = true
      ratelimit = {
        characteristics     = ["cf.colo.id", "ip.src"]
        period              = 10
        requests_per_period = 5
        mitigation_timeout  = 10
      }
    }
  ]
}
