# Add-on: Hosting ASN challenge (risky, off by default)

- **Default:** off
- **Risky:** yes
- **Extra custom-rule slot:** 1
- **Ref:** `hosting-asn-challenge`
- **Action:** Managed Challenge (`managed_challenge`)

Do not enable this in the base set. Challenging "major hosting providers" will also challenge CI systems, server-side webhooks, uptime checks, and APIs that run on those networks (for example DigitalOcean, OVH, Hetzner, or Linode).

## Expression

```
(
  ip.src.asnum in {0}
  and not cf.client.bot
)
```

The `0` ASN is an intentional placeholder and is not a real provider. Replace the set with ASNs you have seen in **your** Security Events or origin logs, and only after the human has reviewed the list.

Keep `and not cf.client.bot`. Consider also excluding `/api` and `/webhooks` if those paths are called from cloud hosts (see `addons/api-webhooks.md`).

If you cannot name the ASNs from your own traffic, leave this add-on off.
