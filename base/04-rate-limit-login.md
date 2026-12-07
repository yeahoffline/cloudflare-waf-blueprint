# Rate limit login and register

- **Name:** Rate limit login and register
- **Action:** Block (`block`)
- **Phase:** `http_ratelimit`
- **Default:** enabled (base)
- **Ref:** `rate-limit-login-register`
- **Limit:** 5 requests per 10 seconds, per IP (`ip.src`, plus the required `cf.colo.id` characteristic)
- **Mitigation timeout:** 10 seconds (the Free-plan maximum)

## Expression

```
(
  http.request.uri.path in {"/login" "/login/" "/register" "/register/"}
  and not cf.client.bot
)
```

## Notes

- **Change the paths** so they match the app (`/auth/login`, `/account/signin`, `/wp-login.php`, and so on). The defaults are only `/login` and `/register`, with optional trailing slashes.
- On the Free plan, a rate-limit expression may use **Path** and **Verified Bot** only. It cannot filter on `http.request.method`. That means GET requests to these exact paths also count. If the login page loads many subresources under the same exact path, loosen the limit or narrow the path list.
- On Business or Enterprise you may add `and http.request.method eq "POST"`.
- `and not cf.client.bot` keeps verified bots out of the counter (Cloudflare also warns that rate-limiting verified bots can affect SEO).
- The counter is per IP, not global. A shared office NAT can hit the cap. A distributed guesser can stay under 5 requests / 10 seconds / IP. This rule is for aggressive sources, not every attack.
- Free allows only **one** rate-limit rule. If the zone already has one, do not overwrite it without asking.
