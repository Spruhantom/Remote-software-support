# Nginx edge protection

TomOS Remote Support ships a reference Nginx edge configuration at
`deploy/nginx/nginx.conf`. It applies limits before requests reach Axum.

## What is enforced

The shared-memory zones are shared by all Nginx workers on one host.

| Control | Limit | Burst / ceiling |
|---|---:|---:|
| Global API request rate | 120 requests/second per virtual host | 240 queued excess requests |
| Per-client API rate | 15 requests/second per source IP | 30 excess requests |
| Global authentication rate | 60 requests/second per virtual host | 60 excess requests |
| Per-client authentication rate | 10 requests/minute per source IP | 5 excess requests |
| Concurrent connections per IP | — | 30 |
| Concurrent connections globally | — | 1,000 |

The authentication rule covers login, MFA enrolment, MFA confirmation and MFA recovery. Nginx returns HTTP 429 when a request limit is exceeded. The API's per-account lockout remains enabled as a separate control.

The global key is the configured virtual-host name, so all clients reaching that host share the same global budget. The per-IP key is the network peer address observed by Nginx.

## Install

1. Install Nginx and Certbot for your Linux distribution.
2. Point the DNS record for your support hostname at this server.
3. Obtain a TLS certificate, for example:

   ```sh
   sudo certbot certonly --nginx -d remote.example.com
   ```

4. Copy `deploy/nginx/nginx.conf` to `/etc/nginx/nginx.conf`.
5. Replace every `remote.example.com` value with your real hostname. Confirm the certificate paths match Certbot's output.
6. Keep the API bound to loopback:

   ```env
   TOMOS_API_BIND=127.0.0.1:8080
   ```

7. Start the API, validate the proxy configuration and reload Nginx:

   ```sh
   sudo nginx -t
   sudo systemctl reload nginx
   ```

8. Permit inbound TCP 80 and 443 only. Do not expose TCP 8080 or PostgreSQL 5432 publicly.

The reference file logs the HTTP method and URI path, not query strings or request bodies. Never add Authorization headers, passwords, MFA codes, recovery codes or request bodies to access logs.

## Reverse-proxy and network boundaries

- This file assumes Nginx is the public-facing edge and sees the real client IP directly. It deliberately overwrites `X-Forwarded-For` with `$remote_addr`.
- If a trusted load balancer or CDN sits in front of Nginx, configure Nginx's real-IP module with only that provider's published source ranges. Never trust arbitrary client-supplied `X-Forwarded-For` values.
- Do not put the API on a public interface behind a proxy that can be bypassed. Keep it on loopback or a private container/network interface.
- If Nginx is deployed on several hosts, each host has its own shared-memory counters. These limits are not a distributed global quota. Put a shared rate-limiting gateway/WAF in front of a multi-node deployment if a fleet-wide cap is required.
- Tune the global values to expected concurrent technician usage. Very low global limits can reject legitimate traffic during a busy support period.
- Nginx rate limiting is not a replacement for account lockout, MFA, bot mitigation, firewall rules or monitoring.

## Operations

Monitor HTTP 429 rates, upstream 5xx responses and Nginx error logs. Repeated 429 responses from a single source may indicate abuse, but NAT gateways can cause many legitimate users to share one IP. Adjust the per-IP limits only after reviewing real traffic.

The supplied values are conservative starting defaults, not a capacity guarantee or a substitute for a load test. Re-test after changing Nginx versions or the deployment topology.
