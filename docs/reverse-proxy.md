# Reverse proxy and TLS

wardend speaks plain HTTP. Official clients refuse an `http` server address (the web vault in a
browser needs a secure context), so a proxy has to terminate TLS in front of it. This page
shows a complete configuration for Caddy and for nginx and lists what the server expects from any
proxy.

The two examples were written from the server's code and checked against the proxies'
documentation. They were not run: there was no Caddy or nginx on the machine where this page was
written. Test yours with the checks at the end.

## What the server needs from the proxy

| Need | Detail |
| --- | --- |
| Public URL | `WARDEND_DOMAIN` is the `https://` address clients use. Every link the server builds comes from it. The `Host`, `X-Forwarded-Host` and `X-Forwarded-Proto` headers are not used for that, so they cannot change a link. |
| Upstream | Forward everything to the server's `WARDEND_LISTEN_ADDR` (`:8080` in the image, `127.0.0.1:8000` otherwise). |
| Client address | The server reads one header, `X-Forwarded-For` by default (`WARDEND_CLIENT_IP_HEADER` can name `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP` or `Fly-Client-IP`), and only from addresses listed in `WARDEND_TRUSTED_PROXIES`. Without that list, every client looks like the proxy and all of them share one rate limit. |
| WebSocket | `/notifications/hub` and `/notifications/anonymous-hub` must be allowed to upgrade. The server sends a ping every 15 seconds and closes a connection that sends nothing for 30 seconds, so the proxy's idle timeout only has to be longer than 15 seconds. |
| `Origin` | Pass the `Origin` header on unchanged. A WebSocket upgrade whose `Origin` is neither empty, nor `WARDEND_DOMAIN`'s origin, nor a browser extension or desktop app origin is refused. |
| Fetch metadata and cookies | Pass the `Sec-Fetch-*` request headers on unchanged (the admin panel uses them to refuse requests that another site or a script embeds or fetches). With an `https://` `WARDEND_DOMAIN` the server sets its cookies with a `__Secure-` name prefix, which browsers accept only over HTTPS: terminate TLS at the proxy, do not serve the public address over plain HTTP. Response headers (`Content-Security-Policy`, `Cross-Origin-Opener-Policy`, `Strict-Transport-Security`) come from the server; do not add duplicates. |
| Body size | Attachments up to `WARDEND_MAX_ATTACHMENT_SIZE` (100 MiB), file Sends up to `WARDEND_MAX_SEND_FILE_SIZE` (100 MiB) and imports up to `WARDEND_MAX_IMPORT_BODY` (64 MiB) are accepted by default. The proxy's limit must be at least as large as the largest of the values you use. |
| Path prefix | With `WARDEND_DOMAIN=https://example.com/vault` the server removes `/vault` itself. The proxy must forward the path unchanged, not strip it. |
| Connections | The server holds at most `WARDEND_HTTP_MAX_CONNECTIONS` (16384) open connections and answers 503 past that, health routes excepted. Behind a proxy these are the proxy's connections: one per WebSocket plus its keep-alive pool. Limit client connections at the proxy (nginx `worker_connections`, `limit_conn`; upstream `max_conns`) to stay below it, so the proxy queues or refuses clients before the server refuses the proxy. |
| Timeouts | The server allows 10 minutes to read a whole request (`WARDEND_HTTP_READ_TIMEOUT`), so a slow upload can take that long. No proxy timeout shorter than the slowest upload you want to allow should sit in front of it. |

The server takes the client address from the right of `X-Forwarded-For`, skipping every address in
`WARDEND_TRUSTED_PROXIES`, so a client cannot make up its own address by sending the header
itself. Ranges wider than `/8` are refused at startup.

## Caddy

A `Caddyfile` for a proxy on the same machine as the server, which listens on `127.0.0.1:8080`
(for example the container started with `-p 127.0.0.1:8080:8080`):

```caddyfile
vault.example.com {
	reverse_proxy 127.0.0.1:8080
}
```

Caddy obtains the certificate, sends `X-Forwarded-For` (it discards one that arrives from an
untrusted client), upgrades WebSocket connections without further configuration and applies no
request body limit by default.

Start the server with:

```sh
WARDEND_DOMAIN=https://vault.example.com
WARDEND_TRUSTED_PROXIES=127.0.0.1/32
```

If the server runs in a container whose port is published to the host, the connection reaches it
from the Docker bridge, not from `127.0.0.1`; see [Docker networks](#docker-networks).

## nginx

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 443 ssl;
    http2 on;                      # nginx 1.25.1 or newer; older: "listen 443 ssl http2;"
    server_name vault.example.com;

    ssl_certificate     /etc/ssl/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/vault.example.com/privkey.pem;

    # nginx's default is 1 MiB, which breaks attachments, file Sends and imports.
    client_max_body_size 128m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
    }
}

server {
    listen 80;
    server_name vault.example.com;
    return 301 https://$host$request_uri;
}
```

`X-Forwarded-For $remote_addr` replaces whatever the client sent. If another proxy or a CDN sits in
front of nginx, use `$proxy_add_x_forwarded_for` instead and list that proxy's addresses too in
`WARDEND_TRUSTED_PROXIES`. The default `proxy_read_timeout` of 60 seconds is enough for the
WebSocket because of the server's 15-second ping. `128m` leaves room above the 100 MiB default of
`WARDEND_MAX_ATTACHMENT_SIZE`; raise it if you raise that setting.

Start the server with `WARDEND_DOMAIN=https://vault.example.com` and
`WARDEND_TRUSTED_PROXIES=127.0.0.1/32`.

## Access logs

Some URLs carry a token in the query string, because a browser WebSocket and a plain download link
cannot send an `Authorization` header: `/notifications/hub?access_token=...` (an access token, valid
for two hours), the attachment download (`?token=`) and the Send file download (`?t=`). A proxy
that logs the full request line writes those tokens to its access log, which is often read by more
people than the proxy itself. Keep the query string out of the log.

For nginx, define a format without it and use it for the server (`$uri` is the path without the
query string; put the `log_format` in the `http` block):

```nginx
log_format wardend '$remote_addr - [$time_local] "$request_method $uri" '
                   '$status $body_bytes_sent "$http_user_agent"';

server {
    access_log /var/log/nginx/wardend.access.log wardend;
    # ...
}
```

For Caddy, delete the query from the logged URI:

```caddyfile
vault.example.com {
	log {
		format filter {
			wrap console
			fields {
				request>uri query {
					delete access_token
					delete token
					delete t
				}
			}
		}
	}
	reverse_proxy 127.0.0.1:8080
}
```

The same holds for an ingress controller, a load balancer and a CDN in front of the proxy: check
what they log. (These snippets were written from the proxies' documentation and not run.)

## Docker networks

Which address the server sees as the proxy depends on how the two are connected, so let the
server tell you. Start it with `WARDEND_TRUSTED_PROXIES` unset, send one request through the
proxy and read the log. It prints a warning once, naming the address:

```text
client IP header from an untrusted proxy address ignored; all clients behind it share one address for rate limits and logs. Add the proxy to WARDEND_TRUSTED_PROXIES if it is yours
```

with `"peer":"<address>"` in the same line. Put that address, or the network around it, in
`WARDEND_TRUSTED_PROXIES`. Private and loopback networks of up to `/8` are accepted. When the proxy
is a container on the same Compose network, give that network a fixed subnet so the setting does
not depend on what Docker picks:

```yaml
services:
  wardend:
    image: ghcr.io/janwelker/wardend:latest
    environment:
      WARDEND_DOMAIN: https://vault.example.com
      WARDEND_TRUSTED_PROXIES: 172.28.0.0/24
    volumes: ["wardend-data:/data"]
  caddy:
    image: caddy:2
    ports: ["80:80", "443:443"]
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy-data:/data
    # Caddyfile: reverse_proxy wardend:8080

networks:
  default:
    ipam:
      config:
        - subnet: 172.28.0.0/24

volumes:
  wardend-data:
  caddy-data:
```

Do not publish port 8080 of the server to other machines when it is only meant to be reached
through the proxy: anyone who can reach it directly can also send a forged `X-Forwarded-For` if
their address is inside the trusted range.

(This Compose file was not run either; only its structure was checked against the Compose
specification and the server's settings.)

## Check it

```sh
curl -I https://vault.example.com/alive
```

The answer must be `HTTP/2 200` (or `HTTP/1.1 200 OK`). With a path prefix, request
`https://example.com/vault/alive`. Then:

- Log in with the web vault, change something in a second client, and see whether it appears
  without a manual sync. That shows the WebSocket works; without it clients fall back to polling.
- Read the server log after a few requests. The warning above must not appear.
- Upload an attachment larger than 1 MiB. A `413` answer in the web vault means the proxy's body
  limit is too small.

More errors: [troubleshooting.md](troubleshooting.md). Every setting: [configuration.md](configuration.md).
