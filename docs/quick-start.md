# Quick start on your own machine

This page gets wardend running on one computer, with a web vault you open in a browser, and
ends with you logged in. It is for trying it out, not for a server other people use. For that, read
[reverse-proxy.md](reverse-proxy.md) next.

wardend is a young project and has not been audited. Do not put secrets you cannot lose into it
before you have read [SECURITY.md](../SECURITY.md) and set up [backups](backup.md).

## Start the server

With Docker (the image contains the web vault):

```sh
docker run -d --name wardend \
  -v wardend-data:/data \
  -p 127.0.0.1:8080:8080 \
  -e WARDEND_DOMAIN=http://localhost:8080 \
  -e WARDEND_SIGNUPS_ALLOWED=true \
  ghcr.io/janwelker/wardend:latest
```

`-p 127.0.0.1:8080:8080` makes the server reachable from this machine only. The image listens on
port 8080 inside the container. `WARDEND_DOMAIN` must be the address you type in the browser;
`http` is accepted only for `localhost`, `*.localhost` and loopback addresses. The hardening flags
(`--read-only`, `--cap-drop=ALL` and the others) of the [README](../README.md#quick-start) are
left out here to keep the command short; use them for anything that stays.

The Docker commands on this page were checked against the `Dockerfile` but not run.

Without Docker, from a checkout of the repository (Go, see `go.mod` for the version). A plain
binary has no web vault, so download the one the image uses and point `WARDEND_WEB_VAULT_DIR` at
it:

```sh
make build
curl -LO https://github.com/dani-garcia/bw_web_builds/releases/download/v2026.10.1/bw_web_v2026.10.1.tar.gz
echo "354de9056c871e48db84975985e7d57c111ac6537bd4e4720488019e8638060f  bw_web_v2026.10.1.tar.gz" | sha256sum -c
tar xzf bw_web_v2026.10.1.tar.gz
mkdir -p data
WARDEND_DOMAIN=http://localhost:8080 WARDEND_LISTEN_ADDR=127.0.0.1:8080 \
WARDEND_DATA_DIR=./data WARDEND_WEB_VAULT_DIR=./web-vault \
WARDEND_SIGNUPS_ALLOWED=true ./bin/wardend
```

(The version and checksum are the ones in the `Dockerfile`; if they differ there, use those.)
The server logs one JSON line, `"msg":"listening"`, when it is ready, and keeps running in that
terminal.

## Check that it is up

```sh
curl -i http://localhost:8080/alive
```

The answer is `HTTP/1.1 200 OK`. Opening `http://localhost:8080/` in a browser shows the web
vault; if you get `404 Not Found` instead, the server found no web vault, see
[troubleshooting.md](troubleshooting.md).

## Create your account and log in

1. Open `http://localhost:8080/` and choose **Create account**.
2. Enter your e-mail address (it does not have to exist; no mail is sent while SMTP is not
   configured), a master password and, if you like, a hint. The master password is not stored on
   the server and cannot be recovered: if you forget it, the vault cannot be read.
3. Log in with the same e-mail and master password.

Signing up works only because `WARDEND_SIGNUPS_ALLOWED=true` is set. Open registration is off by
default.

What was checked for this page: with the binary commands above the server answers `/alive` with
200 and serves the web vault index at `/`, and an account can be registered and logged in over
`http://localhost` through the server's API with the project's test client. The clicks in a
browser were not run.

## Turn registration off again

Stop the server and start it again without `WARDEND_SIGNUPS_ALLOWED` (or with `false`). With
Docker the container has to be recreated, because environment variables cannot be changed on a
running container:

```sh
docker rm -f wardend
docker run -d --name wardend \
  -v wardend-data:/data \
  -p 127.0.0.1:8080:8080 \
  -e WARDEND_DOMAIN=http://localhost:8080 \
  ghcr.io/janwelker/wardend:latest
```

The volume `wardend-data` keeps your account.

## What works over plain `http://localhost` and what does not

- The web vault in a browser is expected to work, because browsers treat `localhost` as a secure
  context (not tried in a browser for this page).
- The official command line client refuses an `http` server address ("Insecure URL not allowed.
  All URLs must use HTTPS."), and the browser extension and the mobile apps expect `https` too.
  To use them you need TLS in front of the server: [reverse-proxy.md](reverse-proxy.md).

## Next

- [reverse-proxy.md](reverse-proxy.md): put it behind HTTPS so every client works.
- [backup.md](backup.md): what to copy, and how to restore.
- [configuration.md](configuration.md): every setting.
- [troubleshooting.md](troubleshooting.md): the first errors.
