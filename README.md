# squiddrop

A tiny self-hosted **one-time file drop**: upload a file, get an unguessable
link, and the file is **deleted the moment it's downloaded**. A time limit
always applies as a backstop, so nothing lingers if a link is never used.

- **Burn after download** — the file is removed as soon as it's fetched
  (configurable: allow N downloads instead of 1).
- **Expiry** — every drop has a TTL; a reaper deletes anything uncollected.
- **Split surfaces** — uploading/managing is **admin-only and restricted to
  private networks**; the public only ever sees the download link. There is no
  public write path.
- **Optional password** per file (bcrypt-hashed).
- Single small Ruby/Sinatra app, SQLite for metadata, files on disk. No external
  services.

## How the burn is race-safe

A download slot is taken with a single conditional `UPDATE … WHERE
download_count < max_downloads`, so two simultaneous requests can never both
receive the file. The blob is streamed through a Rack body whose `close` (always
called, even on client disconnect) deletes it once the last slot is used.

## Run it

```sh
cp .env.example .env
# edit .env: set SQUIDDROP_ADMIN_TOKEN and SQUIDDROP_SESSION_SECRET
docker compose up -d --build
```

Or without Docker:

```sh
bundle install
SQUIDDROP_ADMIN_TOKEN=... SQUIDDROP_SESSION_SECRET=... bundle exec puma -C config/puma.rb
```

Then open the app from a machine on an allowed network (see
`SQUIDDROP_ADMIN_ALLOW_CIDRS`), sign in with the admin token, and upload.

## Configuration (environment)

| Variable | Default | Purpose |
|---|---|---|
| `SQUIDDROP_ADMIN_TOKEN` | — (required) | Token for the upload/manage UI. |
| `SQUIDDROP_SESSION_SECRET` | random each boot | Signs the admin session cookie. Set it so sessions survive restarts. |
| `SQUIDDROP_BASE_URL` | derived from request | Base used to build share links, e.g. `https://drop.example.com`. |
| `SQUIDDROP_MAX_SIZE_MB` | `2048` | Max upload size. |
| `SQUIDDROP_DEFAULT_TTL` | `7d` | Default expiry (`90s`/`15m`/`6h`/`7d`/`2w`/seconds). |
| `SQUIDDROP_ADMIN_ALLOW_CIDRS` | private ranges | Networks allowed to reach the admin surface at all. |
| `SQUIDDROP_DATA_DIR` | `/data` | Where blobs + the SQLite DB live. |
| `PORT` | `8080` | Listen port. |

## Deploying behind a reverse proxy

Expose **only** the `GET`/`POST /d/...` paths publicly (that's the download
page). Keep `/`, `/login`, `/upload`, `/revoke/*` reachable only from your
private network — the app also enforces this via `SQUIDDROP_ADMIN_ALLOW_CIDRS`,
checked against the real TCP peer (it deliberately does **not** trust
`X-Forwarded-For` for the admin gate, so don't route admin traffic through a
proxy that rewrites the source address).

## License

MIT — see [LICENSE](LICENSE).
