# Standalone HotSpot authorization service (`hotspotd`)

Single Go process, SQLite only. Three architectures are provided:
**linux/amd64** for CHR/x86 Docker, **linux/arm64** for ARM64 RouterOS and
**linux/arm/v7** for ARM32 RouterOS. Multi-architecture manifests are not
published; build or load one archive per host. RADIUS remains the source of
truth for access, quotas and CoA/Disconnect. NetFlow is optional analytics and
is never used for billing.

## What runs inside

| Port | Protocol | Purpose |
|------|----------|---------|
| 8080 | HTTP | Guest portal, public API, SMS webhooks, `/healthz`, `/readyz` |
| 8081 | HTTP | Setup wizard and admin UI (keep on localhost/LAN) |
| 1812 | UDP | RADIUS authentication |
| 1813 | UDP | RADIUS accounting |
| 3799 | UDP | RADIUS CoA / Disconnect |
| 5060 | UDP/TCP | Incoming SIP INVITE (authorization by call) |
| 5061 | TCP | Reserved for SIP TLS |
| 2055 | UDP | NetFlow-lite (disabled by default) |
| 9090 | HTTP | Prometheus metrics (keep on localhost/LAN) |

Incoming-call authorization is primary and SMS is the fallback. The priority is
switchable in **Настройки**. Outbound SIP calls are disabled by design.

The admin UI defaults to a dark theme; the ☀/☾ button switches to light and the
choice is stored in the browser. It also includes:

- **Настройки** — default plan for SMS/call auth and the “block random MAC”
  option (enabled by default).
- **Тарифы** — daily traffic reset at a chosen time, post-limit throttle
  speeds, and a QoS parent queue name.
- **Пользователи** — phone number, current plan/quota, change plan, add
  traffic/time, set speed, reset quota.
- **HTTPS** — self-signed certificate on ports 8443 (portal) and 8444 (admin);
  a valid certificate/key can be installed in **TLS**.
- **Ожидают** — manual approval queue for SMS, incoming-call and manual requests.
- **Коды** — recent OTP codes with recipient, status and delivery error, so an
  administrator can dictate a code when no SMS gateway is available.
- **SMS** — delivery log with recipient number, message text (including the OTP
  code), status, attempts and the last error, even when no gateway is configured.
- **Шаблон** — reads/writes `login.html` in a RouterOS `hotspot` directory mounted
  into the container (`HOTSPOT_HTML_DIR`).

## Build

From the repository root:

```bash
# CHR / x86_64
docker build --platform linux/amd64 \
  -f deploy/standalone/Dockerfile \
  -t hotspot-auth:standalone-amd64 .

# ARM64 RouterOS
docker build --platform linux/arm64 \
  -f deploy/standalone/Dockerfile \
  -t hotspot-auth:standalone-arm64 .

# ARM32 RouterOS (ARMv7)
docker build --platform linux/arm/v7 \
  -f deploy/standalone/Dockerfile \
  -t hotspot-auth:standalone-arm32 .
```

One architecture is built at a time; no multi-arch manifest is published.
Prebuilt Docker-loadable archives are provided:

```bash
docker load -i dist/hotspot-auth-standalone-amd64.tar  # CHR
docker load -i dist/hotspot-auth-standalone-arm64.tar  # ARM64 RouterOS
docker load -i dist/hotspot-auth-standalone-arm32.tar  # ARM32 RouterOS
```

RouterOS container examples are in `deploy/routeros/`.


If you only need the binary:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
  -trimpath -ldflags="-s -w -X main.Version=standalone-1.0.0" \
  -o dist/hotspotd ./cmd/hotspotd

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build \
  -trimpath -ldflags="-s -w -X main.Version=standalone-1.0.0-arm64" \
  -o dist/hotspotd-arm64 ./cmd/hotspotd
```

## Run with Compose

```bash
cd deploy/standalone
cp .env.example .env
# edit .env: portal URL, admin URL, RADIUS secret, SIP settings
mkdir -p data
# The container runs as UID/GID 65532. A bind mount must be writable by it:
sudo chown -R 65532:65532 data
docker compose up -d --build
```

On Docker Desktop for Windows the bind mount is translated through the Linux
VM; if SQLite reports a permission error, use a named volume instead or adjust
the directory ACL. The image already contains `/data` owned by 65532, so a
named volume inherits the correct ownership.

Open `http://<server>:8081/setup` once and complete the wizard. It creates the
administrator, stores the RADIUS secret and marks setup as complete. After that
`/setup` returns 404.

Data lives in `./data`:

```
data/auth.db          SQLite (WAL) database
data/master.key       generated 32-byte master key (0600)
data/backups/         consistent VACUUM INTO backups
```

Back up manually with:

```bash
docker exec hotspot-auth /hotspotd backup
```

A daily automatic backup runs when the process is alive and no backup was made
in the last 24 hours (after 03:00 local time).

## Run without Compose

```bash
docker run -d --name hotspot-auth \
  --platform linux/amd64 \
  --restart unless-stopped \
  --env-file deploy/standalone/.env \
  -p 8080:8080 \
  -p 127.0.0.1:8081:8081 \
  -p 1812:1812/udp -p 1813:1813/udp -p 3799:3799/udp \
  -p 5060:5060/udp -p 5060:5060/tcp -p 5061:5061/tcp \
  -p 127.0.0.1:9090:9090 \
  -v "$PWD/data:/data" \
  hotspot-auth:standalone-amd64
```

## MikroTik / CHR

### Container directly on RouterOS

- ARM32 ARMv7 RouterBOARD: use `dist/hotspot-auth-standalone-arm32.tar`.
- ARM64 RouterBOARD: use `dist/hotspot-auth-standalone-arm64.tar`.
- CHR/x86_64: use `dist/hotspot-auth-standalone-amd64.tar`.
- Copy the image to the router disk, edit `deploy/routeros/container.rsc`,
  paste it into the terminal, wait for extraction, then start the container.
- Full instructions and caveats: `deploy/routeros/README.md`.

### External host (RADIUS only)

1. Edit `install-chr.rsc` placeholders and run it on the router.
2. Publish the RouterOS login template `routeros/login.html` so guests are sent
   to `/portal` with `link-login-only`, `mac` and `ip` preserved.
3. Create a SIP trunk in **SIP** and press **Тест REGISTER**.
4. Create SMS gateways in **SMS**, or keep call authorization only.
5. Create tariffs and vouchers.

Caveats:

- Some SIP operators omit Caller-ID when the call is rejected. Prefer
  `answer_then_bye` if that happens.
- HTTPS portal + HTTP HotSpot form can cause mixed-content blocking. Keep the
  scheme consistent or use the RouterOS redirect template.
- Disable SIP ALG on the router between the operator and this service.

## Operations

- `hotspotd healthcheck` — checks the local `/healthz` endpoint (used by Docker).
- `hotspotd backup` — writes `auth-YYYYMMDD-HHMMSS.db` to `DATA_DIR/backups`.
- `hotspotd set-radius-secret '<secret>'` — updates the shared RADIUS secret in SQLite; restart the service afterwards. The same value must be set in MikroTik `/radius`.
- The admin page **Настройки** also has a “Новый RADIUS-секрет” field. It is intentionally write-only: the current secret is never displayed. Saving it requires a service/container restart.
- `hotspotd version` — prints the build version.
- Logs go to stdout; JSON in `APP_ENV=prod`, text in `APP_ENV=dev`.
- The database is SQLite with WAL, `busy_timeout=5000`, foreign keys enabled.
- Ignore/deny `*.db`, `data/` and `.env` in source control.

## Tests

```bash
go test ./...
```

Covers phone normalization (RU `+7`, `8`, 10 digits, international), secrets
(Argon2id, AES-GCM, HMAC, TOTP), RADIUS packets and PAP, SIP message/digest
parsing, voucher/coupon flows, and template rendering.
