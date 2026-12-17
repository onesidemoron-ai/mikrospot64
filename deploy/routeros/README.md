# RouterOS container deployment (ARM32, ARM64 and CHR amd64)

`hotspot-auth` runs inside RouterOS as one container. RouterOS stays the
HotSpot/NAS and sends RADIUS to the container over an internal veth network
(`172.30.0.0/24` in the example).

## Images

| RouterOS host | Image archive | Tag |
|---|---|---|
| ARM32 ARMv7 RouterBOARD | `dist/hotspot-auth-standalone-arm32.tar` | `hotspot-auth:standalone-arm32` |
| ARM64 RouterBOARD (RB5009, CCR2004, hAP ax³, …) | `dist/hotspot-auth-standalone-arm64.tar` | `hotspot-auth:standalone-arm64` |
| CHR / x86_64 | `dist/hotspot-auth-standalone-amd64.tar` | `hotspot-auth:standalone-amd64` |

The container package supports `arm`, `arm64` and `x86`. The ARM32 archive is
built for ARMv7; ARMv5/ARMv6-only boards are not supported by this binary.

## Prerequisites

- RouterOS 7.13+ recommended; `container` package installed.
- Container mode enabled with physical access:
  ```routeros
  /system/device-mode/update container=yes
  ```
  Confirm with the reset button, or cold-reboot a CHR/x86 machine.
- External disk (USB/SSD/NVMe) with at least ~500 MB free. Check `/disk/print`.
  The internal flash is usually too small.
- Upload the matching `.tar` image to the disk, for example `disk1/`.
- A LAN address for the admin UI, a guest bridge/interface, and optionally a
  public DNS name/HTTPS reverse proxy for the portal.

## Run the example

1. Open `container.rsc` and edit the `:local` block:
   - `arch` = `arm64` for ARM64 RouterBOARD, `amd64` for CHR.
   - `disk`, `lanIP`, `lanNetwork`, `guestNetwork`, `wanIP`.
   - `radiusSecret`, `siteName`, `hsProfile`, `hotspotInterface`, `portalURL`.
2. Review and paste the commands into a RouterOS terminal.
3. Wait for extraction:
   ```routeros
   /container/print
   ```
   The container should reach `status=stopped`. On ARM64 the printed `arch`
   must be `arm64`; on CHR it must be `amd64`.
4. Start it:
   ```routeros
   /container/start hotspot-auth
   /container/print
   /log/print topics=container
   ```
5. Open `http://<lanIP>:8081/setup` from the LAN and complete the wizard.
   Enter the same RADIUS secret used in `/radius`.
6. Create the SIP trunk in **SIP**, press **Тест REGISTER**, and call the DID
   from the number entered on the portal.
7. Create tariffs and vouchers.

Portal: `http://<lanIP>:8080/portal`  
Admin: `http://<lanIP>:8081/`

## Docker Hub

RouterOS does not reliably select a platform from a multi-arch manifest, so
use the architecture-specific image tag:

- ARM64: `onesidemoron/mikrospot64:arm64`
- ARM32: `onesidemoron/mikrospot64:arm32`
- amd64/CHR: `onesidemoron/mikrospot64:amd64`

For a pinned version use `standalone-2.99.77-arm64` (or `-arm32`, `-amd64`).
The multi-arch `latest` and `standalone-*` tags are intended for Docker and
containerd hosts.

## What the script configures

- veth `veth-hs` + bridge `br-hs`, container `172.30.0.2`, gateway `172.30.0.1`.
- NAT for container outbound traffic.
- Environment (`/container/envs`): data dir, public URLs, RADIUS secret, SIP
  external IP, auth priority.
- `/data` mount at `<disk>/volumes/hotspot`.
- Container import from `file=...`, `user=0:0`, `start-on-boot=yes`.
- dstnat for portal/webhook `8080`, admin `8081`, SIP `5060/udp+tcp`.
- Firewall allow/drop rules for portal, SIP and LAN-only admin/metrics.
- `/radius` client pointing at the container, accounting and CoA listener.
- HotSpot profile RADIUS flags and walled-garden entries.

## Important details

- **user=0:0**: RouterOS bind mounts are owned by root. The image itself runs as
  UID 65532 under Docker, but RouterOS is told to run it as root so SQLite can
  write `/data`. The container is still isolated by RouterOS; do not expose the
  admin/metrics ports to WAN.
- **No shell inside**: the image is distroless (no `/bin/sh`). Use
  `logging=yes` + `/log/print`, and manage files through RouterOS Files.
- **Backups**: `/data` is a RouterOS-visible directory. Files appear under
  `<disk>/volumes/hotspot/backups/`. The admin UI also has a backup button.
- **SIP**: only incoming INVITE is used. Forward WAN `5060/udp` and `5060/tcp`
  to the container. If the operator sends calls from a fixed IP range, restrict
  the firewall rule to it. Disable SIP ALG on any NAT in front of RouterOS:
  ```routeros
  /ip/firewall/service-port/set sip=disabled
  ```
  (skip if the menu/version does not have it).
- **HTTPS**: the container speaks HTTP. For a public HTTPS portal, put a reverse
  proxy in front (or use RouterOS dstnat to an HTTPS terminator) and set
  `PORTAL_BASE_URL`/`ADMIN_BASE_URL` to the https origins. Keep the HotSpot
  login form scheme consistent to avoid mixed content.
- **RADIUS secret**: environment and `/radius` must match. The setup wizard also
  stores the secret in SQLite; after setup, the stored value wins. If it was not
  saved, set a new one on the admin page **Настройки → Новый RADIUS-секрет**
  (leave the field empty to keep the current value), restart the container, and
  update `/radius` on RouterOS to the same secret. Alternatively use
  `/hotspotd set-radius-secret '<secret>'` inside Docker.
- **Firewall order**: RouterOS executes forward rules top-down. If you already
  have a drop rule before these accepts, move the accepts above it.
- **No public admin**: never dstnat `8081` or `9090` from WAN. Use LAN/VPN only.
- **External host instead**: if the ARM64 model does not support containers,
  run the image on an x86 Linux/CHR host and use
  `deploy/standalone/install-chr.rsc` to point RouterOS RADIUS at that host.

## Troubleshooting

### `download/extract error: failed to load next entry`

This usually means RouterOS does not accept the archive layout or one of its
layers. Use the provided archives from `dist/`; they are in the classic
`docker save` layout:

```text
manifest.json
<config-id>.json
<layer-id>/layer.tar
<layer-id>/VERSION
<layer-id>/json
repositories
```

Check on a PC:

```bash
tar -tf hotspot-auth-standalone-arm64.tar | head
```

You should see `<layer-id>/layer.tar`, not `*.tar.gz` files at the archive root.

Clean the failed attempt on RouterOS, upload the new archive and add it again:

```routeros
/container/remove [find name=hotspot-auth]
/file/remove [find where name~"hotspot-auth-standalone"]
# re-upload the archive, then use a fresh root-dir:
/container/add file=disk1/hotspot-auth-standalone-arm64.tar interface=veth-hs \
    root-dir=disk1/images/hotspot2 mountlists=MOUNT_HS envlist=ENV_HS \
    name=hotspot-auth user=0:0 dns=1.1.1.1 start-on-boot=yes logging=yes
```

Also check:

- at least 2–3× the archive size free on the target disk;
- image architecture matches the host (`arch=arm64` / `arch=amd64`);
- the upload was not truncated (compare size/checksum);
- `/log/print topics=container` for the first failing entry.

## Mounting the RouterOS `hotspot` directory

To let the container edit `login.html` itself, mount the RouterOS HotSpot
directory into the container and set `HOTSPOT_HTML_DIR`:

```routeros
/container/stop hotspot-auth
/container/mounts/add list=MOUNT_HOTSPOT src=hotspot dst=/hotspot-html
/container/envs/add list=ENV_HS key=HOTSPOT_HTML_DIR value="/hotspot-html"
/container/set [find name=hotspot-auth] \
    mountlists=MOUNT_HS,MOUNT_HOTSPOT envlist=ENV_HS
/container/start hotspot-auth
```

If your files are in `flash/hotspot/login.html`, use `src=flash/hotspot`.
After restart open **Шаблон** in the admin UI: it shows the current
`login.html`, can save a manual edit, or generate a fresh page from the portal
URL. The file appears immediately under `Files → hotspot → login.html`.

For Docker, mount a host directory and set the same variable:

```yaml
volumes:
  - ./data:/data
  - ./hotspot:/hotspot-html
environment:
  HOTSPOT_HTML_DIR: /hotspot-html
```

The container user must be able to write that directory. On RouterOS the
example uses `user=0:0`, so the mount is writable.

## Random MAC addresses

The service rejects invalid and randomized (locally administered) MAC addresses
by default. The setting is **Настройки → Не пускать со случайным MAC**. The
portal shows Android/iPhone instructions for disabling private Wi-Fi addresses.
Disable the setting if some guests must use randomized MACs.

## repull and persistent data

`/container/repull` re-extracts the image into `root-dir`. Never put the
persistent `/data` directory inside `root-dir`:

```text
root-dir=/usb1/hotspot            # image only
mount src=/usb1/hotspot-data      # auth.db, master.key, backups
```

Otherwise repull deletes the database and the setup wizard appears again.

## Testing without a SIP number

Two flows work with no external channels:

1. **Voucher**: create a plan and a voucher in the admin UI, open the portal,
   choose **Ваучер**, enter the login/password, and check that HotSpot accepts
   the generated credentials (`/ip hotspot active print`).
2. **Manual approval**: open the portal, enter a phone number, and press
   **«Нет звонка — запросить у администратора»**. The request appears in
   **Ожидают**. Choose a plan and press **Разрешить**. The portal polls the
   request, receives credentials and submits the HotSpot form automatically.

To exercise RADIUS directly without the portal, use the generated grant
credentials with `radtest` from a Linux host:

```bash
radtest g_xxxxxxxxxxxxxxxx PASSWORD 195.2.84.185 0 12345678
```

The NAS itself still needs the correct `/radius` secret. If the portal login
works but HotSpot does not, compare `/log print topics=radius` with the app
log.

## Updating

```routeros
/container/stop hotspot-auth
/container/remove hotspot-auth
# upload the new image over the old file
/container/add file=disk1/hotspot-auth-standalone-arm64.tar interface=veth-hs \
    root-dir=disk1/images/hotspot mountlists=MOUNT_HS envlist=ENV_HS \
    name=hotspot-auth user=0:0 start-on-boot=yes logging=yes
/container/start hotspot-auth
```

The `/data` mount preserves the database, master key and backups across image
updates.
