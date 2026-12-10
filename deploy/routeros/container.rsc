# RouterOS 7.x container + HotSpot + RADIUS example for hotspot-auth.
#
# BEFORE RUNNING:
#   1. Install the "container" package for your RouterOS architecture.
#   2. Enable container mode with physical access:
#        /system/device-mode/update container=yes
#      Confirm with the reset button, or cold-reboot a CHR/x86 machine.
#   3. Attach an external disk and upload the image archive to it.
#   4. Edit the :local values below and review every command.
#
# The service runs inside the container. RouterOS remains the NAS and HotSpot
# gateway, and talks to the container over 172.30.0.0/24.
#
# x86_64 / CHR:  image arch "amd64"
# ARM64 devices: image arch "arm64"

# ---------------------------------------------------------------------------
# Edit these values
:local arch "arm64"
:local disk "disk1"
:local lanIP "192.168.88.1"
:local lanNetwork "192.168.88.0/24"
:local guestNetwork "192.168.88.0/24"
:local wanIP "203.0.113.10"
:local radiusSecret "CHANGE_ME_RADIUS_SECRET"
:local siteName "HotSpot Wi-Fi"
:local hsProfile "hsprof"
:local hotspotInterface "bridge-hotspot"
:local containerIP "172.30.0.2"
:local gatewayIP "172.30.0.1"
:local portalURL ("http://" . $lanIP . ":8080")
:local imageFile "$disk/hotspot-auth-standalone-$arch.tar"

# ---------------------------------------------------------------------------
# 1. Container storage and veth/bridge networking
/container/config/set registry-url=https://registry-1.docker.io tmpdir="$disk/tmp"

/interface/veth/add name=veth-hs address="$containerIP/24" gateway="$gatewayIP"
/interface/bridge/add name=br-hs
/ip/address/add address="$gatewayIP/24" interface=br-hs
/interface/bridge/port/add bridge=br-hs interface=veth-hs
/ip/firewall/nat/add chain=srcnat action=masquerade src-address=172.30.0.0/24 \
    comment="hotspot-auth container outbound"

# ---------------------------------------------------------------------------
# 2. Environment for the container
/container/envs/add list=ENV_HS key=APP_ENV value="prod"
/container/envs/add list=ENV_HS key=DATA_DIR value="/data"
/container/envs/add list=ENV_HS key=SITE_NAME value="$siteName"
/container/envs/add list=ENV_HS key=TZ value="Europe/Moscow"
/container/envs/add list=ENV_HS key=CURRENCY value="RUB"
/container/envs/add list=ENV_HS key=LOG_LEVEL value="info"
/container/envs/add list=ENV_HS key=PORTAL_BASE_URL value="$portalURL"
/container/envs/add list=ENV_HS key=ADMIN_BASE_URL value="http://$lanIP:8081"
/container/envs/add list=ENV_HS key=RADIUS_SECRET value="$radiusSecret"
/container/envs/add list=ENV_HS key=RADIUS_AUTH_ADDR value=":1812"
/container/envs/add list=ENV_HS key=RADIUS_ACCT_ADDR value=":1813"
/container/envs/add list=ENV_HS key=RADIUS_COA_ADDR value=":3799"
/container/envs/add list=ENV_HS key=AUTH_PRIMARY value="call"
/container/envs/add list=ENV_HS key=AUTH_FALLBACK value="sms"
/container/envs/add list=ENV_HS key=SIP_ENABLED value="true"
/container/envs/add list=ENV_HS key=SIP_EXTERNAL_IP value="$wanIP"
/container/envs/add list=ENV_HS key=SMS_DEFAULT_COUNTRY value="RU"
/container/envs/add list=ENV_HS key=SMS_ALLOWED_COUNTRIES value="RU,KZ,BY"
/container/envs/add list=ENV_HS key=NETFLOW_ENABLED value="false"

# ---------------------------------------------------------------------------
# 3. Persistent /data volume (SQLite, master key, backups)
# RouterOS populates a missing src directory from the image on first use.
/container/mounts/add list=MOUNT_HS src="$disk/volumes/hotspot" dst="/data"
# Optional: give the container access to RouterOS Files -> hotspot so the
# admin page "Шаблон" can read/write login.html. Uncomment after checking that
# your files are really in the "hotspot" folder.
# /container/mounts/add list=MOUNT_HOTSPOT src=hotspot dst="/hotspot-html"
# /container/envs/add list=ENV_HS key=HOTSPOT_HTML_DIR value="/hotspot-html"
# Then set mountlists=MOUNT_HS,MOUNT_HOTSPOT below.

# Import the image and create the container. user=0:0 is used because RouterOS
# mounts are owned by root; the image itself runs as UID 65532 under Docker.
/container/add file="$imageFile" interface=veth-hs root-dir="$disk/images/hotspot" \
    mountlists=MOUNT_HS envlist=ENV_HS name=hotspot-auth user=0:0 dns=1.1.1.1 \
    start-on-boot=yes logging=yes

/container/print
# Wait until status=stopped (image extracted), then start it:
/container/start hotspot-auth
/container/set [find name=hotspot-auth] memory-high=268435456

# ---------------------------------------------------------------------------
# 4. Publish the portal, SMS webhook, admin UI and SIP
# Portal + SMS webhook: 8080 is public. Put HTTPS in front if possible.
/ip/firewall/nat/add chain=dstnat action=dst-nat protocol=tcp dst-port=8080 \
    to-addresses=$containerIP to-ports=8080 comment="hotspot portal and SMS webhook"

# Admin UI: only through the router LAN address.
/ip/firewall/nat/add chain=dstnat action=dst-nat dst-address=$lanIP protocol=tcp dst-port=8081 \
    to-addresses=$containerIP to-ports=8081 comment="hotspot admin UI"

# Incoming SIP only. Outbound calls are disabled in the application.
/ip/firewall/nat/add chain=dstnat action=dst-nat protocol=udp dst-port=5060 \
    to-addresses=$containerIP to-ports=5060 comment="hotspot SIP UDP"
/ip/firewall/nat/add chain=dstnat action=dst-nat protocol=tcp dst-port=5060 \
    to-addresses=$containerIP to-ports=5060 comment="hotspot SIP TCP"

# Restrict admin/metrics to the LAN and allow portal, SIP and RADIUS paths.
/ip/firewall/filter/add chain=forward action=accept dst-address=$containerIP protocol=tcp \
    dst-port=8080 comment="hotspot portal and webhook"
/ip/firewall/filter/add chain=forward action=accept dst-address=$containerIP protocol=udp \
    dst-port=5060 comment="hotspot SIP UDP"
/ip/firewall/filter/add chain=forward action=accept dst-address=$containerIP protocol=tcp \
    dst-port=5060 comment="hotspot SIP TCP"
/ip/firewall/filter/add chain=forward action=accept src-address=$lanNetwork dst-address=$containerIP \
    protocol=tcp dst-port=8081,9090 comment="hotspot admin/metrics from LAN"
/ip/firewall/filter/add chain=forward action=drop dst-address=$containerIP protocol=tcp \
    dst-port=8081,9090 comment="hotspot admin/metrics not from LAN"

# Optional: disable the RouterOS SIP helper if the menu exists on your version.
# /ip/firewall/service-port/set sip=disabled

# ---------------------------------------------------------------------------
# 5. RADIUS for HotSpot
/radius/add service=hotspot address=$containerIP secret="$radiusSecret" \
    authentication-port=1812 accounting-port=1813 timeout=3s comment="hotspot-auth"
/radius/incoming/set accept=yes port=3799

/ip/hotspot/profile/set [find name=$hsProfile] use-radius=yes radius-accounting=yes \
    radius-interim-update=5m login-by=http-chap,http-pap

# If the HotSpot instance does not exist yet, create it after the profile:
# /ip/hotspot/add name=hs-standalone interface=$hotspotInterface profile=$hsProfile \
#     addresses-per-mac=2 disabled=no

# Guests must reach the portal before authorization.
/ip/hotspot/walled-garden/ip/add action=accept dst-address=$containerIP \
    comment="hotspot-auth portal"
/ip/hotspot/walled-garden/ip/add action=accept dst-address=$lanIP protocol=tcp dst-port=8080 \
    comment="hotspot portal NAT"

# ---------------------------------------------------------------------------
# 6. Finish in the web UI
# Open http://<lanIP>:8081/setup from the LAN and complete the wizard.
# Enter the same RADIUS secret that is configured above.
# Then create a SIP trunk with the DID from the operator and press
# "Тест REGISTER". Open http://<lanIP>:8080/portal to check the guest page.
#
# Notes:
# - On ARM64, /container/print must show arch=arm64 after import.
# - On CHR/x86_64, set :local arch "amd64"; the same commands are used.
# - RouterOS distroless images have no shell; use logging=yes and /log print.
# - Backups are visible under Files as <disk>/volumes/hotspot/backups/.
# - If the container cannot write /data, keep user=0:0 or pre-create the
#   directory in RouterOS and verify permissions.
