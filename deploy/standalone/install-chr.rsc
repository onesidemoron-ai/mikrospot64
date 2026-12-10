# MikroTik RouterOS (CHR / x86_64) bootstrap for the standalone HotSpot service.
#
# Replace the placeholders before pasting into a terminal:
#   <HOTSPOT_SERVER_IP>  IP address of the Docker/host running hotspotd, reachable from the router
#   <RADIUS_SECRET>      the same secret configured in /setup or RADIUS_SECRET
#   <HOTSPOT_INTERFACE>  bridge/interface serving the guest Wi-Fi
#   <PORTAL_HOST>        public hostname of the guest portal, e.g. wifi.example.ru
#
# This script is intentionally idempotent where RouterOS allows it. Review each
# command before running it on a production router.

/radius
add service=hotspot address=<HOTSPOT_SERVER_IP> secret="<RADIUS_SECRET>" \
    authentication-port=1812 accounting-port=1813 timeout=3s comment="hotspot-auth"

/radius incoming
set accept=yes port=3799

/ip hotspot profile
add name=hsprof hotspot-address=<HOTSPOT_SERVER_IP> dns-name=<PORTAL_HOST> \
    login-by=http-chap,http-pap use-radius=yes radius-accounting=yes \
    radius-interim-update=5m nas-port-type=wireless-802.11 \
    html-directory=hotspot

/ip hotspot
add name=hs-standalone interface=<HOTSPOT_INTERFACE> profile=hsprof \
    addresses-per-mac=2 disabled=no

# Allow the portal and RADIUS endpoints through the walled garden before login.
/ip hotspot walled-garden ip
add action=accept dst-address=<HOTSPOT_SERVER_IP> comment="hotspot-auth portal and API"
add action=accept dst-host=<PORTAL_HOST> comment="public portal hostname"

# DNS and DHCP are environment-specific: configure them in /ip dns and
# /ip dhcp-server for the guest network if they are not managed elsewhere.

# After the portal is reachable, open http://<HOTSPOT_SERVER_IP>:8081/setup and
# complete the wizard. Then replace the RouterOS login page with the template
# from deploy/standalone/routeros/login.html (Files -> hotspot/login.html).
:log info "hotspot-auth: RADIUS and HotSpot profile configured"
