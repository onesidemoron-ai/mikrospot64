/container config
set layer-dir=/usb1/ld registry-url=https://registry-1.docker.io tmpdir=\
    /usb1/td
/container envs
add key=ADMIN_BASE_URL list=ENV_HS value=http://auth.example.ru:8081
add key=APP_ENV list=ENV_HS value=prod
add key=AUTH_FALLBACK list=ENV_HS value=sms
add key=AUTH_PRIMARY list=ENV_HS value=call
add key=CURRENCY list=ENV_HS value=RUB
add key=DATA_DIR list=ENV_HS value=/data
add key=HOTSPOT_HTML_DIR list=ENV_HS value=/hotspot-html
add key=NETFLOW_ALLOWED_SOURCES list=ENV_HS value=172.16.40.1/32
add key=NETFLOW_DB_PATH list=ENV_HS value=/data/netflow.db
add key=NETFLOW_ENABLED list=ENV_HS value=true
add key=NETFLOW_LISTEN list=ENV_HS value=:2055
add key=NETFLOW_RETENTION_DAYS list=ENV_HS value=365
add key=PORTAL_BASE_URL list=ENV_HS value=http://auth.example.ru:8080
add key=RADIUS_SECRET list=ENV_HS value=CHANGE_ME
add key=SIP_ENABLED list=ENV_HS value=true
add key=SIP_EXTERNAL_IP list=ENV_HS value=""
add key=SITE_NAME list=ENV_HS value=""
add key=SMS_ALLOWED_COUNTRIES list=ENV_HS value=RU,KZ,BY
add key=SMS_DEFAULT_COUNTRY list=ENV_HS value=RU
add key=TZ list=ENV_HS value=Europe/Moscow
/container mounts
add dst=/data list=MOUNT_HS src=/usb1/hotspot-data
/ip dhcp-server network
add address=172.16.41.0/24 comment=DHCP-HotSpot dns-server=172.16.41.1 \
    gateway=172.16.41.1
/ip dns forwarders
add dns-servers=77.88.8.7,77.88.8.3
/ip pool
add name=DHCP-HotSpot ranges=172.16.41.2-172.16.41.254
/ip traffic-flow target
add dst-address=172.16.40.3 src-address=172.16.40.1
/radius
add address=172.16.40.3 require-message-auth=no service=hotspot src-address=\
    172.16.40.1
/radius incoming
set accept=yes
/interface veth
add address=172.16.40.3/24 container-mac-address=68:89:3D:33:E6:C1 dhcp=no \
    gateway=172.16.40.1 gateway6="" mac-address=68:89:3D:33:E6:C0 name=\
    veth-hs
/interface vlan
add comment=HotSpot interface=bridgeLAN name=vlan41 vlan-id=41
/ip address
add address=172.16.41.1/24 comment=HotSpot interface=vlan41
/ip dhcp-server
add address-pool=DHCP-HotSpot interface=vlan41 lease-time=8h name=\
    DHCP-HotSpot
/ip dns
set allow-remote-requests=yes
/container
add dns=172.16.41.1 envlists=ENV_HS file=\
    usb1/hotspot-auth-standalone-arm64.tar healthcheck-status=\
    "good, output: " interface=veth-hs layer-dir="" logging=yes mountlists=\
    MOUNT_HS,MOUNT_HOTSPOT name=hotspot-auth root-dir=/usb1/hotspot \
    start-on-boot=yes user=0:0
/ip hotspot user profile
set [ find default=yes ] add-mac-cookie=no keepalive-timeout=10s \
    parent-queue=WAN queue-type=default-small status-autorefresh=30s
/ip hotspot profile
set [ find default=yes ] login-by=http-chap,http-pap
add hotspot-address=172.16.41.1 login-by=http-chap,http-pap name=hsprof1 \
    radius-interim-update=20s use-radius=yes
/ip hotspot
add address-pool=DHCP-HotSpot addresses-per-mac=1 disabled=no idle-timeout=\
    8h1m interface=vlan41 keepalive-timeout=8h10s name=hotspot41 profile=\
    hsprof1
/ip hotspot walled-garden
add comment="place hotspot rules here" disabled=yes
add dst-host=mikrotik.1side.ru server=hotspot41
/ip hotspot walled-garden ip
add action=accept disabled=no dst-address=172.16.40.3 !dst-address-list \
    !dst-port !protocol !src-address !src-address-list
add action=accept disabled=no dst-address=176.124.212.25 !dst-address-list \
    !dst-port !protocol !src-address !src-address-list
/ip traffic-flow
set active-flow-timeout=5m interfaces=vlan41
