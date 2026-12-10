# RouterOS 7.25.2 — sanitized reference configuration
# Device model: hAP ax2 (C53UiG+5HPaxD2HPaxD)
# Source: production MikroTik, exported with /export compact hide-sensitive,
# then manually sanitized: passwords, API keys, subscription URLs and DHCP
# leases are removed; public domains and SSIDs are replaced with examples.
# Replace CHANGE_ME placeholders before applying.
#
/container config
set layer-dir=/usb1/ld registry-url=https://registry-1.docker.io tmpdir=\
    /usb1/td
/container envs
add key=ADMIN_PASSWORD list=DHCP82_ENV value=CHANGE_ME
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
add disabled=yes key=NETFLOW_EXPORT_BATCH list=ENV_HS value=1000
add disabled=yes key=NETFLOW_EXPORT_INTERVAL list=ENV_HS value=30s
add disabled=yes key=NETFLOW_EXPORT_PASSWORD list=ENV_HS value=CHANGE_ME
add disabled=yes key=NETFLOW_EXPORT_TABLE list=ENV_HS value=hotspot.netflow
add disabled=yes key=NETFLOW_EXPORT_URL list=ENV_HS value=\
    http://192.168.88.10:8123
add disabled=yes key=NETFLOW_EXPORT_USER list=ENV_HS value=default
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
add key=POLL_INTERVAL_SEC list=topo-env value=300
add key=RESCAN_INTERVAL_SEC list=topo-env value=1800
add key=RESOLVE_DNS list=topo-env value=true
add key=SCAN_TARGETS list=topo-env value=192.168.88.0/24
add key=SNMP_COMMUNITY list=topo-env value=CHANGE_ME
/container mounts
add dst=/data list=DHCP82_MOUNT src=/usb1/db/dhcp82-data
add dst=/etc/mihomo/awg list=MIHOMO_MIKROTIK src=/usb1/awg
add dst=/hotspot-html list=MOUNT_HOTSPOT src=/hotspot
add dst=/data list=MOUNT_HS src=/usb1/hotspot-data
add dst=/data list=MOUNT_TOPO src=/usb1/topo-data
/interface list
add name=LAN
add name=WAN
add name=Vless
/ip neighbor discovery-settings
set discover-interface-list=LAN
/ipv6 settings
set accept-redirects=no accept-router-advertisements=no \
    accept-router-advertisements-on=none disable-ipv6=yes \
    disable-link-local-address=yes forward=no
/interface wifi channel
add band=2ghz-ax disabled=no name=channel2G
add band=5ghz-ax disabled=no frequency=5180-5320 name=channel5G
add band=2ghz-ax frequency=2412,2437,2462 name=AX_2G
add band=5ghz-ax frequency=5180,5200,5220,5240,5745,5765,5785,5805,5825 name=\
    AX_5G
add band=2ghz-ax frequency=2412 name=AX_2G_ch01_2412
add band=2ghz-ax frequency=2437 name=AX_2G_ch06_2437
add band=2ghz-ax frequency=2462 name=AX_2G_ch11_2462
add band=5ghz-ax frequency="5260,5280,5300,5240,5320,5500,5520,5540,5560,5580,\
    5600,5620,5640,5660,5680,5700,5720" name=AX_5G_DFS
add band=5ghz-ax frequency=5180 name=AX_5G_ch36_5180
add band=5ghz-ax frequency=5200 name=AX_5G_ch40_5200
add band=5ghz-ax frequency=5220 name=AX_5G_ch44_5220
add band=5ghz-ax frequency=5240 name=AX_5G_ch48_5240
add band=5ghz-ax frequency=5745 name=AX_5G_ch159_5745
add band=5ghz-ax frequency=5765 name=AX_5G_ch153_5765
add band=5ghz-ax frequency=5785 name=AX_5G_ch157_5785
add band=5ghz-ax frequency=5805 name=AX_5G_ch161_5805
add band=5ghz-ax frequency=5825 name=AX_5G_ch165_5825
add band=2ghz-ax frequency=2417 name=AX_2G_ch02_2417
add band=2ghz-ax frequency=2422 name=AX_2G_ch03_2422
add band=2ghz-ax frequency=2427 name=AX_2G_ch04_2427
add band=2ghz-ax frequency=2432 name=AX_2G_ch05_2432
add band=2ghz-ax frequency=2442 name=AX_2G_ch07_2442
add band=2ghz-ax frequency=2447 name=AX_2G_ch08_2447
add band=2ghz-ax frequency=2452 name=AX_2G_ch09_2452
add band=2ghz-ax frequency=2457 name=AX_2G_ch10_2457
add band=2ghz-ax frequency=2467 name=AX_2G_ch12_2467
add band=2ghz-ax frequency=2472 name=AX_2G_ch13_2472
add band=5ghz-ax disabled=no frequency=5150-5350,5650-5850 name=AX_5G_ \
    secondary-frequency=disabled
/interface wifi security
add authentication-types=wpa2-psk,wpa3-psk disabled=no ft=yes ft-over-ds=yes \
    name=sec1
/interface wifi steering
add disabled=no name=steering1
/ip cloud
set ddns-enabled=no
/ip dhcp-server network
add address=172.16.40.0/24 caps-manager=172.16.40.1 comment=DHCP-LAN \
    dns-server=172.16.40.1 gateway=172.16.40.1 ntp-server=172.16.40.1
add address=172.16.41.0/24 comment=DHCP-HotSpot dns-server=172.16.41.1 \
    gateway=172.16.41.1
/ip dns forwarders
add dns-servers=8.8.8.8,8.8.4.4 name=DoH verify-doh-cert=no
/ip dns static
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    instagram.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    ajax.systems type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    facebook.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=ui.com \
    type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    openrouter.ai type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=ubnt.com \
    type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    chatgpt.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    cdninstagram.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    fbcdn.net type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    youtube.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    googlevideo.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    ytimg.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    ggpht.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=gvt1.com \
    type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    youtube-nocookie.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    googleapis.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    gstatic.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    googleusercontent.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    l.google.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=yt.be \
    type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=youtu.be \
    type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    whatsapp.com type=FWD
add address-list=to_vpn_list forward-to=DoH match-subdomain=yes name=\
    telegram.org type=FWD
add address=172.16.40.3 name=auth.example.ru type=A
/ip firewall address-list
add address=172.16.40.0/24 comment=LAN list=ACL_WAN
add address=10.0.0.0/8 list=local
add address=172.16.0.0/12 list=local
add address=192.168.0.0/16 list=local
add address=91.108.56.0/22 list=telegram
add address=91.108.4.0/22 list=telegram
add address=91.108.8.0/22 list=telegram
add address=91.108.12.0/22 list=telegram
add address=91.108.16.0/22 list=telegram
add address=91.108.20.0/22 list=telegram
add address=91.108.192.0/23 list=telegram
add address=149.154.160.0/20 list=telegram
add address=185.76.151.0/24 list=telegram
add address=172.31.255.4/30 comment=Vless list=ACL_WAN
add address=172.16.40.0/23 comment=LAN list=ACL_Vless
add address=172.16.40.0/23 comment=LAN list=Access_Vless
add address=172.16.41.0/24 comment=HotSpot list=ACL_WAN
/ip firewall service-port
set sip disabled=yes
/ip hotspot service-port
set ftp disabled=yes
/ip pool
add name=DHCP-LAN ranges=172.16.40.20-172.16.40.254
add name=DHCP-HotSpot ranges=172.16.41.2-172.16.41.254
/ip service webserver
set crl-plain=no graphs-plain=no graphs-secure=no index-secure=no rest-plain=\
    no rest-secure=no scep-plain=no webfig-secure=no
/ip traffic-flow target
add dst-address=172.16.40.3 src-address=172.16.40.1
/ip service
set ftp disabled=yes
set telnet disabled=yes
set www disabled=yes
set reverse-proxy disabled=yes
set api disabled=yes
set api-ssl disabled=yes
/radius
add address=172.16.40.3 require-message-auth=no service=hotspot src-address=\
    172.16.40.1
/radius incoming
set accept=yes
/routing table
add disabled=no fib name=VLESS
/system clock
set time-zone-name=Europe/Moscow
/system leds settings
set all-leds-off=immediate
/system note
set note="Test\
    \nShow At Login Enable\
    \nShow At Cli Login Disable" show-at-login=no
/system ntp client
set enabled=yes
/system ntp server
set enabled=yes
/system ntp client servers
add address=0.ru.pool.ntp.org
add address=1.ru.pool.ntp.org
add address=2.ru.pool.ntp.org
add address=3.ru.pool.ntp.org
/system package update
set channel=long-term
/system routerboard settings
set auto-upgrade=yes
/system script
add dont-require-permissions=no name=dhcp82-log owner=admin policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon source=":\
    local apiURL \"https://mgmt-sstp.example.ru:8443/api/v1/lease\"\
    \n  :local apiKey \"CHANGE_ME\"\
    \n\
    \n  :if (\$leaseBound != 1) do={ :return }\
    \n\
    \n  :local hostname \"\"\
    \n  :local circuit \"\"\
    \n  :local remote \"\"\
    \n  :do { :set hostname \$\"lease-hostname\" } on-error={ :set hostname \"\
    \" }\
    \n  :do { :set circuit \$\"lease-agent-circuit-id\" } on-error={ :set circ\
    uit \"\" }\
    \n  :do { :set remote \$\"lease-agent-remote-id\" } on-error={ :set remote\
    \_\"\" }\
    \n\
    \n  :local ip     \$leaseActIP\
    \n  :local mac    \$leaseActMAC\
    \n  :local server \$leaseServerName\
    \n  :local mt     [/system/identity/get name]\
    \n\
    \n  :local body (\"{\\\"hostname\\\":\\\"\" . \$hostname . \"\\\",\\\"ip\\\
    \":\\\"\" . \$ip . \"\\\",\\\"mac\\\":\\\"\" . \$mac . \"\\\",\\\"server\\\
    \":\\\"\" . \$server . \"\\\",\\\"circuit\\\":\\\"\" . \$circuit . \"\\\",\
    \\\"remote\\\":\\\"\" . \$remote . \"\\\",\\\"MikroTikName\\\":\\\"\" . \$\
    mt . \"\\\"}\")\
    \n\
    \n  /tool fetch url=\$apiURL http-method=post http-header-field=\"Content-\
    Type: application/json,X-API-Key: \$apiKey\" http-data=\$body keep-result=\
    no check-certificate=no"
add dont-require-permissions=no name=script1 owner=admin policy=\
    ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon source=":\
    local apiURL \"https://mgmt-sstp.example.ru:8443/api/v1/lease\"\
    \n  :local apiKey \"CHANGE_ME\"\
    \n\
    \n  :if (\$leaseBound != 1) do={ :return }\
    \n\
    \n  :local hostname \"TEST_MT\"\
    \n  :local circuit \"\"\
    \n  :local remote \"\"\
    \n  :do { :set hostname \$\"lease-hostname\" } on-error={ :set hostname \"\
    \" }\
    \n  :do { :set circuit \$\"lease-agent-circuit-id\" } on-error={ :set circ\
    uit \"\" }\
    \n  :do { :set remote \$\"lease-agent-remote-id\" } on-error={ :set remote\
    \_\"\" }\
    \n\
    \n  :local ip     \$leaseActIP\
    \n  :local mac    \$leaseActMAC\
    \n  :local server \$leaseServerName\
    \n  :local mt     [/system/identity/get name]\
    \n\
    \n  :local body (\"{\\\"hostname\\\":\\\"\" . \$hostname . \"\\\",\\\"ip\\\
    \":\\\"\" . \$ip . \"\\\",\\\"mac\\\":\\\"\" . \$mac . \"\\\",\\\"server\\\
    \":\\\"\" . \$server . \"\\\",\\\"circuit\\\":\\\"\" . \$circuit . \"\\\",\
    \\\"remote\\\":\\\"\" . \$remote . \"\\\",\\\"MikroTikName\\\":\\\"\" . \$\
    mt . \"\\\"}\")\
    \n\
    \n  /tool fetch url=\$apiURL http-method=post http-header-field=\"Content-\
    Type: application/json,X-API-Key: \$apiKey\" http-data=\$body keep-result=\
    no check-certificate=no"
/tool bandwidth-server
set enabled=no
/tool mac-server
set allowed-interface-list=LAN
/tool mac-server mac-winbox
set allowed-interface-list=LAN
/tool mac-server ping
set enabled=no
/interface bridge
add name=VLESS protocol-mode=none
add dhcp-snooping=yes name=bridgeLAN
/interface ethernet
set [ find default-name=ether1 ] poe-out=off
/interface pppoe-client
add add-default-route=yes disabled=no interface=ether5 name=pppoe-out1 \
    use-peer-dns=yes user=client-XXXX
/interface veth
add address=172.31.255.6/30 container-mac-address=68:89:3D:33:E6:C8 dhcp=no \
    gateway=172.31.255.5 gateway6="" mac-address=68:89:3D:33:E6:C7 name=\
    VLESS-TUN
add address=172.16.40.3/24 container-mac-address=68:89:3D:33:E6:C1 dhcp=no \
    gateway=172.16.40.1 gateway6="" mac-address=68:89:3D:33:E6:C0 name=\
    veth-hs
add address=172.16.40.4/24 container-mac-address=68:89:3D:33:E6:C8 dhcp=no \
    gateway=172.16.40.1 gateway6="" mac-address=68:89:3D:33:E6:C9 name=\
    veth-topo
/interface vlan
add comment=HotSpot interface=bridgeLAN name=vlan41 vlan-id=41
/interface list member
add interface=bridgeLAN list=LAN
add interface=pppoe-out1 list=WAN
add interface=ether5 list=WAN
add interface=VLESS list=Vless
add disabled=yes interface=vlan41 list=LAN
/interface wifi capsman
set enabled=yes interfaces=bridgeLAN
/interface wifi datapath
add bridge=bridgeLAN disabled=no name=datapathLAN
add bridge=bridgeLAN disabled=no name=datapathHotSpot vlan-id=41
/ip address
add address=172.16.40.1/24 interface=bridgeLAN network=172.16.40.0
add address=172.31.255.5/30 interface=VLESS network=172.31.255.4
add address=172.16.41.1/24 comment=HotSpot interface=vlan41 network=\
    172.16.41.0
/ip dhcp-server
add address-pool=DHCP-LAN interface=bridgeLAN lease-script=dhcp82-log \
    lease-time=10m name=DHCP-LAN
add address-pool=DHCP-HotSpot interface=vlan41 lease-time=8h name=\
    DHCP-HotSpot
/ip dns
set allow-remote-requests=yes
/ip firewall filter
add action=passthrough chain=unused-hs-chain comment=\
    "place hotspot rules here"
add action=accept chain=input comment=ER connection-state=established,related
add action=drop chain=input comment=Invalid connection-state=invalid \
    in-interface-list=WAN
add action=accept chain=input comment=LAN in-interface-list=LAN
add action=accept chain=input comment="Vless DNS" dst-port=53 \
    in-interface-list=Vless protocol=udp
add action=accept chain=input comment=ICMP protocol=icmp
add action=accept chain=input comment=LE dst-port=80 in-interface-list=WAN \
    protocol=tcp
add action=accept chain=input comment=HotSpot in-interface=vlan41
add action=drop chain=input comment="Drop all"
add action=accept chain=forward comment=ER connection-state=\
    established,related
add action=drop chain=forward comment=Invalid connection-state=invalid
add action=accept chain=forward comment="ACL WAN" out-interface-list=WAN \
    src-address-list=ACL_WAN
add action=accept chain=forward comment="ACL Vless" out-interface-list=Vless \
    src-address-list=ACL_Vless
add action=accept chain=forward comment="WAN DSTNATed" connection-nat-state=\
    dstnat connection-state=new in-interface-list=WAN
add action=accept chain=forward comment=HS dst-address=172.16.40.3
add action=drop chain=forward comment="Drop all" log-prefix=drop_all
/ip firewall mangle
add action=mark-connection chain=prerouting comment="Mark Conn" \
    connection-mark=no-mark connection-state=new dst-address-list=!local \
    dst-address-type=!local new-connection-mark=Vless_conn src-address-list=\
    PBR_Vless
add action=mark-connection chain=prerouting connection-mark=no-mark \
    connection-state=new dst-address-list=telegram dst-address-type=!local \
    new-connection-mark=Vless_conn src-address-list=Access_Vless
add action=mark-connection chain=prerouting connection-mark=no-mark \
    connection-state=new dst-address-list=to_vpn_list dst-address-type=!local \
    new-connection-mark=Vless_conn src-address-list=Access_Vless
add action=mark-connection chain=prerouting connection-mark=no-mark \
    connection-state=new dst-address-list=to_vpn dst-address-type=!local \
    new-connection-mark=Vless_conn src-address-list=Access_Vless
add action=mark-routing chain=prerouting comment="Mark Route" \
    connection-mark=Vless_conn in-interface-list=!Vless new-routing-mark=\
    VLESS
/ip firewall nat
add action=passthrough chain=unused-hs-chain comment=\
    "place hotspot rules here" disabled=yes
add action=masquerade chain=srcnat comment="NAT WAN" ipsec-policy=out,none \
    out-interface-list=WAN src-address-list=ACL_WAN
/ip route
add check-gateway=ping comment=Vless gateway=172.31.255.6 routing-table=VLESS
add check-gateway=ping comment="Vless DNS" disabled=no distance=1 \
    dst-address=8.8.8.8/32 gateway=172.31.255.6 routing-table=main scope=30 \
    target-scope=10
add check-gateway=ping comment="Vless DNS" disabled=no distance=1 \
    dst-address=8.8.4.4/32 gateway=172.31.255.6 routing-table=main scope=30 \
    target-scope=10
/queue simple
add dst=pppoe-out1 max-limit=50M/50M name=WAN queue=\
    pcq-upload-default/pcq-download-default target=""
/interface wifi configuration
add channel=AX_2G country=Superchannel datapath=datapathLAN disabled=no mode=\
    ap name=cfg2G security=sec1 security.authentication-types=wpa2-psk .ft=no \
    .ft-over-ds=no ssid=Hotel steering=steering1
add channel=AX_5G_ country=Superchannel datapath=datapathLAN disabled=no \
    mode=ap name=cfg5G security=sec1 ssid=Hotel-AX steering=steering1
add channel=AX_5G_ channel.frequency=5150-5350,5650-5850 \
    .secondary-frequency=disabled country=Superchannel datapath=\
    datapathHotSpot disabled=no mode=ap name=cfg5G_HS security=sec1 ssid=\
    Hotel_HS steering=steering1
/interface wifi provisioning
add action=create-dynamic-enabled disabled=no master-configuration=cfg5G \
    name-format=%I-5G_AX_Master slave-configurations=cfg5G_HS \
    slave-name-format=%I-5G_AX_Slave supported-bands=5ghz-ax
add action=create-dynamic-enabled disabled=no master-configuration=cfg2G \
    name-format=%I-2G_AX_Master slave-name-format=%I-2G_AX_Slave \
    supported-bands=2ghz-ax
/container
add dns=172.31.255.5 envlists=MIHOMO interface=VLESS-TUN layer-dir="" \
    mountlists=MIHOMO_MIKROTIK name=mihomo-mikrotik remote-image=\
    wiktorbgu/mihomo-mikrotik root-dir=/usb1/mihono-tun start-on-boot=yes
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
/interface bridge port
add bridge=bridgeLAN interface=ether1 trusted=yes
add bridge=bridgeLAN interface=ether2
add bridge=bridgeLAN interface=ether3
add bridge=bridgeLAN interface=ether4
add bridge=VLESS interface=VLESS-TUN
add bridge=bridgeLAN interface=veth-hs
add bridge=bridgeLAN interface=veth-topo
/ip hotspot
add address-pool=DHCP-HotSpot addresses-per-mac=1 disabled=no idle-timeout=\
    8h1m interface=vlan41 keepalive-timeout=8h10s name=hotspot41 profile=\
    hsprof1
/ip hotspot walled-garden
add comment="place hotspot rules here" disabled=yes
add dst-host=mikrotik.example.ru server=hotspot41
/ip hotspot walled-garden ip
add action=accept disabled=no dst-address=172.16.40.3 !dst-address-list \
    !dst-port !protocol !src-address !src-address-list
add action=accept disabled=no dst-address=176.124.212.25 !dst-address-list \
    !dst-port !protocol !src-address !src-address-list
/ip traffic-flow
set active-flow-timeout=5m interfaces=vlan41
