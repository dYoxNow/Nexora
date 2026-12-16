# DEMO administration export by RouterOS 7.16.2
/interface list
add name=WAN
/interface list member
add list=WAN interface=ether1
/ip firewall address-list
add address=192.0.2.0/28 list=Ops
/ip firewall filter
add chain=forward disabled=no action=accept in-interface-list=WAN
add chain=input disabled=yes action=accept in-interface-list=WAN
add chain=input action=accept disabled=no src-address-list=Ops \
    in-interface-list=WAN comment="serwis terenowy"
add chain=output action=drop disabled=no
/ipv6 firewall filter
add chain=input action=drop in-interface-list=WAN disabled=no
/ip firewall nat
add chain=srcnat out-interface-list=WAN action=masquerade
/interface bridge
add name=bridgeOT vlan-filtering=yes
/interface bridge vlan
add bridge=bridgeOT vlan-ids=10 tagged=ether3
/ip service
set telnet disabled=yes
set ssh address=192.0.2.0/28 disabled=no
/system logging action
add name=central target=remote remote=192.0.2.5
/system ntp client
set enabled=yes
/interface wireguard
add name=ot-vpn listen-port=2111
/unknown
set other=not-retained

