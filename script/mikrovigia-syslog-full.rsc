# ==============================================================================
# MikroVigia - Perfil Visibilidad Completa para MikroTik RouterOS (v6 / v7)
# Sustituye IP_DEL_SERVIDOR por la IP LAN donde corre Docker.
# ==============================================================================

/system logging action
add name=mikrovigia target=remote remote=IP_DEL_SERVIDOR remote-port=514 bsd-syslog=yes syslog-facility=daemon

/system logging
add action=mikrovigia topics=info
add action=mikrovigia topics=warning
add action=mikrovigia topics=error
add action=mikrovigia topics=critical
add action=mikrovigia topics=firewall
add action=mikrovigia topics=dhcp
add action=mikrovigia topics=account
add action=mikrovigia topics=vpn
add action=mikrovigia topics=system

# Registra el inicio de nuevas conexiones sin saturar la CPU del router
/ip firewall filter
add chain=forward connection-state=new action=passthrough log=yes log-prefix="NEW-CONN accept" comment="MikroVigia visibilidad conexiones"
