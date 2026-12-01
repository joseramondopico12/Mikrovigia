# ==============================================================================
# MikroVigia - Script WAN-IP-CHANGE (Deteccion de cambio de IP publica)
# Sustituye ether1-WAN por el nombre de tu interfaz WAN (ej. pppoe-out1).
# Programar en /system scheduler cada 5 minutos.
# ==============================================================================

:global lastWanIp;
:local wanIface "ether1-WAN";
:local addrId [/ip address find where interface=$wanIface disabled=no invalid=no];
:if ([:len $addrId] > 0) do={
  :local curIp [/ip address get ($addrId->0) address];
  :if ($curIp != $lastWanIp) do={
    :log warning ("WAN-IP-CHANGE: old=" . $lastWanIp . " new=" . $curIp . " iface=" . $wanIface);
    :set lastWanIp $curIp;
  }
}
