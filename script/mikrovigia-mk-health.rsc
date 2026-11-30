# ==============================================================================
# MikroVigia - Script MK-HEALTH (Salud CPU, RAM, Disco, Uptime y Blacklist)
# Programar en /system scheduler cada 5 o 10 minutos.
# ==============================================================================

:local cpu [/system resource get cpu-load];
:local freeMem ([/system resource get free-memory] / 1048576);
:local freeHdd ([/system resource get free-hdd-space] / 1048576);
:local up [/system resource get uptime];
:local blCount [:len [/ip firewall address-list find where list~"BL-|bl_|BlackList|blacklist"]];
:log info ("MK-HEALTH: cpu=" . $cpu . "% mem_free=" . $freeMem . "MiB hdd_free=" . $freeHdd . "MiB uptime=" . $up . " bl_total=" . $blCount);
