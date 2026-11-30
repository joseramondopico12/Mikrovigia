# Issue #2: Analisis nativo de scripts de estado MikroTik (`WAN-IP-CHANGE` y `MK-HEALTH`)

- **Estado:** En progreso
- **Prioridad:** Media
- **Rama:** `feat/mikrotik-scripts-telemetry`
- **Componentes:** `app/server.js` (parser Syslog) y `app/public/app.js` (telemetria y guia)

---

## Objetivo

Permitir que **MikroVigia** analice y muestre automaticamente en el panel los eventos generados por scripts programados en MikroTik RouterOS:

1. **Cambio de IP publica (`WAN-IP-CHANGE`):**
   - Formato emitido por RouterOS: `WAN-IP-CHANGE: old=<IP_O_VACIO> new=<IP/CIDR> iface=<INTERFAZ>`
   - Casos borde a soportar:
     - Primera ejecucion donde `old=` llega vacio (`old= new=1.2.3.4/32`).
     - Direcciones con mascara CIDR (`/32`, `/24`) devueltas por `/ip address get`.
2. **Salud del router (`MK-HEALTH`):**
   - Formato emitido por RouterOS: `MK-HEALTH: cpu=<N>% mem_free=<N>MiB hdd_free=<N>MiB uptime=<T> bl_total=<N>`
   - Extraccion de CPU, RAM libre, disco libre, uptime y total de IPs en listas de bloqueo (`BL-*` / `BlackList`).

---

## Tareas

- [x] Verificar compatibilidad del parser en `app/server.js` con `old=` vacio y sufijo `/CIDR` en `WAN-IP-CHANGE`.
- [x] Verificar extraccion de `cpu`, `mem_free`, `hdd_free`, `uptime` y `bl_total` en `MK-HEALTH`.
- [ ] Incluir los scripts de ejemplo (con interfaz configurable) en la documentacion o guia para usuarios avanzados.
