# MikroVigia OVPN (Rama `OVPN_Client`)

![MikroVigia OVPN Banner](docs/img/ovpn_banner.svg)

Aplicación web dedicada para **monitorizar, analizar y comparar todas las conexiones OpenVPN** en routers MikroTik RouterOS (v6.43+ y v7+) mediante la **API binaria de RouterOS** (`8728` / `8729` TLS).

Diseñada con la misma arquitectura segura, interfaz oscura glassmorphic, proxy HTTPS Caddy y persistencia histórica en MongoDB que MikroVigia, incorporando además **autenticación Active Directory (LDAP/LDAPS)** y un modo **Solo Visualización** en tarjetas de estado.

---

## Qué analiza MikroVigia OVPN

![Comparativa Online vs Offline en MikroVigia OVPN](docs/img/ovpn_dashboard_compare.svg)

1. **Conexiones OVPN operativas en vivo**:
   - Usuarios conectados al servidor OpenVPN (`/ppp/active/print` con `service=ovpn` + `/interface/ovpn-server/print`).
   - Túneles salientes OpenVPN Client (`/interface/ovpn-client/print` + `/interface/ovpn-client/monitor`).
   - Tráfico RX/TX en tiempo real (`bps`), bytes acumulados, cifrado (`encoding`), IP origen (`caller-id`), IP asignada en el túnel y `uptime`.
2. **Comparativa Online vs Offline (y Deshabilitadas)**:
   - Reconcilia **todas** las conexiones configuradas (`/ppp/secret/print`, bindings estáticos y `/interface/ovpn-client/print`) frente a las activas en ese momento.
   - Vista dividida **Lado a Lado (En Línea vs Fuera de Línea)**, **Tabla Unificada**, barra proporcional segmentada y **Comparador Directo** de hasta 4 conexiones campo a campo.
   - Exportación directa a **CSV** con protección contra inyección de fórmulas.
3. **Auditoría de Última Conexión e Inactividad**:
   - Correlaciona automáticamente:
     1. Sesión viva (`uptime`)
     2. `last-link-up-time` / `last-link-down-time` de la interfaz
     3. `last-logged-out` y `last-disconnect-reason` de `/ppp/secret` (ignorando valores centinela de 1970 / `never`)
     4. Eventos `ovpn` / `ppp` en `/log/print`
     5. Historial persistido en MongoDB (`ovpn_connections` y `ovpn_events`)
   - Calcula tiempo exacto de inactividad, sesiones registradas y disponibilidad histórica (`%`).
4. **Flota Multi-Router, Webhooks y API Keys**:
   - Soporta hasta 50 routers MikroTik simultáneos o vista unificada de flota (`all`).
   - Webhooks HMAC-SHA256 ante eventos críticos (`OVPN-DOWN`, `OVPN-UP`).
   - Tokens API con scopes (`read:stats`, `read:network`, `read:logs`, `read:settings`).

---

## Autenticación Active Directory (LDAP/LDAPS) y Modo Solo Visualización

![Tarjetas de Estado OVPN en Modo Solo Visualización](docs/img/ovpn_viewer_cards.svg)

El usuario administrador local (`admin` por defecto) puede configurar **Active Directory** y los permisos por grupo directamente desde la interfaz web (**Opciones → 🔐 Active Directory & Permisos**):

1. **Servidores y Dominio AD**: soporta `ldaps://` (puerto 636), `ldap://` (puerto 389) con StartTLS opcional, varios controladores de dominio para failover y cuenta de servicio (`Bind DN`) o bind directo por UPN.
2. **Grupos Administradores (`AD Admin Groups`)**: los miembros de estos grupos reciben acceso completo (gestión de routers, edición de paneles y reglas de acceso).
3. **Tarjetas de Estado para Solo Visualización (`Viewer`)**:
   - Cada regla asocia un **grupo de Active Directory** a **qué routers MikroTik** puede ver (`Todos` o equipos concretos) y un filtro opcional de conexiones (`sede-*`, etc.).
   - **Tarjetas verdes y rojas por defecto**: muestran cada conexión en formato tarjeta (**verde** = *En Línea*, **rojo** = *Desconectado*, **gris** = *Deshabilitada*) con la **IP OVPN asignada** al pie.
   - **Campo visible configurable desde la UI**: el administrador elige qué campo aparece como título de cada tarjeta (*Nombre de la conexión*, *Comentario RouterOS*, *Nombre + Comentario*, *Perfil + Nombre*, *Interfaz OVPN* o *Router + Nombre*).
   - **Vista Previa Solo Lectura**: desde **Opciones → 👁️ Vista Previa Solo Lectura**, el administrador puede comprobar en directo cómo ven las tarjetas los usuarios finales.
   - **Control estricto en servidor**: las IPs externas, tráfico, logs, última conexión y configuración de routers quedan filtrados tanto en los endpoints HTTP como en WebSocket (`/ws/ovpn`) salvo que se habiliten explícitamente en la regla.
   - Incluye un **probador en vivo de usuario AD** para validar credenciales, grupos devueltos y permisos efectivos antes de guardar.

---

## Requisitos en MikroTik RouterOS

Crea un usuario de solo lectura API en tu MikroTik:

```rsc
/user group add name=mikrovigia-ro policy=read,api
/user add name=mikrovigia group=mikrovigia-ro password="CAMBIA_ESTA_CLAVE_SEGURA"
/ip service set api-ssl disabled=no port=8729 address=192.168.88.0/24
/system logging add topics=ovpn,info action=memory
/system logging add topics=ppp,info action=memory
```

---

## Despliegue rápido con Docker

1. Copia `.env.example` a `.env` y configura contraseñas reales (`MIKROVIGIA_ADMIN_PASSWORD`, `MIKROVIGIA_ENCRYPTION_KEY`, `MONGO_*`).
2. Levanta los contenedores:

```bash
docker compose up -d --build
```

3. Accede al panel en `https://<IP_SERVIDOR>:8443` (puedes cambiar `MIKROVIGIA_HTTPS_PORT` y `MIKROVIGIA_HTTP_PORT` en `.env` si ya usas `8443`/`8080`) y configura uno o varios routers MikroTik desde el menú. También puedes activar el **Modo Demo** para explorar todas las vistas sin router.
