# MikroVigia v1.2

![MikroVigia Banner](docs/img/mikrovigia_banner.jpg)

**MikroVigia** es un centro visual de Syslog, inventario de equipos y analisis de conexiones disenado para **MikroTik RouterOS (v6 / v7)**.

Permite desplegar en minutos un servidor Syslog centralizado con Docker Compose en redes domesticas, laboratorios o pequenas oficinas, mostrando de forma clara que equipos hay en la red, que conexiones entran o salen y que bloquea el firewall del router, sin tocar la API de MikroTik ni depender de plataformas pesadas.

> *Nota: MikroVigia es un proyecto open-source independiente compatible con MikroTik RouterOS y no tiene afiliacion oficial con MikroTik.*

---

## Caracteristicas principales (v1.1)

- **Navegacion en 4 pestanas:**
  1. **Resumen & Radar:** Tarjeta de primeros pasos para principiantes, boton de datos de ejemplo, 4 metricas clave, mapa mundial GeoIP de intentos externos, Top IPs bloqueadas (*Todas / Externas / Internas*) y telemetria opcional plegable.
  2. **Equipos de la Red:** Inventario automatico generado desde logs **DHCP** e IPs internas vistas en firewall, etiqueta de equipos nuevos (< 24h), buscador y ficha individual para asignar alias e icono.
  3. **Conexiones & Flujos:** Desglose de trafico **Entrante / Saliente / Lateral**, diagrama visual de 3 columnas (`Interfaz Origen -> Resultado -> Servicio`), grafica de protocolos, servicios en lenguaje humano y mapa de calor de 24 horas.
  4. **Logs en Vivo:** Streaming en tiempo real por WebSockets, graficas de actividad y puertos, filtros por categoria/tiempo, explicacion en lenguaje sencillo al abrir cada evento, exportacion CSV y buscador historico en MongoDB (retencion automatica de 90 dias).
- **100% Pasivo (Solo Lectura):** Recibe eventos por Syslog (`UDP/TCP 514`) sin requerir credenciales ni acceso a la API del router.
- **HTTPS integrado con Caddy:** Acceso cifrado en el puerto `8443` y redireccion automatica desde HTTP (`8080`).

---

## Vista Previa del Panel

### 1. Resumen & Radar Mundial
Vista principal con tarjeta de primeros pasos para principiantes, 4 metricas clave, mapa mundial GeoIP con haces animados y Top IPs bloqueadas con acciones rapidas.

![Resumen y Radar](docs/img/mikrovigia_radar.jpg)

### 2. Equipos de la Red & Conexiones
Inventario automatico de dispositivos (IP, MAC, alias editable) y desglose visual de trafico Entrante / Saliente / Lateral con mapa de calor horario de 24 horas.

![Equipos y Flujos](docs/img/mikrovigia_devices_flows.jpg)

---

## Arquitectura y Servicios

```mermaid
flowchart LR
    MK["Router MikroTik"] -->|"Syslog UDP/TCP 514"| SYSLOG["mikrovigia-syslog"]
    SYSLOG --> UI["mikrovigia-ui (red interna)"]
    UI --> DB[("mikrovigia-db (MongoDB TTL 90d)")]
    CLIENT["Navegador"] -->|"HTTPS :8443 (HTTP :8080 redir)"| PROXY["mikrovigia-proxy (Caddy)"]
    PROXY --> UI
```

| Servicio | Imagen | Puerto Host | Descripcion |
| :--- | :--- | :---: | :--- |
| `mikrovigia-proxy` | `caddy:2.8.4-alpine` | `8443` (HTTPS), `8080` (HTTP) | Reverse proxy TLS local y redireccion HTTPS |
| `mikrovigia-ui` | Node.js 20 Alpine | *Solo red interna* | Interfaz web, API REST y WebSockets |
| `mikrovigia-syslog` | `balabit/syslog-ng:4.8.0` | `514/udp`, `514/tcp` | Receptor Syslog-ng con archivado diario |
| `mikrovigia-db` | `mongo:6.0.19` | *Solo red interna* | Persistencia historica (TTL 90d) y cache GeoIP (7d) |

---

## Instalacion rapida

### Requisitos
- **Docker Engine 24+** y **Docker Compose v2+**
- Puertos libres: `8443` (HTTPS), `8080` (HTTP) y `514` (`UDP/TCP` para Syslog)

### 1. Configurar variables de entorno
Copia `.env.example` a `.env` y define una contrasena segura:

```bash
cp .env.example .env
```

En Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Edita `.env` y ajusta `MIKROVIGIA_ADMIN_PASSWORD` (y opcionalmente `MIKROVIGIA_HTTPS_PORT`, `MIKROVIGIA_HTTP_PORT`, `MIKROVIGIA_HOME_LAT`, `MIKROVIGIA_HOME_LNG`).

### 2. Arrancar MikroVigia

```bash
docker compose up -d --build
```

### 3. Acceder al panel
Abre tu navegador en:

```text
https://localhost:8443
```

*(Si accedes desde otro equipo de tu red local, usa `https://<IP_DEL_SERVIDOR>:8443`. Al usar TLS local autofirmado por Caddy, acepta el aviso inicial del navegador).*

---

## Configuracion en MikroTik RouterOS

Ejecuta estos comandos en la terminal de **WinBox** o **SSH**, sustituyendo `IP_DEL_SERVIDOR` por la IP local del equipo donde corre Docker:

```routeros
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
```

> **Consejo:** En el boton **Primeros Pasos** / **Guia MikroTik** dentro de la propia web tienes tambien el *Perfil Visibilidad Completa* (con `connection-state=new`) y la pestana **Scripts de Estado** (`WAN-IP-CHANGE` y `MK-HEALTH`).

### Scripts `.rsc` listos para importar (`script/`)
Si prefieres descargar o importar los scripts por separado, los tienes en la carpeta [`script/`](script/):
- `script/mikrovigia-syslog-basic.rsc`: Configuracion basica de Syslog (carga minima).
- `script/mikrovigia-syslog-full.rsc`: Syslog + registro de nuevas conexiones (`connection-state=new`).
- `script/mikrovigia-wan-ip-change.rsc`: Detecta cambios de IP publica en tu interfaz WAN y emite `WAN-IP-CHANGE` para la tarjeta de IP Publica.
- `script/mikrovigia-mk-health.rsc`: Envia `MK-HEALTH` (CPU, RAM libre, disco, uptime y total de IPs en listas negras) para la tarjeta de Salud del Router.

---

## Seguridad implementada

- **Sin credenciales del router:** Operacion 100% pasiva sobre Syslog.
- **Cifrado en transito:** Reverse proxy Caddy con TLS local en `:8443` y cabecera `Strict-Transport-Security`.
- **Autenticacion y sesiones:** Verificacion en tiempo constante (`crypto.timingSafeEqual`), bloqueo temporal contra fuerza bruta en `/api/login` y cierre de sesion con revocacion de token (`POST /api/logout`).
- **Cabeceras HTTP defensivas:** `Content-Security-Policy` sin scripts inline, `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` y ocultacion de `X-Powered-By`.
- **Proteccion contra XSS y CSV Injection:** Sanitizacion estricta de todos los campos procedentes de Syslog (incluidos hostnames DHCP e interfaces) y saneado en exportaciones CSV.
- **Contenedores endurecidos:** `no-new-privileges:true`, `cap_drop: ALL`, ejecucion de la app Node.js como usuario no-root (`node`), limites de CPU/RAM y rotacion de logs Docker.

---

## Comandos utiles

```bash
# Ver estado de los contenedores
docker compose ps

# Ver logs de la interfaz web
docker compose logs -f mikrovigia-ui

# Detener los servicios conservando datos
docker compose down
```

---

## Licencia

Distribuido bajo licencia **MIT**. Consulta [LICENSE](LICENSE) para mas informacion.
