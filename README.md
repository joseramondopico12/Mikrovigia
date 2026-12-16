# MikroVigia

![MikroVigia Banner](docs/img/mikrovigia_banner.svg)

**MikroVigia v3.0** es un centro visual de monitorización, inventario de equipos, análisis de tráfico, visor de logs e **informes inteligentes con IA (Fase 1 · solo lectura)** diseñado para **MikroTik RouterOS (v6 y v7)** mediante conexión directa a la **API binaria de RouterOS (puertos `8729` TLS / `8728`)**.

Permite desplegar en minutos un panel completo con Docker Compose en redes domésticas, laboratorios u oficinas, **sin servidores Syslog ni scripts `.rsc` en el router**: basta con habilitar el servicio `api` (o `api-ssl`) con un usuario dedicado de solo lectura (`read,api`).

> *Nota: MikroVigia es un proyecto open-source independiente compatible con MikroTik RouterOS y no tiene afiliación oficial con MikroTik.*

---

## Versiones disponibles: v2 (API) vs v1 (Syslog)

MikroVigia ofrece dos ediciones públicas del mismo proyecto según cómo prefieras conectar tu router MikroTik:

| Característica | **v2.3 — Edición API RouterOS** *(actual · rama `main`)* | **v1.3.3 — Edición Syslog** *(rama [`v1`](https://github.com/joseramondopico12/MikroVigia/tree/v1) · [Release `v1.3.3`](https://github.com/joseramondopico12/MikroVigia/releases/tag/v1.3.3))* |
| :--- | :--- | :--- |
| **Método de conexión** | **API binaria RouterOS** (`8729` TLS / `8728`) | **Receptor Syslog** (UDP `5140`) + reglas/scripts en el router |
| **Configuración en MikroTik** | Mínima: activar `api-ssl`/`api` con usuario `read,api` | Requiere reglas de logging/firewall y/o scripts hacia el servidor |
| **Datos y funciones clave** | Inventario en vivo (DHCP + ARP), tráfico por interfaz (`bps`) y por equipo, conexiones activas, Netwatch, WireGuard, **túneles EoIP**, address-lists y `/log/print` | Ingesta y análisis de eventos Syslog en tiempo real, radar GeoIP, bloqueos de firewall, concesiones DHCP y alertas por logs |
| **Seguridad y acceso web** | Caddy HTTPS (`8443`), cifrado AES-256-GCM en MongoDB, TOFU/pinning TLS | Acceso HTTP/Docker estándar |
| **Cómo descargarla** | `git clone https://github.com/joseramondopico12/MikroVigia.git` | `git clone -b v1 https://github.com/joseramondopico12/MikroVigia.git` |

---

## Características y Arquitectura Actual

- **100% vía API RouterOS (sin Syslog ni scripts `.rsc`):** Polling escalonado sobre conexión persistente (`8729` TLS por defecto con verificación TOFU/pinning, o `8728`) leyendo recursos, interfaces, DHCP, ARP, conexiones, Netwatch, WireGuard, túneles EoIP, address-lists, colas, rutas, pools y `/log/print`.
- **Gestión Multi-Router y Vista de Flota:** Configura hasta 50 routers desde la interfaz web, alterna entre routers individuales o la vista agregada de flota (`Flota`), e inspecciona el estado de cada equipo en tarjetas unificadas.
- **Navegación unificada en 5 pestañas:** *Resumen & Radar*, *Equipos de la Red*, *Tráfico & Interfaces*, *Logs & Sistema* e *Informes IA*.
- **Informes IA (Fase 1 — Solo Lectura):** Analiza telemetría de flota, logs, Netwatch, WireGuard, EoIP y métricas históricas usando cualquier proveedor OpenAI-compatible (**Google Gemini**, **OpenAI**, **Ollama 100% local** o endpoints personalizados), con **anonimización reversible** de IPs/MACs/nombres, programación diaria/semanal, histórico en MongoDB (`ai_reports`, TTL 180d) y entrega opcional por Webhook (`AI-REPORT`).
- **Webhooks salientes con firma HMAC-SHA256:** Notificaciones automáticas ante eventos críticos (`WAN-IP-CHANGE`, `MGMT-DENIED`, `NETWATCH-DOWN`) con protección anti-SSRF (bloqueo de IPs internas y redirecciones), cooldown y endpoint de prueba `POST /api/webhooks/test`.
- **API Keys con scopes granulares:** Emisión y revocación de tokens (`read:stats`, `read:logs`, `read:settings`, `read:network`) para integraciones externas y consulta de salud profunda en `GET /api/health/deep`.
- **Reverse Proxy HTTPS integrado:** Caddy (`mikrovigia-proxy`) con TLS local en el puerto `8443` y redirección automática desde HTTP (`8080`).
- **Persistencia resiliente en MongoDB (TTL 90d):** Historial de tráfico por equipo, logs históricos, caché GeoIP (7d), métricas (48h), sesiones y bloqueos de login con reconexión automática al arranque mediante *backoff* exponencial.

---

## Arquitectura y Servicios

```mermaid
flowchart LR
    MK["Router MikroTik"] <-->|"RouterOS API (8728 / 8729 TLS)"| UI["mikrovigia-ui (Node.js)"]
    UI --> DB[("mikrovigia-db (MongoDB TTL 90d)")]
    CLIENT["Navegador"] -->|"HTTPS :8443 (HTTP :8080 redir)"| PROXY["mikrovigia-proxy (Caddy)"]
    PROXY --> UI
```

| Servicio | Imagen | Puerto Host | Descripción |
| :--- | :--- | :---: | :--- |
| `mikrovigia-proxy` | `caddy:2.8.4-alpine` | `8443` (HTTPS), `8080` (HTTP) | Reverse proxy TLS local y redirección HTTPS |
| `mikrovigia-ui` | Node.js 20 Alpine | *Solo red interna* | Motor de polling API MikroTik, WebSockets e interfaz web |
| `mikrovigia-db` | `mongo:6.0.19` | *Solo red interna* | Persistencia histórica (TTL 90d), tráfico por equipo y caché GeoIP (7d) |

---

## Manual de Uso: Las 5 Pestañas

### 1. Resumen & Radar
![Radar GeoIP MikroVigia](docs/img/mikrovigia_radar.svg)
- **Salud del router vía API:** CPU, RAM, disco, uptime, sensores de temperatura/voltaje, IP WAN pública con historial de cambios, estado de **Netwatch**, túneles **WireGuard** y **address-lists**.
- **Métricas clave:** Resumen instantáneo del estado de la red y eventos recientes.
- **Mapa mundial GeoIP:** Visualización geográfica de intentos externos detectados en los logs y **Top IPs bloqueadas** filtrables por *Todas / Externas / Internas*.

### 2. Equipos de la Red
![Equipos y Flujos MikroVigia](docs/img/mikrovigia_devices_flows.svg)
- **Inventario automático unificado:** Combina **DHCP Leases**, **tabla ARP**, **conexiones activas** y logs, enriquecido con detección de fabricante por MAC (OUI).
- **Estado y consumo:** Indicador de estado online/offline, consumo de tráfico (24h), buscador rápido y ficha individual para asignar **alias** e **icono** personalizado a cada dispositivo.

### 3. Tráfico & Interfaces
- **Análisis WAN vs LAN en tiempo real:** Clasificación por dirección del tráfico (*Entrante / Saliente / Lateral*).
- **Consumo acumulado por equipo:** Estadísticas persistidas en MongoDB (24h / Histórico).
- **Tráfico por interfaz (`bps`):** Selector de interfaces monitorizadas e historial de caídas **UP/DOWN**.
- **Distribución de protocolos y mapa de calor 24h:** Identificación visual de picos de actividad.

### 4. Logs & Sistema
- **Streaming en tiempo real:** Lectura de `/log/print` vía WebSockets con selector de intervalo de refresco.
- **Gráficas y filtros avanzados:** Actividad por severidad/tópico, puertos bloqueados, buscador histórico en MongoDB (retención 90 días) y **exportación CSV** protegida.
- **Estado del host:** Métricas de la VM o contenedor donde se ejecuta MikroVigia.

### 5. Informes IA (Fase 1 · Solo Lectura)
- **Selector dual API vs Local:** Cambia desde la propia pestaña *Informes IA* entre **Modo API** (**Google Gemini**, **OpenAI** o API OpenAI-compatible — 0 RAM extra en tu VM) y **Modo Local** (**Ollama**, **LM Studio**, **llama.cpp** en la VM o en otro equipo de tu LAN).
- **Optimizado para VM sin GPU (16 GB RAM compartida):** El perfil opcional de Docker `local-ai` (`docker compose --profile local-ai up -d`) levanta `ollama` acotado a `4 GB` RAM / `2 CPUs` con `OLLAMA_KEEP_ALIVE=2m` para descargar el modelo ligero (`qwen2.5:3b`) de memoria en cuanto termina cada informe, y amplía el timeout a `180s`.
- **Privacidad y seguridad:** Mantiene intacto el usuario `read,api` en MikroTik (sin ejecución de comandos), valida endpoints contra SSRF, cifra la API Key en disco con AES-256-GCM y permite anonimizar IPs, MACs y alias antes de enviar la telemetría.
- **Informes diarios y semanales:** Programa generación automática diaria (24h) o semanal (7d) con deduplicación al reiniciar, consulta el visor estructurado (puntuación de salud, hallazgos, recomendaciones y descarga `.md`) y activa la entrega automática a `WEBHOOK_URL` (base extensible a Email/Telegram).

---

## Instalación rápida

### Requisitos
- **Docker Engine 24+** y **Docker Compose v2+**
- Puertos libres: `8443` (HTTPS) y `8080` (HTTP)
- Conectividad de red desde el host Docker hacia el puerto API (`8728` o `8729`) de tu router MikroTik

### 1. Configurar variables de entorno
Copia `.env.example` a `.env` y define contraseñas seguras (`MIKROVIGIA_ADMIN_PASSWORD`, `MIKROVIGIA_ENCRYPTION_KEY`, `MONGO_INITDB_ROOT_PASSWORD`, `MONGO_APP_PASSWORD` y `MONGO_MIKROVIGIA_URL`), además de `MIKROVIGIA_ALLOWED_HOSTS` si deseas restringir los dominios TLS de Caddy:

```bash
cp .env.example .env
```

En Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

*(Opcionalmente puedes preconfigurar `MIKROTIK_HOST`, `MIKROTIK_USER` y `MIKROTIK_PASSWORD` en `.env`, o hacerlo directamente desde la interfaz web tras el primer arranque).*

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

## Configuración en MikroTik RouterOS

Ejecuta estos comandos en la terminal de **WinBox** o **SSH**, sustituyendo `IP_DEL_SERVIDOR` por la IP del equipo donde corre Docker y cambiando la contraseña:

```routeros
/certificate add name=mikrovigia-ca common-name=mikrovigia-ca days-valid=3650 key-usage=key-cert-sign,crl-sign
/certificate sign mikrovigia-ca
/certificate add name=mikrovigia-api common-name=mikrotik-api subject-alt-name=IP:IP_DEL_ROUTER days-valid=3650 key-usage=tls-server
/certificate sign mikrovigia-api ca=mikrovigia-ca

/ip service enable api-ssl
/ip service set api-ssl port=8729 certificate=mikrovigia-api tls-version=only-1.2 address=IP_DEL_SERVIDOR/32

/user group add name=mikrovigia policy=read,api
/user add name=mikrovigia group=mikrovigia address=IP_DEL_SERVIDOR/32 password="CAMBIA_ESTA_CLAVE"
```

> **Consejo:** En el botón **Primeros Pasos** / **Guía de Comandos RouterOS** dentro de la propia web tienes también el modo estándar sin cifrar (`8728`) y reglas opcionales de firewall con `log=yes` para alimentar el Radar Mundial desde `/log/print`.

---

## Variables de Entorno Principales (`.env`)

| Variable | Por defecto | Descripción |
| :--- | :--- | :--- |
| `MIKROVIGIA_HTTPS_PORT` | `8443` | Puerto HTTPS expuesto por Caddy |
| `MIKROVIGIA_HTTP_PORT` | `8080` | Puerto HTTP (redirección automática a HTTPS) |
| `MIKROVIGIA_ADMIN_PASSWORD` | *(obligatoria)* | Contraseña de acceso al panel web |
| `MIKROVIGIA_ENCRYPTION_KEY` | *(obligatoria)* | Clave maestra AES-256-GCM para cifrar contraseñas de routers en MongoDB |
| `MIKROVIGIA_ALLOWED_HOSTS` | *(vacío)* | Hosts permitidos para emisión de certificados en Caddy |
| `MIKROTIK_HOST` | *(vacío)* | IP o hostname del router MikroTik |
| `MIKROTIK_PORT` | `8729` | Puerto API (`8729` TLS por defecto, `8728` sin cifrar) |
| `MIKROTIK_TLS` | `true` | Conexión cifrada `api-ssl` (`8729`) |
| `MIKROTIK_TLS_VERIFY` | `tofu` | Verificación TLS (`tofu`, `pin`, `strict`, `insecure`) |
| `MIKROTIK_ALLOWED_CIDRS` | *(vacío)* | Lista blanca opcional de IPs/CIDRs de routers (anti-SSRF) |
| `MIKROTIK_USER` | `mikrovigia` | Usuario de solo lectura en RouterOS |
| `MIKROTIK_PASSWORD` | *(vacío)* | Contraseña del usuario RouterOS |
| `MIKROTIK_WAN_INTERFACES` | `ether1,pppoe-out1` | Interfaces consideradas WAN |
| `MIKROTIK_POLL_MS` | `5000` | Intervalo base de polling en milisegundos |
| `GEOIP_EXTERNAL_ENABLED` | `true` | Consultas GeoIP externas a `get.geojs.io` (`false` = solo caché local) |
| `WEBHOOK_URL` | *(vacío)* | URL destino para webhooks de eventos críticos |
| `WEBHOOK_EVENTS` | *(vacío)* | Eventos a notificar (`WAN-IP-CHANGE`, `MGMT-DENIED`, `NETWATCH-DOWN`) |
| `WEBHOOK_SECRET` | *(vacío)* | Secreto opcional para firma HMAC-SHA256 (`X-MikroVigia-Signature`) |
| `MIKROVIGIA_HOME_LAT` / `LNG` | `40.4168` / `-3.7038` | Coordenadas base del radar GeoIP |
| `TZ` | `Europe/Madrid` | Zona horaria de los contenedores |

---

## Seguridad implementada (v2.3)

- **Permisos mínimos en RouterOS:** Usuario dedicado de solo lectura (`policy=read,api`) y restricción de IP origen tanto en `/ip service` como en `/user`.
- **Cifrado de credenciales en reposo:** Las contraseñas de routers MikroTik se cifran en MongoDB con **AES-256-GCM** usando `MIKROVIGIA_ENCRYPTION_KEY` (AAD ligada al `routerId`) y protección contra reenvío de claves guardadas al cambiar destino o desactivar TLS.
- **Cifrado en tránsito y pinning TLS:** Reverse proxy Caddy con TLS local en `:8443`, `Strict-Transport-Security` y `MIKROVIGIA_ALLOWED_HOSTS`; conexión API-SSL (`8729`, TLS 1.2+) por defecto hacia MikroTik con verificación **TOFU / Pinning SHA-256 / CA**.
- **Autenticación, CSRF, persistencia y sesiones WebSocket:** Hash con `scrypt` + `crypto.timingSafeEqual`, bloqueo temporal contra fuerza bruta en `/api/login`, persistencia de sesiones (hash SHA-256) y lockouts en MongoDB, límite de sesiones activas, validación de `Origin` y revocación inmediata de sockets WebSocket al cerrar sesión o expirar el token.
- **Protección anti-SSRF y API Keys con scopes:** Bloqueo de destinos loopback/link-local/internos Docker y redirecciones HTTP en webhooks, soporte de `MIKROTIK_ALLOWED_CIDRS`, firma HMAC opcional en webhooks y redacción de campos sensibles cuando se usa API Key sin scope `read:network`.
- **Cabeceras HTTP defensivas y CSP estricto:** `Content-Security-Policy` estricto (`script-src 'self'`, `style-src 'self'` sin estilos ni handlers inline, ni `ws:` sin cifrar), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` y ocultación de `X-Powered-By`.
- **Protección contra XSS y CSV Injection:** Sanitización estricta de todos los campos procedentes del router y saneado en exportaciones CSV.
- **Contenedores endurecidos y redes aisladas:** Dos redes Docker (`mikrovigia_frontend` y `mikrovigia_backend` con `internal: true`), usuario MongoDB dedicado `readWrite` (sin root en la app), `read_only: true` en `mikrovigia-ui`, `no-new-privileges:true`, `cap_drop: ALL`, usuario no-root (`node`), límites de CPU/RAM y rotación de logs Docker.

---

## Comandos útiles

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

Distribuido bajo licencia **MIT**. Consulta [LICENSE](LICENSE) para más información.
