# MikroVigia

![MikroVigia Banner](docs/img/mikrovigia_banner.svg)

**MikroVigia v3.1.1** es un centro visual de monitorización, inventario de equipos, análisis de tráfico, visor de logs e **informes inteligentes con IA (Fase 1 · solo lectura)** diseñado para **MikroTik RouterOS (v6 y v7)** mediante conexión directa a la **API binaria de RouterOS (puertos `8729` TLS / `8728`)**.

Permite desplegar en minutos un panel completo con Docker Compose en redes domésticas, laboratorios u oficinas, **sin servidores Syslog ni scripts `.rsc` en el router**: basta con habilitar el servicio `api` (o `api-ssl`) con un usuario dedicado de solo lectura (`read,api`).

> *Nota: MikroVigia es un proyecto open-source independiente compatible con MikroTik RouterOS y no tiene afiliación oficial con MikroTik.*

---

## Versiones disponibles: v2 (API) vs OVPN Client vs v1 (Syslog)

MikroVigia ofrece tres ediciones públicas del mismo proyecto según el escenario de monitorización y conexión que necesites:

| Característica | **v2.5 — Edición API RouterOS** *(actual · rama `main`)* | **OVPN Client v1.0.0 — Edición OpenVPN + AD** *(rama [`OVPN_Client`](https://github.com/joseramondopico12/MikroVigia/tree/OVPN_Client) · [Release `ovpn-client-v1.0.0`](https://github.com/joseramondopico12/MikroVigia/releases/tag/ovpn-client-v1.0.0))* | **v1.3.3 — Edición Syslog** *(rama [`v1`](https://github.com/joseramondopico12/MikroVigia/tree/v1) · [Release `v1.3.3`](https://github.com/joseramondopico12/MikroVigia/releases/tag/v1.3.3))* |
| :--- | :--- | :--- | :--- |
| **Método de conexión** | **API binaria RouterOS** (`8729` TLS / `8728`) | **API binaria RouterOS** (`8729` TLS / `8728`) | **Receptor Syslog** (UDP `5140`) + reglas/scripts en el router |
| **Configuración en MikroTik** | Mínima: activar `api-ssl`/`api` con usuario `read,api` | Mínima: activar `api-ssl`/`api` con usuario `read,api` (+ logs `ovpn,ppp` opcionales) | Requiere reglas de logging/firewall y/o scripts hacia el servidor |
| **Datos y funciones clave** | Inventario en vivo (DHCP + ARP), tráfico por interfaz (`bps`) y por equipo, conexiones activas, Netwatch, WireGuard, **túneles EoIP**, address-lists y `/log/print` | Monitorización dedicada de túneles **OpenVPN** (server + client), comparativa **En Línea vs Fuera de Línea**, auditoría de **última conexión**, flota multi-router y exportación CSV | Ingesta y análisis de eventos Syslog en tiempo real, radar GeoIP, bloqueos de firewall, concesiones DHCP y alertas por logs |
| **Control de acceso y autenticación** | Contraseña local admin + API Keys con scopes | **Active Directory (LDAP/LDAPS)** + RBAC por grupos (equipos y columnas visibles, modo *Solo Estado* por defecto) + admin local + API Keys | Contraseña / acceso estándar |
| **Seguridad y acceso web** | Caddy HTTPS (`8443`), cifrado AES-256-GCM en MongoDB, TOFU/pinning TLS | Caddy HTTPS (`8443`), cifrado AES-256-GCM (routers y Bind DN AD), TOFU/pinning TLS | Acceso HTTP/Docker estándar |
| **Cómo descargarla** | `git clone https://github.com/joseramondopico12/MikroVigia.git` | `git clone -b OVPN_Client https://github.com/joseramondopico12/MikroVigia.git` | `git clone -b v1 https://github.com/joseramondopico12/MikroVigia.git` |

---

## Características y Arquitectura Actual

- **100% vía API RouterOS (sin Syslog ni scripts `.rsc`):** Polling escalonado sobre conexión persistente (`8729` TLS por defecto con verificación TOFU/pinning, o `8728`) leyendo recursos, interfaces, DHCP, ARP, conexiones, Netwatch, WireGuard, túneles EoIP, address-lists, colas, rutas, pools y `/log/print`.
- **Gestión Multi-Router y Vista General (Panel NOC):** Configura hasta 50 routers desde la interfaz web, alterna entre routers individuales, la vista agregada de flota (`Flota`) o la pestaña dedicada **Vista General** para supervisar simultáneamente en tiempo real recursos (CPU/RAM/Disco), IP WAN, sensores, consumo de las interfaces elegidas y accesos al histórico compacto de 6 meses.
- **Navegación unificada en 6 pestañas:** *Resumen & Radar*, *Vista General*, *Equipos de la Red*, *Tráfico & Interfaces*, *Logs & Sistema* e *Informes IA*.
- **Informes IA (Fase 1 — Solo Lectura):** Analiza telemetría de flota, logs, Netwatch, WireGuard, EoIP y métricas históricas usando cualquier proveedor OpenAI-compatible o Anthropic (**Google Gemini**, **OpenAI**, **Anthropic Claude**, **Ollama 100% local** o endpoints personalizados), con **anonimización reversible** de IPv4/IPv6/MACs/dominios locales/nombres, programación diaria/semanal, histórico en MongoDB (`ai_reports`, retención configurable mediante `AI_REPORT_RETENTION_DAYS`) y entrega opcional por Webhook (`AI-REPORT`).
- **Webhooks salientes con firma HMAC-SHA256:** Notificaciones automáticas ante eventos críticos (`WAN-IP-CHANGE`, `MGMT-DENIED`, `NETWATCH-DOWN`, `AI-REPORT`) con protección anti-SSRF estricta (bloqueo de RFC1918/Docker/loopback, DNS pinning contra TOCTOU y bloqueo de redirecciones), cooldown y endpoint de prueba `POST /api/webhooks/test`.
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

### 2. Vista General (Panel NOC Multi-Router)
- **Supervisión simultánea en tiempo real:** Muestra una tarjeta por cada router MikroTik configurado con actualización instantánea vía WebSocket sin tener que cambiar de equipo.
- **Recursos, IP WAN y sensores por equipo:** Barras de CPU, RAM y Disco, IP WAN pública con copia rápida, modelo, versión de RouterOS, uptime y sensores de `/system/health`.
- **Selector independiente de interfaces:** Permite elegir por cada tarjeta exactamente qué interfaces monitorizar en la vista general (velocidades `↓ Rx / ↑ Tx` en vivo y totales acumulados), además de fijar routers favoritos (`⭐`) y filtrar por estado.

### 3. Equipos de la Red
![Equipos y Flujos MikroVigia](docs/img/mikrovigia_devices_flows.svg)
- **Inventario automático unificado:** Combina **DHCP Leases**, **tabla ARP**, **conexiones activas** y logs, enriquecido con detección de fabricante por MAC (OUI).
- **Estado y consumo:** Indicador de estado online/offline, consumo de tráfico (24h), buscador rápido y ficha individual para asignar **alias** e **icono** personalizado a cada dispositivo.

### 4. Tráfico & Interfaces
- **Análisis WAN vs LAN en tiempo real:** Clasificación por dirección del tráfico (*Entrante / Saliente / Lateral*).
- **Consumo acumulado por equipo:** Estadísticas persistidas en MongoDB (24h / Histórico).
- **Tráfico por interfaz (`bps`):** Selector de interfaces monitorizadas e historial de caídas **UP/DOWN**.
- **Distribución de protocolos y mapa de calor 24h:** Identificación visual de picos de actividad.

### 5. Logs & Sistema
- **Streaming en tiempo real:** Lectura de `/log/print` vía WebSockets con selector de intervalo de refresco (incluido modo *Tiempo real*).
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
| `PORT` | `8080` | Puerto de escucha HTTP de Node.js (útil en ejecución bare-metal) |
| `DATA_DIR` | `/app/data` | Directorio para persistir `mikrovigia-settings.json` |
| `MIKROVIGIA_HTTPS_PORT` | `8443` | Puerto HTTPS expuesto por Caddy |
| `MIKROVIGIA_HTTP_PORT` | `8080` | Puerto HTTP (redirección automática a HTTPS con validación de `Host`) |
| `MIKROVIGIA_ADMIN_PASSWORD` | *(obligatoria)* | Contraseña de acceso al panel web (mínimo 12 caracteres, si no se usa hash) |
| `MIKROVIGIA_ADMIN_PASSWORD_HASH` | *(vacío)* | Alternativa recomendada: hash `scrypt$<saltHex>$<hashHex>` |
| `MIKROVIGIA_ENCRYPTION_KEY` | *(obligatoria)* | Clave maestra AES-256-GCM para cifrar contraseñas de routers en MongoDB |
| `MIKROVIGIA_ALLOWED_HOSTS` | *(vacío)* | Hosts permitidos para emisión TLS y redirección HTTP->HTTPS en Caddy |
| `MONGO_MIKROVIGIA_URL` / `MONGO_URL` | *(obligatoria)* | URI de conexión a MongoDB con credenciales (`authSource=mikrovigia`) |
| `ALLOW_UNAUTHENTICATED_MONGO` | `false` | Permite conectar sin credenciales a MongoDB en desarrollo local |
| `MIKROTIK_HOST` | *(vacío)* | IP o hostname del router MikroTik |
| `MIKROTIK_PORT` | `8729` | Puerto API (`8729` TLS por defecto, `8728` sin cifrar) |
| `MIKROTIK_TLS` | `true` | Conexión cifrada `api-ssl` (`8729`) |
| `MIKROTIK_TLS_VERIFY` | `tofu` | Verificación TLS (`tofu`, `pin`, `strict`, `insecure`) |
| `MIKROTIK_TLS_TOFU_ALLOW_WARNINGS` | `false` | Si es `true`, permite TOFU inicial con cert caducado o mismatch de host |
| `MIKROTIK_TLS_FINGERPRINT` | *(vacío)* | Huella SHA-256 esperada en modo `pin`/`tofu` |
| `MIKROTIK_TLS_CA_CERT` | *(vacío)* | Certificado CA personalizado en PEM para validar TLS del router |
| `MIKROTIK_ALLOW_LEGACY_MD5` | `false` | Habilita autenticación MD5 legacy (solo RouterOS `< 6.43`) |
| `MIKROTIK_ALLOWED_CIDRS` | *(vacío)* | Lista blanca de IPs/CIDRs de routers (necesaria para destinos `172.16.0.0/12`) |
| `MIKROTIK_USER` | `mikrovigia` | Usuario de solo lectura en RouterOS |
| `MIKROTIK_PASSWORD` | *(vacío)* | Contraseña del usuario RouterOS |
| `MIKROTIK_WAN_INTERFACES` | `ether1,pppoe-out1` | Interfaces consideradas WAN |
| `MIKROTIK_MONITORED_INTERFACES` | *(vacío)* | Lista separada por comas de interfaces a monitorizar (vacío = todas) |
| `MIKROTIK_POLL_MS` | `5000` | Intervalo base de polling en milisegundos (`1000..3600000`, soporta modo tiempo real 1s) |
| `GEOIP_EXTERNAL_ENABLED` | `true` | Consultas GeoIP externas a `get.geojs.io` (`false` = solo caché local) |
| `WEBHOOK_URL` | *(vacío)* | URL destino pública para webhooks de eventos críticos (bloquea IPs privadas/Docker) |
| `WEBHOOK_EVENTS` | *(vacío)* | Eventos a notificar (`WAN-IP-CHANGE`, `MGMT-DENIED`, `NETWATCH-DOWN`) |
| `WEBHOOK_SECRET` | *(vacío)* | Secreto opcional para firma HMAC-SHA256 (`X-MikroVigia-Signature`) |
| `CORS_ALLOWED_ORIGINS` | *(vacío)* | Orígenes CORS adicionales separados por comas |
| `ALLOW_NO_ORIGIN_WS` | `false` | Permite conexiones WebSocket sin cabecera `Origin` (solo CLI/tests) |
| `TRUST_PROXY` | `loopback, linklocal, uniquelocal` | Subredes o saltos de proxy de confianza en Express |
| `HOST_PROC` | *(vacío)* | Ruta alternativa a `/proc` del host para métricas reales de la VM (ej. `/host/proc`) |
| `MIKROVIGIA_HOME_LAT` / `LNG` | `40.4168` / `-3.7038` | Coordenadas base del radar GeoIP (aceptadas también como `HOME_LAT` / `HOME_LNG`) |
| `MIKROVIGIA_HOME_LABEL` | `Mi Router` | Etiqueta del punto base en el radar (aceptada también como `HOME_LABEL`) |
| `TZ` | `Europe/Madrid` | Zona horaria de los contenedores |
| `METRICS_ARCHIVE_DAYS` | `180` | Retención en días del histórico compacto (bloques de 15 min) en MongoDB (`1..365`) |
| `AI_ENABLED` | `false` | Habilita el módulo de Informes IA (solo lectura) |
| `AI_CONNECTION_MODE` | `api` | Modo de conexión IA: `api` (nube) o `local` (Ollama / LM Studio) |
| `AI_PROVIDER` | `gemini` | Proveedor IA (`gemini`, `openai`, `anthropic`, `custom`, `ollama`, `local_custom`) |
| `AI_BASE_URL` | *(vacío)* | URL base personalizada del proveedor IA (vacío = preset del proveedor) |
| `AI_API_KEY` | *(vacío)* | Clave API del proveedor IA (requerida en proveedores cloud; opcional en local) |
| `AI_MODEL` | *(vacío)* | Modelo IA a utilizar (vacío = modelo recomendado del proveedor) |
| `AI_CUSTOM_PROMPT` | *(vacío)* | Instrucciones personalizadas para el enfoque del informe IA (máx. 4000 caracteres) |
| `AI_REDACT_SENSITIVE` | `true` | Anonimiza IPv4, IPv6, MACs, dominios internos y nombres antes de enviar a la IA |
| `AI_ALLOW_LOCAL_ENDPOINT` | `false` | Permite endpoints IA en red local/Docker (se activa automáticamente en modo `local`) |
| `AI_TIMEOUT_MS` | *(vacío)* | Timeout de petición IA en ms (`15000..300000`; por defecto 90s API / 180s Local) |
| `AI_REPORT_SCHEDULE` | `off` | Programación automática de informes IA (`off`, `daily`, `weekly`, `both`) |
| `AI_REPORT_HOUR` | `8` | Hora del día (`0..23`) para informes IA programados |
| `AI_REPORT_DAY_OF_WEEK` | `1` | Día de la semana (`0=Domingo .. 6=Sábado`) para informe semanal |
| `AI_REPORT_ROUTER_ID` | `all` | Ámbito por defecto de informes IA (`all` o ID de router) |
| `AI_REPORT_DELIVER_WEBHOOK` | `false` | Entrega automática de informes IA a `WEBHOOK_URL` (evento `AI-REPORT`) |
| `AI_REPORT_RETENTION_DAYS` | `30` | Retención de informes IA en días (`0` = sin límite, `1..3650`) |

---

## Ejecución Bare-Metal (sin Docker) y Rotación de Claves

### Arranque directo con Node.js (bare-metal)
1. Instala Node.js 20+ y una instancia de MongoDB 6+.
2. Copia `.env.example` a `.env`, ajusta `PORT`, `DATA_DIR` (por ejemplo `./data`), `MONGO_MIKROVIGIA_URL` (o `MONGO_URL`), `MIKROVIGIA_ADMIN_PASSWORD` (o `MIKROVIGIA_ADMIN_PASSWORD_HASH`) y `MIKROVIGIA_ENCRYPTION_KEY`.
3. Exporta las variables de entorno y arranca el servidor desde `app/`:

```bash
cd app
npm ci --omit=dev
set -a && source ../.env && set +a
node server.js
```

*(Si ejecutas `node server.js` detrás de Nginx/Caddy en el mismo host o red privada, mantén `TRUST_PROXY=loopback, linklocal, uniquelocal`; si expones Node.js directamente sin proxy inverso, fija `TRUST_PROXY=false`).*

### Rotación de clave maestra (`MIKROVIGIA_ENCRYPTION_KEY`) y credenciales de MongoDB

1. **Rotación de credenciales de MongoDB (`MONGO_APP_PASSWORD` / `MONGO_INITDB_ROOT_PASSWORD`):**
   - Conéctate a MongoDB con `mongosh` usando el usuario administrador y actualiza la contraseña del usuario de aplicación en la base de datos `mikrovigia`:
     ```javascript
     use mikrovigia
     db.updateUser("mikrovigia_app", { pwd: "NUEVA_PASSWORD_SEGURA" })
     ```
   - Actualiza `MONGO_APP_PASSWORD` y `MONGO_MIKROVIGIA_URL` en `.env` y reinicia el servicio (`docker compose up -d mikrovigia-ui` o reinicio del proceso Node.js).
2. **Rotación de `MIKROVIGIA_ENCRYPTION_KEY`:**
   - Las contraseñas de los routers en `mikrotik_config` están cifradas con AES-256-GCM usando un AAD ligado a su `_id`.
   - Antes de cambiar `MIKROVIGIA_ENCRYPTION_KEY`: anota las contraseñas de tus routers (o prepárate para reintroducirlas), actualiza `MIKROVIGIA_ENCRYPTION_KEY` en `.env`, reinicia `mikrovigia-ui` y vuelve a guardar la contraseña de cada router desde **Gestionar Routers MikroTik** (o limpia `mikrotik_config` en MongoDB para reimportarlas).

---

## Seguridad implementada (v3.1.1)

- **Permisos mínimos en RouterOS:** Usuario dedicado de solo lectura (`policy=read,api`) y restricción de IP origen tanto en `/ip service` como en `/user`.
- **Cifrado de credenciales en reposo:** Las contraseñas de routers MikroTik se cifran en MongoDB con **AES-256-GCM** usando `MIKROVIGIA_ENCRYPTION_KEY` (AAD ligada al `routerId`) y protección contra reenvío de claves guardadas al cambiar destino o desactivar TLS.
- **Cifrado en tránsito y pinning TLS estricto:** Reverse proxy Caddy con TLS local en `:8443`, validación de cabecera `Host` en redirección HTTP `:8080`, `Strict-Transport-Security` y `MIKROVIGIA_ALLOWED_HOSTS`; conexión API-SSL (`8729`, TLS 1.2+) por defecto hacia MikroTik con rechazo en TOFU inicial ante certificados caducados o con mismatch de host (salvo pinning explícito o `MIKROTIK_TLS_TOFU_ALLOW_WARNINGS=true`).
- **Autenticación, CSRF estricto, rate-limiting LRU y sesiones WebSocket:** Hash con `scrypt` + `crypto.timingSafeEqual`, bloqueo temporal contra fuerza bruta en `/api/login`, evicción TTL/LRU y persistencia en MongoDB para fallos de API Key y lockouts, límite de sesiones activas, validación estricta de `Origin`/`Sec-Fetch-Site`/`Referer` en peticiones mutadoras por cookie, `trust proxy` limitado a subredes internas y revocación inmediata de sockets WebSocket.
- **Protección anti-SSRF con DNS pinning y API Keys con scopes:** Política estricta en webhooks (bloqueo de IPs RFC1918/Docker/loopback/reservadas, redirecciones `3xx` y TOCTOU DNS mediante conexión directa a la IP validada), restricción por defecto de subredes Docker `172.16.0.0/12` en destinos RouterOS (`MIKROTIK_ALLOWED_CIDRS`), firma HMAC-SHA256 en webhooks y redacción completa de topología LAN (`devices`, MACs de interfaces, `blacklist.items`, `topTalkers`/`topDestinations` y `/api/mikrotik/device-traffic`) para API Keys con solo `read:stats`.
- **Cabeceras HTTP defensivas y CSP estricto:** `Content-Security-Policy` estricto (`script-src 'self'`, `style-src 'self'` sin estilos ni handlers inline, ni `ws:` sin cifrar), `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy` y ocultación de `X-Powered-By`.
- **Protección contra XSS y CSV Injection:** Sanitización estricta de todos los campos procedentes del router y saneado en exportaciones CSV.
- **Contenedores endurecidos, digests inmutables y redes aisladas:** Dos redes Docker (`mikrovigia_frontend` y `mikrovigia_backend` con `internal: true`), imágenes base fijadas por digest `@sha256:...`, `.dockerignore` en `app/`, usuario MongoDB dedicado `readWrite`, `read_only: true` en `mikrovigia-ui`, `no-new-privileges:true`, `cap_drop: ALL`, usuario no-root (`node`), límites de CPU/RAM y rotación de logs Docker.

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
