# Issue #1: La interfaz web no responde tras levantar los contenedores

- **Estado:** Resuelto (pendiente de verificar en servidor)
- **Prioridad:** Alta
- **Rama:** `v1.2`
- **Componente afectado:** `mikrovigia-proxy` (Caddy `:8443` / `:8080`) y `mikrovigia-ui` (`:8080` interno)

---

## Causa raiz encontrada

`curl -kI https://localhost:8443` devolvia `tlsv1 alert internal error` porque Caddy (`:8443` con `tls internal`) no tenia habilitado `on_demand` para emitir el certificado local al vuelo segun el host/IP de entrada (`localhost` o IP LAN).

## Solucion aplicada

- Actualizado `proxy/Caddyfile` con `on_demand_tls` (validado contra `http://mikrovigia-ui:8080/api/health`) y `tls internal { on_demand }` en `:8443`.

---

## Descripcion del problema

Todos los contenedores se han lanzado aparentemente de forma correcta, pero al intentar acceder a la interfaz web desde el navegador esta no responde o no carga.

---

## Posibles causas identificadas

1. **Acceso por HTTP en lugar de HTTPS (`:8443`) o certificado interno de Caddy:**
   - `mikrovigia-proxy` escucha en `https://localhost:8443` (con certificado TLS local generado por Caddy) y redirige `http://localhost:8080` hacia `https://...:8443`.
   - Si se accede a `http://localhost:8443` sin `https://`, o si el navegador bloquea el certificado autofirmado sin aceptarlo, la pagina no cargara.
2. **`mikrovigia-proxy` no arranca porque `mikrovigia-ui` no pasa el `healthcheck`:**
   - `mikrovigia-proxy` tiene `depends_on: mikrovigia-ui (condition: service_healthy)`.
   - Si `mikrovigia-ui` falla al iniciar (por ejemplo, falta `MIKROVIGIA_ADMIN_PASSWORD` en `.env`, error de sintaxis o fallo en `wget` del healthcheck), Caddy queda esperando y los puertos `8080`/`8443` no responden.
3. **Conflicto de puertos en el host (`8080`, `8443` o `514`):**
   - Otro servicio en el equipo anfitrion (como un servidor web previo, otro proxy o Hyper-V/IIS en Windows) puede estar ocupando alguno de los puertos mapeados.
4. **Firewall local del equipo anfitrion:**
   - Si se accede desde otro dispositivo de la LAN (`https://<IP_SERVIDOR>:8443`), el firewall de Windows/Linux puede estar bloqueando los puertos `8443` y `8080`.

---

## Comandos de diagnostico (ejecutar en `D:\Desarrollo\MikroVigia`)

```bash
# 1. Ver estado real y healthchecks de todos los contenedores
docker compose ps

# 2. Revisar logs del proxy Caddy y de la UI Node.js
docker compose logs --tail=50 mikrovigia-proxy
docker compose logs --tail=50 mikrovigia-ui

# 3. Probar respuesta directa desde el host
curl -kI https://localhost:8443
```

---

## Criterios de cierre

- [ ] `docker compose ps` muestra todos los servicios en estado `Up (healthy)` / `Up`.
- [ ] `https://localhost:8443` responde con HTTP `200 OK` y carga el modal de acceso de **MikroVigia v1.2**.
- [ ] Documentada la causa raiz y la solucion aplicada.
