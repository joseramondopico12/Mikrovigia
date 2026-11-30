# Issue #3: El mapa del Radar muestra "API KEY REQUIRED" (carto.com/basemaps/apikey)

- **Estado:** Resuelto
- **Prioridad:** Alta
- **Componente afectado:** `app/public/app.js` (`initWorldMap`) y `app/public/style.css`

---

## Descripcion del problema

Al cargar el **Radar Mundial de Intentos Externos**, los tiles del mapa base (`https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png`) devuelven imagenes con el texto **`API KEY REQUIRED - carto.com/basemaps/apikey`**, impidiendo ver el mapa geografico.

---

## Causa raiz

CARTO ha pasado a exigir API Key para el uso de sus basemaps (`basemaps.cartocdn.com`), por lo que ya no es viable usarlo sin registro en un proyecto plug-and-play.

---

## Solucion propuesta

1. Sustituir el proveedor de tiles en `app/public/app.js` por **OpenStreetMap** (`https://tile.openstreetmap.org/{z}/{x}/{y}.png`), que no requiere API Key.
2. Aplicar un filtro CSS oscuro al contenedor de tiles de Leaflet (`.leaflet-tile-pane`) en `app/public/style.css` (`filter: invert(100%) hue-rotate(180deg) brightness(92%) contrast(90%)`) para mantener la estetica oscura del panel sin afectar a los marcadores ni a las lineas cometa.
3. Verificar que la `Content-Security-Policy` en `app/server.js` permite `https://tile.openstreetmap.org` (actualmente ya incluye `https:` en `img-src`).
