# MikroVigia v2.4.0 - Interfaz Web y Motor Analitico API MikroTik
FROM node:20.18.1-alpine@sha256:24fb6aa7020d9a20b00d6da6d1714187c45ed00d1eb4adb01395843c338b9372

WORKDIR /app

ARG TZDATA_VERSION=2026f-r0

COPY package.json package-lock.json ./
RUN apk add --no-cache "tzdata=${TZDATA_VERSION}" && \
    npm ci --omit=dev

COPY . ./
RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 8080

ENV PORT=8080
ENV DATA_DIR=/app/data
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
