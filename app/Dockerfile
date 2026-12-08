# MikroVigia v1.3.3 - Interfaz Web y Motor Analitico Syslog
FROM node:20.18.1-alpine

WORKDIR /app

COPY package*.json ./
RUN apk add --no-cache tzdata && \
    if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi

COPY . ./
RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 8080

ENV PORT=8080
ENV DATA_DIR=/app/data
ENV LOG_FILE=/var/log/syslog/router.log
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
