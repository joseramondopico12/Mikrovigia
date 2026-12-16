# MikroVigia v2.0.0 - Interfaz Web y Motor Analitico API MikroTik
FROM node:20.18.1-alpine

WORKDIR /app

COPY package.json package-lock.json ./
RUN apk add --no-cache "tzdata>=2024b" && \
    npm ci --omit=dev

COPY . ./
RUN mkdir -p /app/data && chown -R node:node /app

USER node

EXPOSE 8080

ENV PORT=8080
ENV DATA_DIR=/app/data
ENV TZ=Europe/Madrid

CMD ["node", "server.js"]
