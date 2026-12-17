FROM caddy:2.8.4-alpine@sha256:af32e97399febea808609119bb21544d0265c58a02836576e32a2d082c262c17

# Strip file capabilities (cap_net_bind_service) so Caddy can exec as non-root with cap_drop: ALL and no-new-privileges
RUN cp /usr/bin/caddy /usr/bin/caddy.stripped && \
    mv /usr/bin/caddy.stripped /usr/bin/caddy && \
    chmod 0755 /usr/bin/caddy && \
    mkdir -p /data /config && \
    chown -R 1000:1000 /data /config

USER 1000:1000
