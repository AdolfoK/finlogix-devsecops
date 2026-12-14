# LogixPortal - imagen endurecida
# - Nginx oficial "unprivileged": corre como usuario nginx (UID 101), no como root
# - Escucha en el puerto 8080 (no requiere privilegios)
# - Archivos del sitio propiedad de root y solo lectura para nginx
FROM nginxinc/nginx-unprivileged:stable-alpine

USER root
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY site/ /usr/share/nginx/html/
RUN chmod -R a=rX /usr/share/nginx/html

USER 101
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1
