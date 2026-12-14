# LogixPortal - imagen endurecida
# - Base Alpine con el paquete nginx del repositorio oficial de Alpine
#   (recibe los parches de seguridad de Alpine; detectado por Trivy en el Gate 3)
# - Corre como usuario sin privilegios "nginx", en el puerto 8080
# - Archivos del sitio propiedad de root y solo lectura
FROM alpine:3.24

RUN apk upgrade --no-cache \
 && apk add --no-cache nginx \
 && rm -rf /etc/nginx/http.d /var/www

COPY nginx.conf /etc/nginx/nginx.conf
COPY site/ /usr/share/nginx/html/
RUN chmod -R a=rX /usr/share/nginx/html

USER nginx
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ >/dev/null || exit 1

CMD ["nginx", "-e", "stderr", "-g", "daemon off;"]
