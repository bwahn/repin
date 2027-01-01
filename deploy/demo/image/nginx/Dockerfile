# syntax=docker/dockerfile:1
#
# Shared image for the repin demo lab's two nginx containers. LAYOUT
# controls whether the repin-owned symlink (/opt/nginx/current) is
# separated from a static instance dir (managed) or is itself the static
# dir (unmanaged), mirroring deploy/demo/image/Dockerfile's Tomcat LAYOUT
# convention. All version directories' sbin/nginx binaries are copies of
# this exact image's own /usr/sbin/nginx, so their shared library
# dependencies (OpenSSL/PCRE, as linked by the nginx:1.25 Debian package)
# always match this container's libc/libssl — never downloaded or built
# separately.
FROM nginx:1.25-bookworm

ARG LAYOUT=managed

# --- Stage three repin "versions/<version>" directories from this image's
#     own nginx binary: 1.25.3 and 1.25.4 are healthy (both ship a
#     html/health.html); 1.25.5-fail omits health.html on purpose, so a
#     swap onto it makes the post-swap healthcheck fail (exit 2, auto
#     rollback) without needing a different nginx build at all. ---
RUN set -eu; \
    for v in 1.25.3 1.25.4 1.25.5-fail; do \
      mkdir -p "/opt/nginx/versions/${v}/sbin" "/opt/nginx/versions/${v}/html"; \
      cp /usr/sbin/nginx "/opt/nginx/versions/${v}/sbin/nginx"; \
      if [ "${v}" != "1.25.5-fail" ]; then \
        echo "OK ${v}" > "/opt/nginx/versions/${v}/html/health.html"; \
      fi; \
    done

# --- External, version-independent prefix/conf (the allowlisted
#     /var/lib/nginx root, per docs/manifest-schema.md nginx fields) ---
RUN mkdir -p /var/lib/nginx/instance/logs /var/log/nginx/repin-demo
COPY conf/nginx.conf /var/lib/nginx/instance/nginx.conf
COPY conf/broken.conf /var/lib/nginx/instance/broken.conf

# --- Lay out /opt/nginx/current per LAYOUT ---
RUN set -eu; \
    if [ "${LAYOUT}" = "managed" ]; then \
      ln -s /opt/nginx/versions/1.25.3 /opt/nginx/current; \
    else \
      cp -r /opt/nginx/versions/1.25.3 /opt/nginx/current; \
    fi

RUN mkdir -p /var/lib/repin

ENV NGINX_HOME=/opt/nginx/current
ENV NGINX_PREFIX=/var/lib/nginx/instance
ENV NGINX_CONF=/var/lib/nginx/instance/nginx.conf

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
