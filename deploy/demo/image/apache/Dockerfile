# syntax=docker/dockerfile:1
#
# Shared image for the repin demo lab's two apache containers. LAYOUT
# controls whether the repin-owned symlink (/opt/apache/current) is
# separated from a static instance dir (managed) or is itself the static
# dir (unmanaged), mirroring deploy/demo/image/nginx/Dockerfile's LAYOUT
# convention. All version directories' bin/httpd binaries are copies of
# this exact image's own /usr/local/apache2/bin/httpd, and httpd.conf loads
# modules from this image's own /usr/local/apache2/modules — so APR/
# APR-Util/OpenSSL/PCRE shared library dependencies always match this
# container's libc/libssl, never downloaded or built separately.
FROM httpd:2.4-bookworm

ARG LAYOUT=managed

# curl is used only by this Compose service's own HEALTHCHECK (docker-
# compose.yml), never by repin-agent itself.
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

# --- Stage three repin "versions/<version>" directories from this image's
#     own httpd binary: 2.4.58 and 2.4.59 are healthy (both ship a
#     htdocs/health.html); 2.4.60-fail omits health.html on purpose, so a
#     swap onto it makes the post-swap healthcheck fail (exit 2, auto
#     rollback) without needing a different httpd build at all. ---
RUN set -eu; \
    for v in 2.4.58 2.4.59 2.4.60-fail; do \
      mkdir -p "/opt/apache/versions/${v}/bin" "/opt/apache/versions/${v}/htdocs"; \
      cp /usr/local/apache2/bin/httpd "/opt/apache/versions/${v}/bin/httpd"; \
      if [ "${v}" != "2.4.60-fail" ]; then \
        echo "OK ${v}" > "/opt/apache/versions/${v}/htdocs/health.html"; \
      fi; \
    done

# --- External, version-independent server-root/conf (the allowlisted
#     /var/lib/apache root, per docs/manifest-schema.md apache fields) ---
RUN mkdir -p /var/lib/apache/instance/logs /var/log/apache/repin-demo
COPY conf/httpd.conf /var/lib/apache/instance/httpd.conf
COPY conf/broken.conf /var/lib/apache/instance/broken.conf

# --- Lay out /opt/apache/current per LAYOUT ---
RUN set -eu; \
    if [ "${LAYOUT}" = "managed" ]; then \
      ln -s /opt/apache/versions/2.4.58 /opt/apache/current; \
    else \
      cp -r /opt/apache/versions/2.4.58 /opt/apache/current; \
    fi

RUN mkdir -p /var/lib/repin

ENV APACHE_HOME=/opt/apache/current
ENV APACHE_SERVER_ROOT=/var/lib/apache/instance
ENV APACHE_CONF=/var/lib/apache/instance/httpd.conf

COPY entrypoint.sh /usr/local/bin/repin-demo-entrypoint.sh
RUN chmod +x /usr/local/bin/repin-demo-entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/repin-demo-entrypoint.sh"]
