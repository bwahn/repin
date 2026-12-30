# syntax=docker/dockerfile:1
#
# Shared image for the repin demo lab's two containers. The only difference
# between tomcat-managed and tomcat-unmanaged is the LAYOUT build arg, which
# controls whether CATALINA_HOME and CATALINA_BASE are separated (managed) or
# the same static directory (unmanaged). Multi-arch: eclipse-temurin publishes
# amd64/arm64 manifests, and the Tomcat distribution is pure Java, so no
# --platform pin is needed anywhere in this file.
FROM eclipse-temurin:21-jdk-noble

ARG LAYOUT=managed
ARG TOMCAT_VERSION=10.1.62
ARG TOMCAT_SHA512=ca776bf4045d3eadc2ede1b9bb2c33fc52ce1d102b63ca635ec6c0e515140027c6be7a15b2c1e1d8d8692aeaf25a72de99ca0f14135c3e1d163eedaf3dac5a54
ARG JDK_VERSION=21

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl ca-certificates openssl && \
    rm -rf /var/lib/apt/lists/*

# --- Stage the Tomcat engine: checksum-verified download from archive.apache.org ---
RUN set -eu; \
    mkdir -p "/opt/tomcat/versions/${TOMCAT_VERSION}"; \
    curl -fsSL -o /tmp/tomcat.tar.gz \
      "https://archive.apache.org/dist/tomcat/tomcat-10/v${TOMCAT_VERSION}/bin/apache-tomcat-${TOMCAT_VERSION}.tar.gz"; \
    echo "${TOMCAT_SHA512}  /tmp/tomcat.tar.gz" | sha512sum -c -; \
    tar -xzf /tmp/tomcat.tar.gz -C "/opt/tomcat/versions/${TOMCAT_VERSION}" --strip-components=1; \
    rm -f /tmp/tomcat.tar.gz; \
    chmod +x "/opt/tomcat/versions/${TOMCAT_VERSION}/bin/"*.sh; \
    ln -s "/opt/tomcat/versions/${TOMCAT_VERSION}" /opt/tomcat/current

# --- Stage the JDK under the same repin versions/<ver> + current layout ---
# (captures the base image's own JAVA_HOME before we override it below)
RUN set -eu; \
    mkdir -p /opt/java/versions; \
    ln -s "${JAVA_HOME}" "/opt/java/versions/${JDK_VERSION}"; \
    ln -s "/opt/java/versions/${JDK_VERSION}" /opt/java/current

ENV JAVA_HOME=/opt/java/current
ENV PATH="${JAVA_HOME}/bin:${PATH}"

# --- Compile the demo health servlet against this Tomcat's servlet-api.jar ---
COPY webapp/ /tmp/webapp-src/
RUN set -eu; \
    mkdir -p /tmp/webapp-build; \
    javac -cp "/opt/tomcat/versions/${TOMCAT_VERSION}/lib/servlet-api.jar" \
      -d /tmp/webapp-build \
      /tmp/webapp-src/com/repin/demo/HealthServlet.java

# --- Synthetic masker-test configs: placeholder secrets only, generated at
#     build time so dummy .key/.pem never touch the host or get committed ---
COPY conf/ /tmp/conf/
RUN set -eu; \
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
      -keyout /tmp/conf/demo-dummy.key -out /tmp/conf/demo-dummy.pem \
      -subj "/CN=repin-demo.invalid" >/dev/null 2>&1

# --- Lay out CATALINA_HOME/CATALINA_BASE per LAYOUT ---
RUN set -eu; \
    if [ "${LAYOUT}" = "managed" ]; then \
      INSTANCE_DIR=/var/lib/tomcat/app-a; \
    else \
      INSTANCE_DIR=/opt/tomcat/current; \
    fi; \
    mkdir -p "${INSTANCE_DIR}/conf" "${INSTANCE_DIR}/logs" "${INSTANCE_DIR}/temp" \
             "${INSTANCE_DIR}/work" "${INSTANCE_DIR}/bin" \
             "${INSTANCE_DIR}/webapps/ROOT/WEB-INF/classes/com/repin/demo"; \
    cp /tmp/conf/server.xml /tmp/conf/context.xml /tmp/conf/app.properties \
       /tmp/conf/demo-dummy.key /tmp/conf/demo-dummy.pem "${INSTANCE_DIR}/conf/"; \
    cp /tmp/conf/setenv.sh "${INSTANCE_DIR}/bin/setenv.sh"; \
    chmod +x "${INSTANCE_DIR}/bin/setenv.sh"; \
    cp /tmp/webapp-build/com/repin/demo/HealthServlet.class \
       "${INSTANCE_DIR}/webapps/ROOT/WEB-INF/classes/com/repin/demo/"; \
    cp /tmp/webapp-src/web.xml "${INSTANCE_DIR}/webapps/ROOT/WEB-INF/web.xml"; \
    rm -rf /tmp/conf /tmp/webapp-src /tmp/webapp-build

RUN mkdir -p /var/lib/repin

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
