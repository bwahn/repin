#!/usr/bin/env bash
# Builds the two local upgrade fixtures used with `repin-agent apply
# --allow-local-artifact`: a healthy Tomcat upgrade and a deterministic
# failing one that triggers UnsupportedClassVersionError on startup.
#
# Output goes to deploy/demo/work/ (gitignored, never committed).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK_DIR="${SCRIPT_DIR}/work"

TOMCAT_VERSION="10.1.63"
TOMCAT_SHA512="389f995f6b4abd81a5862b11ab3f239dcd22a158cd62ef97020aed6b1d6780a286f451a75db955d75495185217151373234970ddaf0de91ab3ed29cb0ded3ec3"
TOMCAT_URL="https://archive.apache.org/dist/tomcat/tomcat-10/v${TOMCAT_VERSION}/bin/apache-tomcat-${TOMCAT_VERSION}.tar.gz"

for tool in curl tar zip unzip dd; do
  command -v "${tool}" >/dev/null 2>&1 || {
    echo "missing required tool: ${tool}" >&2
    exit 1
  }
done

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sha512_check() {
  file="$1"
  expected="$2"
  if command -v sha512sum >/dev/null 2>&1; then
    actual="$(sha512sum "${file}" | awk '{print $1}')"
  else
    actual="$(shasum -a 512 "${file}" | awk '{print $1}')"
  fi
  if [ "${actual}" != "${expected}" ]; then
    echo "checksum mismatch for ${file}" >&2
    echo "expected: ${expected}" >&2
    echo "actual:   ${actual}" >&2
    exit 1
  fi
}

validate_version() {
  case "$1" in
  *..*)
    echo "invalid artifact.version (contains ..): $1" >&2
    exit 1
    ;;
  *[!a-zA-Z0-9._-]*)
    echo "invalid artifact.version (disallowed characters): $1" >&2
    exit 1
    ;;
  esac
}

rm -rf "${WORK_DIR}"
mkdir -p "${WORK_DIR}"

echo "Downloading apache-tomcat-${TOMCAT_VERSION}.tar.gz ..."
curl -fsSL -o "${WORK_DIR}/apache-tomcat-${TOMCAT_VERSION}.tar.gz" "${TOMCAT_URL}"
sha512_check "${WORK_DIR}/apache-tomcat-${TOMCAT_VERSION}.tar.gz" "${TOMCAT_SHA512}"
echo "Download checksum verified (sha512)."

EXTRACT_DIR="${WORK_DIR}/extracted"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${WORK_DIR}/apache-tomcat-${TOMCAT_VERSION}.tar.gz" -C "${EXTRACT_DIR}" --strip-components=1
chmod +x "${EXTRACT_DIR}/bin/"*.sh

# --- Healthy fixture: the verified Tomcat distribution, repackaged with no
#     top-level wrapper directory so it extracts directly into a version dir. ---
HEALTHY_VERSION="${TOMCAT_VERSION}"
HEALTHY_TAR="${WORK_DIR}/tomcat-${HEALTHY_VERSION}.tar.gz"
(cd "${EXTRACT_DIR}" && tar -czf "${HEALTHY_TAR}" .)
HEALTHY_SHA256="$(sha256_of "${HEALTHY_TAR}")"

# --- Failing fixture: same distribution, but bin/bootstrap.jar's Bootstrap
#     class has its class-file major version patched to an impossible value
#     (0xFFFF), so the JVM refuses to load Tomcat's own entry point and
#     reliably logs java.lang.UnsupportedClassVersionError to catalina.out
#     the moment catalina.sh tries to start it. ---
FAIL_VERSION="${TOMCAT_VERSION}-fail"
FAIL_DIR="${WORK_DIR}/fail-build"
rm -rf "${FAIL_DIR}"
cp -R "${EXTRACT_DIR}" "${FAIL_DIR}"

PATCH_DIR="${WORK_DIR}/patch-tmp"
rm -rf "${PATCH_DIR}"
mkdir -p "${PATCH_DIR}"
BOOTSTRAP_JAR="${FAIL_DIR}/bin/bootstrap.jar"
CLASS_ENTRY="org/apache/catalina/startup/Bootstrap.class"
(cd "${PATCH_DIR}" && unzip -q -o "${BOOTSTRAP_JAR}" "${CLASS_ENTRY}")
# Class file format: bytes 0-3 are the 0xCAFEBABE magic, bytes 6-7 are the
# big-endian major version. No real JVM supports major version 0xFFFF.
printf '\xff\xff' | dd of="${PATCH_DIR}/${CLASS_ENTRY}" bs=1 seek=6 count=2 conv=notrunc 2>/dev/null
(cd "${PATCH_DIR}" && zip -q "${BOOTSTRAP_JAR}" "${CLASS_ENTRY}")
rm -rf "${PATCH_DIR}"

FAIL_TAR="${WORK_DIR}/tomcat-${FAIL_VERSION}.tar.gz"
(cd "${FAIL_DIR}" && tar -czf "${FAIL_TAR}" .)
FAIL_SHA256="$(sha256_of "${FAIL_TAR}")"

rm -rf "${EXTRACT_DIR}" "${FAIL_DIR}" "${WORK_DIR}/apache-tomcat-${TOMCAT_VERSION}.tar.gz"

validate_version "${HEALTHY_VERSION}"
validate_version "${FAIL_VERSION}"

cat <<EOF

Fixtures written to ${WORK_DIR}/ (gitignored, not committed):

  healthy fixture:
    artifact.version = ${HEALTHY_VERSION}
    artifact.local_path (relative to repo root) = deploy/demo/work/$(basename "${HEALTHY_TAR}")
    artifact.sha256  = ${HEALTHY_SHA256}

  failing fixture (triggers UnsupportedClassVersionError on startup):
    artifact.version = ${FAIL_VERSION}
    artifact.local_path (relative to repo root) = deploy/demo/work/$(basename "${FAIL_TAR}")
    artifact.sha256  = ${FAIL_SHA256}

Use these with 'repin-agent apply --allow-local-artifact' once the manifest
schema and CLI exist: set artifact.local_path to the path above and
artifact.sha256 to the printed hash in your manifest.
EOF
