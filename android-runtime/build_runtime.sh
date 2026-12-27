#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SCRIPT_DIR}/src/main/java"
BUILD_DIR="${SCRIPT_DIR}/build"
CLASSES_DIR="${BUILD_DIR}/classes"
DIST_DIR="${SCRIPT_DIR}/dist"

ANDROID_SDK="${ANDROID_HOME:-/opt/android-sdk}"
ANDROID_JAR="${ANDROID_SDK}/platforms/android-35/android.jar"
D8_BIN="${ANDROID_SDK}/build-tools/35.0.0/d8"

if [[ ! -f "${ANDROID_JAR}" ]]; then
  echo "ERROR: android.jar not found at ${ANDROID_JAR}" >&2
  exit 1
fi
if [[ ! -x "${D8_BIN}" ]]; then
  echo "ERROR: d8 not found at ${D8_BIN}" >&2
  exit 1
fi

rm -rf "${BUILD_DIR}" "${DIST_DIR}"
mkdir -p "${CLASSES_DIR}" "${DIST_DIR}"

echo "[1/3] Compiling runtime Java sources with javac (Java 11 target for ART/d8 compatibility)..."
mapfile -t JAVA_FILES < <(find "${SRC_DIR}" -name '*.java' | sort)
javac \
  --release 11 \
  -Xlint:deprecation \
  -cp "${ANDROID_JAR}" \
  -d "${CLASSES_DIR}" \
  "${JAVA_FILES[@]}"

echo "[2/3] Converting bytecode to DEX with d8 (--min-api 21)..."
mapfile -t CLASS_FILES < <(find "${CLASSES_DIR}" -name '*.class' | sort)
"${D8_BIN}" \
  --min-api 21 \
  --lib "${ANDROID_JAR}" \
  --output "${DIST_DIR}" \
  "${CLASS_FILES[@]}"

echo "[3/3] Verifying output DEX..."
ls -lh "${DIST_DIR}/classes.dex"
echo "Done: ${DIST_DIR}/classes.dex"
