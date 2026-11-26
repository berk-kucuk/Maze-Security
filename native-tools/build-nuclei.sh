#!/usr/bin/env bash
###############################################################################
# Maze Security — nuclei (Go) cross-build for Android
#
# nuclei is written in Go, so it does NOT use the C autotools pipeline in
# build.sh. This script cross-compiles it with the Go toolchain + NDK clang and
# drops it at app/src/main/jniLibs/<abi>/libnuclei.so (exec'd from nativeLibraryDir,
# no root). Templates are NOT bundled — see the note at the bottom.
#
# Usage:
#   ./build-nuclei.sh                 # arm64-v8a
#   ABIS="arm64-v8a x86_64" ./build-nuclei.sh
#
# Requirements: Go 1.21+, Android NDK r26+ (ANDROID_NDK_HOME), git, internet.
###############################################################################
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
JNI="$ROOT/app/src/main/jniLibs"
API=26
ABIS="${ABIS:-arm64-v8a}"
NUCLEI_PKG="github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"

command -v go >/dev/null || { echo "ERROR: Go not found (need 1.21+)."; exit 1; }

NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$NDK" ]; then
  local_sdk="${ANDROID_HOME:-$HOME/Android/Sdk}"
  NDK="$(ls -d "$local_sdk"/ndk/* 2>/dev/null | sort -V | tail -1 || true)"
fi
[ -n "$NDK" ] && [ -d "$NDK" ] || { echo "ERROR: NDK not found. Set ANDROID_NDK_HOME."; exit 1; }
TC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"

abi_to_cc() {
  case "$1" in
    arm64-v8a)   echo "aarch64-linux-android${API}-clang GOARCH=arm64" ;;
    x86_64)      echo "x86_64-linux-android${API}-clang GOARCH=amd64" ;;
    armeabi-v7a) echo "armv7a-linux-androideabi${API}-clang GOARCH=arm GOARM=7" ;;
    *) echo ""; ;;
  esac
}

for abi in $ABIS; do
  spec="$(abi_to_cc "$abi")"
  [ -n "$spec" ] || { echo "skip unknown abi $abi"; continue; }
  cc="$TC/$(echo "$spec" | awk '{print $1}')"
  goarch_kv="$(echo "$spec" | cut -d' ' -f2-)"
  echo ">> building nuclei for $abi ($goarch_kv)"
  mkdir -p "$JNI/$abi"
  env CGO_ENABLED=1 GOOS=android CC="$cc" $goarch_kv \
    GOBIN="$JNI/$abi" \
    go install -ldflags="-s -w" "$NUCLEI_PKG"
  # go install names it "nuclei"; rename to the lib*.so the app expects.
  if [ -f "$JNI/$abi/nuclei" ]; then mv -f "$JNI/$abi/nuclei" "$JNI/$abi/libnuclei.so"; fi
  echo "   -> $JNI/$abi/libnuclei.so"
done

cat <<'NOTE'

Done. NOTE ON TEMPLATES:
  nuclei does nothing without templates. They are large (~thousands of YAML
  files) and updated constantly, so they are NOT shipped in the APK.
  Options:
   1. Put a templates dir on the device and have the app copy it to
      filesDir/tooldata/nuclei-templates (NucleiScanner passes it with -t).
   2. Or add a one-time "download templates" action in the app that fetches
      them into that dir (nuclei -update-templates needs HOME writable, which
      NucleiScanner already sets).
NOTE
