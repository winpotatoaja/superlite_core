#!/usr/bin/env bash
set -euo pipefail
: "${OPENWRT_VERSION:?}"
: "${OPENWRT_TARGET:?}"
: "${OPENWRT_SUBTARGET:?}"
: "${OPENWRT_ARCH:?}"
: "${OUTPUT_ARCH:?}"
: "${CMAKE_PROCESSOR:?}"
: "${EXPECTED_ELF_CLASS:?}"
: "${EXPECTED_MACHINE:?}"
: "${OPENWRT_SDK_ROOT:?}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
WORK_ROOT="$REPO_ROOT/.build/openwrt-matrix/$OPENWRT_VERSION-$OPENWRT_ARCH"
DEPS_DIR="$WORK_ROOT/deps"
NGTCP2_VERSION=1.7.0
NGTCP2_SHA256=e07c79090f96f6738fabab2129657c53f0cc05164de3662592581ca5425617b1
SDK_ROOT="$(cd -- "$OPENWRT_SDK_ROOT" && pwd)"
OUTPUT_ROOT="$REPO_ROOT/core-output"
JOBS=${JOBS:-4}
mkdir -p "$DEPS_DIR"

echo "== OpenWrt $OPENWRT_VERSION / $OPENWRT_TARGET-$OPENWRT_SUBTARGET / $OPENWRT_ARCH =="
TOOLCHAIN_DIR="$(find "$SDK_ROOT/staging_dir" -mindepth 1 -maxdepth 1 -type d -name 'toolchain-*musl*' -print -quit)"
SYSROOT="$(find "$SDK_ROOT/staging_dir" -mindepth 1 -maxdepth 1 -type d -name 'target-*' -print -quit)"
test -n "$TOOLCHAIN_DIR"
test -n "$SYSROOT"
TARGET_CC="$(find "$TOOLCHAIN_DIR/bin" -maxdepth 1 \( -type f -o -type l \) \( -name '*-openwrt-linux-musl*gcc' -o -name '*-openwrt-linux-gcc' \) -print -quit)"
test -n "$TARGET_CC"
TARGET_PREFIX="${TARGET_CC%gcc}"
TARGET_AR="${TARGET_PREFIX}ar"
TARGET_RANLIB="${TARGET_PREFIX}ranlib"
TARGET_STRIP="${TARGET_PREFIX}strip"
TARGET_READELF="${TARGET_PREFIX}readelf"
HOST_PKG_CONFIG="$(command -v pkg-config)"
for tool in "$TARGET_CC" "$TARGET_AR" "$TARGET_RANLIB"; do test -x "$tool"; done
if [ ! -x "$TARGET_READELF" ]; then TARGET_READELF="$(command -v readelf)"; fi

echo "Toolchain: $TOOLCHAIN_DIR"
echo "Compiler: $TARGET_CC"
echo "Sysroot: $SYSROOT"

OPENWRT_SOURCE_ROOT="$DEPS_DIR/openwrt-source"
if [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/gmp/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/nettle/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/openssl/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/gettext-full/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/libiconv-full/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/libunistring/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/libs/libxml2/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/package/devel/gperf/Makefile" ] ||
   [ ! -f "$OPENWRT_SOURCE_ROOT/include/openssl-module.mk" ]; then
  rm -rf "$OPENWRT_SOURCE_ROOT"
  git clone --depth 1 --filter=blob:none --sparse --branch "v$OPENWRT_VERSION" https://github.com/openwrt/openwrt.git "$OPENWRT_SOURCE_ROOT"
  git -C "$OPENWRT_SOURCE_ROOT" sparse-checkout set package/libs/gmp package/libs/nettle package/libs/openssl package/libs/gettext-full package/libs/libiconv-full package/libs/libunistring package/libs/libxml2 package/devel/gperf include
fi
mkdir -p "$SDK_ROOT/package/libs" "$SDK_ROOT/include" "$SDK_ROOT/package/devel"
for package in gmp nettle openssl gettext-full libiconv-full libunistring libxml2; do
  rm -rf "$SDK_ROOT/package/libs/$package"
  cp -a "$OPENWRT_SOURCE_ROOT/package/libs/$package" "$SDK_ROOT/package/libs/"
done
rm -rf "$SDK_ROOT/package/devel/gperf"
cp -a "$OPENWRT_SOURCE_ROOT/package/devel/gperf" "$SDK_ROOT/package/devel/"
cp "$OPENWRT_SOURCE_ROOT/include/openssl-module.mk" "$SDK_ROOT/include/"
if [ ! -f "$SDK_ROOT/package/feeds/packages/gnutls/Makefile" ]; then
  (cd "$SDK_ROOT" && ./scripts/feeds update packages && ./scripts/feeds install -p packages gnutls)
fi
test -f "$SDK_ROOT/package/feeds/packages/gnutls/Makefile"

cat >> "$SDK_ROOT/.config" <<'CONFIG'
CONFIG_PACKAGE_libgmp=y
CONFIG_PACKAGE_libnettle=y
CONFIG_PACKAGE_libgnutls=y
CONFIG_GNUTLS_ALPN=y
CONFIG_PACKAGE_libopenssl=y
CONFIG_OPENSSL_WITH_ASM=y
CONFIG_OPENSSL_WITH_TLS13=y
CONFIG_OPENSSL_WITH_CHACHA_POLY1305=y
CONFIG_OPENSSL_PREFER_CHACHA_OVER_GCM=y
# CONFIG_LIBNETTLE_MINI is not set
# CONFIG_GNUTLS_PKCS11 is not set
# CONFIG_GNUTLS_EXT_LIBTASN1 is not set
# CONFIG_GNUTLS_TPM is not set
# CONFIG_GNUTLS_CRYPTODEV is not set
# CONFIG_PACKAGE_libgnutls-dane is not set
# CONFIG_OPENSSL_ENGINE is not set
CONFIG
(cd "$SDK_ROOT" && make defconfig)

make -C "$SDK_ROOT" -j"$JOBS" package/libs/gmp/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/nettle/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/openssl/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/gettext-full/host/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/feeds/packages/gnutls/compile V=s
test -f "$SYSROOT/usr/include/gnutls/gnutls.h"
test -f "$SYSROOT/usr/include/openssl/evp.h"
test -e "$SYSROOT/usr/lib/libgnutls.so"
test -e "$SYSROOT/usr/lib/libcrypto.so"

NGTCP2_ARCHIVE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION.tar.xz"
NGTCP2_SOURCE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION"
NGTCP2_BUILD="$DEPS_DIR/ngtcp2-build"
if [ ! -f "$NGTCP2_ARCHIVE" ]; then
  curl -fL --retry 3 --connect-timeout 20 "https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.xz" -o "$NGTCP2_ARCHIVE"
fi
printf '%s  %s\n' "$NGTCP2_SHA256" "$NGTCP2_ARCHIVE" | sha256sum -c -
if [ ! -d "$NGTCP2_SOURCE" ]; then tar -xJf "$NGTCP2_ARCHIVE" -C "$DEPS_DIR"; fi

export CC="$TARGET_CC" AR="$TARGET_AR" RANLIB="$TARGET_RANLIB"
export PKG_CONFIG="$HOST_PKG_CONFIG" PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export PKG_CONFIG_LIBDIR="$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR" CFLAGS="-Os -pipe"
export LDFLAGS="-L$SYSROOT/usr/lib -Wl,-rpath-link,$SYSROOT/usr/lib"
"$HOST_PKG_CONFIG" --modversion gnutls
cmake -S "$NGTCP2_SOURCE" -B "$NGTCP2_BUILD" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_SYSTEM_NAME=Linux \
  -DCMAKE_SYSTEM_PROCESSOR="$CMAKE_PROCESSOR" \
  -DCMAKE_C_COMPILER="$TARGET_CC" -DCMAKE_AR="$TARGET_AR" -DCMAKE_RANLIB="$TARGET_RANLIB" \
  -DCMAKE_SYSROOT="$SYSROOT" -DCMAKE_FIND_ROOT_PATH="$SYSROOT" \
  -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
  -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY \
  -DCMAKE_PREFIX_PATH="$SYSROOT/usr" -DPKG_CONFIG_EXECUTABLE="$HOST_PKG_CONFIG" \
  -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY -DCMAKE_INSTALL_PREFIX="$SYSROOT/usr" \
  -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_LIB_ONLY=ON -DENABLE_GNUTLS=ON \
  -DENABLE_OPENSSL=OFF -DENABLE_BORINGSSL=OFF -DENABLE_PICOTLS=OFF \
  -DENABLE_WOLFSSL=OFF -DENABLE_SHARED_LIB=ON -DENABLE_STATIC_LIB=ON -DBUILD_TESTING=OFF
cmake --build "$NGTCP2_BUILD" --parallel "$JOBS"
cmake --install "$NGTCP2_BUILD"

BUILD_DIR="$WORK_ROOT/udp-custom"
mkdir -p "$BUILD_DIR"
"$TARGET_CC" -I"$REPO_ROOT/UDP-Custom/include" -I"$SYSROOT/usr/include" \
  -Os -pipe -std=c11 -Wall -Wextra -Wpedantic -Werror \
  "$REPO_ROOT/UDP-Custom/src/wire.c" "$REPO_ROOT/UDP-Custom/src/udp_frag.c" \
  "$REPO_ROOT/UDP-Custom/src/xplus_ports.c" "$REPO_ROOT/UDP-Custom/src/quic_gnutls_tls.c" \
  "$REPO_ROOT/UDP-Custom/src/quic_transport.c" "$REPO_ROOT/UDP-Custom/src/socks5.c" \
  "$REPO_ROOT/UDP-Custom/cmd/udpc-hysteria-socks5/main.c" \
  -L"$SYSROOT/usr/lib" -Wl,-rpath-link,"$SYSROOT/usr/lib" -Wl,-z,relro -Wl,-z,now \
  -lngtcp2_crypto_gnutls -lngtcp2 -lgnutls -lcrypto -o "$BUILD_DIR/udp-custom"
if [ -x "$TARGET_STRIP" ]; then "$TARGET_STRIP" --strip-unneeded "$BUILD_DIR/udp-custom"; fi

ELF_INFO="$("$TARGET_READELF" -h "$BUILD_DIR/udp-custom")"
printf '%s\n' "$ELF_INFO" | grep -Eq "Class:.*$EXPECTED_ELF_CLASS"
printf '%s\n' "$ELF_INFO" | grep -Fq "$EXPECTED_MACHINE"
"$TARGET_READELF" -d "$BUILD_DIR/udp-custom" > "$BUILD_DIR/dynamic-dependencies.txt"
for soname in libngtcp2.so.16 libngtcp2_crypto_gnutls.so.8 libgnutls.so.30 libcrypto.so.3; do
  grep -Fq "$soname" "$BUILD_DIR/dynamic-dependencies.txt"
done

DEST="$OUTPUT_ROOT/$OPENWRT_VERSION/$OUTPUT_ARCH/usr"
mkdir -p "$DEST/bin" "$DEST/lib"
install -m 0755 "$BUILD_DIR/udp-custom" "$DEST/bin/udp-custom"
cp -a "$SYSROOT/usr/lib/libngtcp2.so"* "$DEST/lib/"
cp -a "$SYSROOT/usr/lib/libngtcp2_crypto_gnutls.so"* "$DEST/lib/"
test -x "$DEST/bin/udp-custom"
test -s "$DEST/lib/libngtcp2.so.16"
test -s "$DEST/lib/libngtcp2_crypto_gnutls.so.8"
if [ -n "${ALIAS_ARCH:-}" ]; then
  ALIAS_DEST="$OUTPUT_ROOT/$OPENWRT_VERSION/$ALIAS_ARCH/usr"
  mkdir -p "$ALIAS_DEST/bin" "$ALIAS_DEST/lib"
  cp -a "$DEST/bin/udp-custom" "$ALIAS_DEST/bin/udp-custom"
  cp -a "$DEST/lib/." "$ALIAS_DEST/lib/"
fi
file "$DEST/bin/udp-custom"
"$TARGET_READELF" -d "$DEST/bin/udp-custom" | grep NEEDED
du -h "$DEST/bin/udp-custom" "$DEST/lib/"*
