#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../../.." && pwd)
PROJECT_DIR="$REPO_ROOT/UDP- Custom"
SDK_ROOT=${OPENWRT_SDK_ROOT:?Set OPENWRT_SDK_ROOT to the extracted OpenWrt 25.12.5 x86/64 SDK}
SDK_ROOT=$(CDPATH= cd -- "$SDK_ROOT" && pwd)
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
OUT_DIR="$PROJECT_DIR/.build/openwrt25-x86_64"
DEPS_DIR="$OUT_DIR/deps"
NGTCP2_VERSION=1.7.0
NGTCP2_SHA256=e07c79090f96f6738fabab2129657c53f0cc05164de3662592581ca5425617b1
NGTCP2_ARCHIVE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION.tar.xz"
NGTCP2_SOURCE="$DEPS_DIR/ngtcp2-$NGTCP2_VERSION"
NGTCP2_BUILD="$DEPS_DIR/ngtcp2-build"
PACKAGE_NAME=udp-custom

printf '%s\n' "== OpenWrt SDK: 25.12.5 / x86/64 =="
printf 'SDK root: %s\n' "$SDK_ROOT"
find "$SDK_ROOT/staging_dir" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort

TOOLCHAIN_DIR=
for candidate in "$SDK_ROOT"/staging_dir/toolchain-x86_64_*_musl; do
    if [ -d "$candidate" ]; then TOOLCHAIN_DIR=$candidate; break; fi
done
if [ -z "$TOOLCHAIN_DIR" ]; then
    printf '%s\n' "ERROR: x86_64 musl toolchain staging directory was not found."
    false
fi
SYSROOT="$SDK_ROOT/staging_dir/target-x86_64_musl"
if [ ! -d "$SYSROOT" ]; then
    SYSROOT=$(find "$SDK_ROOT/staging_dir" -mindepth 1 -maxdepth 1 -type d -name 'target-x86_64*' -print -quit)
fi
test -n "$SYSROOT"
TARGET_PREFIX="$TOOLCHAIN_DIR/bin/x86_64-openwrt-linux-musl-"
TARGET_CC="${TARGET_PREFIX}gcc"
TARGET_AR="${TARGET_PREFIX}ar"
TARGET_RANLIB="${TARGET_PREFIX}ranlib"
TARGET_STRIP="${TARGET_PREFIX}strip"
TARGET_READELF=$(command -v readelf)
HOST_PKG_CONFIG=$(command -v pkg-config)

test -x "$TARGET_CC"
test -x "$TARGET_READELF"
test -d "$SYSROOT"
mkdir -p "$OUT_DIR" "$DEPS_DIR"

printf 'Toolchain dir: %s\n' "$TOOLCHAIN_DIR"
printf 'Compiler: %s\n' "$TARGET_CC"
printf 'Sysroot: %s\n' "$SYSROOT"

OPENWRT_SOURCE_ROOT="$DEPS_DIR/openwrt-source-25.12.5"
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
    git clone --depth 1 --filter=blob:none --sparse --branch v25.12.5 \
        https://github.com/openwrt/openwrt.git "$OPENWRT_SOURCE_ROOT"
    git -C "$OPENWRT_SOURCE_ROOT" sparse-checkout set \
        package/libs/gmp package/libs/nettle package/libs/openssl \
        package/libs/gettext-full package/libs/libiconv-full \
        package/libs/libunistring package/libs/libxml2 \
        package/devel/gperf include
fi
printf 'OpenWrt recipe source: '
git -C "$OPENWRT_SOURCE_ROOT" log -1 --format='%h %s'

mkdir -p "$SDK_ROOT/package/libs" "$SDK_ROOT/include"
for package in gmp nettle openssl gettext-full libiconv-full libunistring libxml2; do
    rm -rf "$SDK_ROOT/package/libs/$package"
    cp -a "$OPENWRT_SOURCE_ROOT/package/libs/$package" "$SDK_ROOT/package/libs/"
done
mkdir -p "$SDK_ROOT/package/devel"
rm -rf "$SDK_ROOT/package/devel/gperf"
cp -a "$OPENWRT_SOURCE_ROOT/package/devel/gperf" "$SDK_ROOT/package/devel/"
cp "$OPENWRT_SOURCE_ROOT/include/openssl-module.mk" "$SDK_ROOT/include/"

mkdir -p "$SDK_ROOT/package/$PACKAGE_NAME"
cp "$SCRIPT_DIR/package/Makefile" "$SDK_ROOT/package/$PACKAGE_NAME/Makefile"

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
CONFIG_PACKAGE_udp-custom=y
CONFIG
(cd "$SDK_ROOT" && make defconfig)

printf '%s\n' "== Build target crypto development dependencies =="
make -C "$SDK_ROOT" -j"$JOBS" package/libs/gmp/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/nettle/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/openssl/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/libs/gettext-full/host/compile V=s
make -C "$SDK_ROOT" -j"$JOBS" package/feeds/packages/gnutls/compile V=s

test -f "$SYSROOT/usr/include/gnutls/gnutls.h"
test -f "$SYSROOT/usr/include/openssl/evp.h"
test -e "$SYSROOT/usr/lib/libgnutls.so"
test -e "$SYSROOT/usr/lib/libcrypto.so"

printf '%s\n' "== Download and cross-build pinned ngtcp2 with GnuTLS =="
if [ ! -f "$NGTCP2_ARCHIVE" ]; then
    curl -fL --retry 3 "https://github.com/ngtcp2/ngtcp2/releases/download/v$NGTCP2_VERSION/ngtcp2-$NGTCP2_VERSION.tar.xz" -o "$NGTCP2_ARCHIVE"
fi
printf '%s  %s\n' "$NGTCP2_SHA256" "$NGTCP2_ARCHIVE" | sha256sum -c -
if [ ! -d "$NGTCP2_SOURCE" ]; then
    tar -xJf "$NGTCP2_ARCHIVE" -C "$DEPS_DIR"
fi

export CC="$TARGET_CC"
export AR="$TARGET_AR"
export RANLIB="$TARGET_RANLIB"
export PKG_CONFIG="$HOST_PKG_CONFIG"
export PKG_CONFIG_SYSROOT_DIR="$SYSROOT"
export PKG_CONFIG_LIBDIR="$SYSROOT/usr/lib/pkgconfig:$SYSROOT/usr/share/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR"
export CFLAGS="-Os -pipe"
export LDFLAGS="-L$SYSROOT/usr/lib -Wl,-rpath-link,$SYSROOT/usr/lib"

"$HOST_PKG_CONFIG" --modversion gnutls

cmake -S "$NGTCP2_SOURCE" -B "$NGTCP2_BUILD" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_SYSTEM_NAME=Linux \
    -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
    -DCMAKE_C_COMPILER="$TARGET_CC" \
    -DCMAKE_AR="$TARGET_AR" \
    -DCMAKE_RANLIB="$TARGET_RANLIB" \
    -DCMAKE_SYSROOT="$SYSROOT" \
    -DCMAKE_FIND_ROOT_PATH="$SYSROOT" \
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER \
    -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
    -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY \
    -DCMAKE_PREFIX_PATH="$SYSROOT/usr" \
    -DPKG_CONFIG_EXECUTABLE="$HOST_PKG_CONFIG" \
    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
    -DCMAKE_INSTALL_PREFIX="$SYSROOT/usr" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_GNUTLS=ON \
    -DENABLE_OPENSSL=OFF \
    -DENABLE_BORINGSSL=OFF \
    -DENABLE_PICOTLS=OFF \
    -DENABLE_WOLFSSL=OFF \
    -DENABLE_SHARED_LIB=ON \
    -DENABLE_STATIC_LIB=ON \
    -DBUILD_TESTING=OFF
cmake --build "$NGTCP2_BUILD" --parallel "$JOBS"
cmake --install "$NGTCP2_BUILD"

printf '%s\n' "== Cross-compile the native C SOCKS5 frontend =="
"$TARGET_CC" \
    -I"$PROJECT_DIR/include" \
    -I"$SYSROOT/usr/include" \
    -Os -pipe -std=c11 -Wall -Wextra -Wpedantic -Werror \
    "$PROJECT_DIR/src/wire.c" \
    "$PROJECT_DIR/src/udp_frag.c" \
    "$PROJECT_DIR/src/xplus_ports.c" \
    "$PROJECT_DIR/src/quic_gnutls_tls.c" \
    "$PROJECT_DIR/src/quic_transport.c" \
    "$PROJECT_DIR/src/socks5.c" \
    "$PROJECT_DIR/cmd/udpc-hysteria-socks5/main.c" \
    -L"$SYSROOT/usr/lib" \
    -Wl,-rpath-link,"$SYSROOT/usr/lib" \
    -Wl,-z,relro -Wl,-z,now \
    -lngtcp2_crypto_gnutls -lngtcp2 -lgnutls -lcrypto \
    -o "$OUT_DIR/udp-custom"

if [ -x "$TARGET_STRIP" ]; then
    "$TARGET_STRIP" --strip-unneeded "$OUT_DIR/udp-custom"
fi
"$TARGET_READELF" -h "$OUT_DIR/udp-custom" | grep -q 'Class:.*ELF64'
"$TARGET_READELF" -h "$OUT_DIR/udp-custom" | grep -q 'Machine:.*X86-64'
"$TARGET_READELF" -l "$OUT_DIR/udp-custom" | grep -q 'Requesting program interpreter'
"$TARGET_READELF" -d "$OUT_DIR/udp-custom" > "$OUT_DIR/dynamic-dependencies.txt"

printf '%s\n' "== Build installable OpenWrt 25.12.5 x86_64 APK =="
PACKAGE_DIR="$SDK_ROOT/package/$PACKAGE_NAME"
mkdir -p "$PACKAGE_DIR/files"
cp "$OUT_DIR/udp-custom" "$PACKAGE_DIR/files/"
cp "$PROJECT_DIR/config/udp-custom.conf.example" "$PACKAGE_DIR/files/udp-custom.conf"
cp -a "$SYSROOT/usr/lib/libngtcp2.so"* "$PACKAGE_DIR/files/"
cp -a "$SYSROOT/usr/lib/libngtcp2_crypto_gnutls.so"* "$PACKAGE_DIR/files/"
test -s "$PACKAGE_DIR/files/udp-custom"
test -s "$PACKAGE_DIR/files/udp-custom.conf"
test -e "$PACKAGE_DIR/files/libngtcp2.so.16"
test -e "$PACKAGE_DIR/files/libngtcp2_crypto_gnutls.so.8"

make -C "$SDK_ROOT" -j"$JOBS" "package/$PACKAGE_NAME/compile" V=s
APK_PATH=$(find "$SDK_ROOT/bin/packages" -type f -name "$PACKAGE_NAME"-*.apk -print -quit)
if [ -z "$APK_PATH" ]; then
    printf '%s\n' "ERROR: OpenWrt x86_64 APK was not produced."
    find "$SDK_ROOT/bin/packages" -type f -name '*.apk' -print | tail -50
    false
fi
cp "$APK_PATH" "$OUT_DIR/"
printf 'OpenWrt package: %s\n' "$OUT_DIR/$(basename "$APK_PATH")"
file "$APK_PATH" | tee "$OUT_DIR/package-file-info.txt"
test -s "$APK_PATH"

{
    printf '%s\n' "OpenWrt release: 25.12.5"
    printf '%s\n' "Target: x86/64"
    printf '%s\n' "Architecture: x86_64"
    printf '%s\n' "Compiler: $TARGET_CC"
    printf '%s\n' "ngtcp2: $NGTCP2_VERSION (GnuTLS backend)"
    printf '%s\n' "Binary: udp-custom"
    printf '%s\n' "Package: $(basename "$APK_PATH")"
    printf '%s\n' "Runtime: not executed by this build-only workflow"
} > "$OUT_DIR/BUILD_INFO.txt"

printf '%s\n' "PASS: OpenWrt 25.12.5 x86_64 APK produced."
printf 'Binary size: '
wc -c < "$OUT_DIR/udp-custom"
printf 'Package size: '
wc -c < "$APK_PATH"
printf 'ELF interpreter and dependencies:\n'
grep -E 'interpreter|NEEDED' "$OUT_DIR/dynamic-dependencies.txt" || true
