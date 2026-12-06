#!/bin/sh
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
DEPS_DIR="$ROOT_DIR/.build/quic-deps"
PREFIX="$DEPS_DIR/install"
VERSION=1.7.0
ARCHIVE="$DEPS_DIR/ngtcp2-$VERSION.tar.xz"
SOURCE_DIR="$DEPS_DIR/ngtcp2-$VERSION"
BUILD_DIR="$DEPS_DIR/ngtcp2-build"
SHA256=e07c79090f96f6738fabab2129657c53f0cc05164de3662592581ca5425617b1

mkdir -p "$DEPS_DIR"
if [ ! -f "$ARCHIVE" ]; then
    curl -fL "https://github.com/ngtcp2/ngtcp2/releases/download/v$VERSION/ngtcp2-$VERSION.tar.xz" -o "$ARCHIVE"
fi
printf '%s  %s\n' "$SHA256" "$ARCHIVE" | sha256sum -c -
if [ ! -d "$SOURCE_DIR" ]; then
    tar -xJf "$ARCHIVE" -C "$DEPS_DIR"
fi
cmake -S "$SOURCE_DIR" -B "$BUILD_DIR" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DENABLE_LIB_ONLY=ON \
    -DENABLE_GNUTLS=ON \
    -DENABLE_OPENSSL=OFF \
    -DENABLE_BORINGSSL=OFF \
    -DENABLE_PICOTLS=OFF \
    -DENABLE_WOLFSSL=OFF \
    -DENABLE_SHARED_LIB=ON \
    -DENABLE_STATIC_LIB=ON \
    -DBUILD_TESTING=OFF
cmake --build "$BUILD_DIR" --parallel
cmake --install "$BUILD_DIR"
printf 'ngtcp2 %s with GnuTLS installed to %s\n' "$VERSION" "$PREFIX"
