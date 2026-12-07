#!/usr/bin/env bash
# Needs mbedTLS 3.x (Debian/Ubuntu: libmbedtls-dev).
# Extra include/library paths can be passed in CFLAGS / LDFLAGS.
set -e
cd "$(dirname "$0")"
mkdir -p bin
gcc -fdiagnostics-color=always -g -Wall -Wextra $CFLAGS -Iinclude \
    src/slice.c src/bytes.c src/uri.c src/allocator.c src/vec.c src/socket.c src/tls_mbedtls.c src/http1.1.c \
    tests/code.c \
    $LDFLAGS -lmbedtls -lmbedx509 -lmbedcrypto -lm -o bin/http1.1
