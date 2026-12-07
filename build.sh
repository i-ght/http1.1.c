#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
mkdir -p bin
gcc -fdiagnostics-color=always -g -Wall -Wextra -Iinclude src/slice.c src/bytes.c src/uri.c src/allocator.c src/vec.c src/socket.c src/http1.1.c tests/code.c -lm -o bin/http1.1
