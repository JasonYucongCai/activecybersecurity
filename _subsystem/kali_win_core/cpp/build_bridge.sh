#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
OUT_DIR="${1:-$HOME/.local/bin}"
mkdir -p "$OUT_DIR"
g++ -std=c++17 -O2 -Wall -Wextra -Werror "$SCRIPT_DIR/kali_bridge.cpp" -o "$OUT_DIR/kali_bridge"
chmod +x "$OUT_DIR/kali_bridge"
printf 'Built %s\n' "$OUT_DIR/kali_bridge"
