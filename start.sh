#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
PORT="${PORT:-8799}"

if [[ ! -x "$DIR/scanner/wifi_scanner" ]]; then
  echo "Compiling native macOS CoreWLAN scanner..."
  swiftc -O -module-cache-path /tmp/swift-mod-cache \
    "$DIR/scanner/wifi_scanner.swift" \
    -o "$DIR/scanner/wifi_scanner"
fi

echo "Starting Network Doctor on http://127.0.0.1:${PORT}"
exec python3 "$DIR/server.py"
