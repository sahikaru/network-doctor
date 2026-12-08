#!/usr/bin/env bash
set -euo pipefail

# Start Network Doctor in Rust single-core Web Panel mode (--web).

DIR="$(cd "$(dirname "$0")" && pwd)"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8799}"
BIN="${DIR}/desktop/target/release/network-doctor"

if [[ ! -x "$BIN" ]]; then
  echo "Building Network Doctor Rust single-core binary..."
  cargo build --manifest-path "${DIR}/desktop/Cargo.toml" --release --locked
fi

echo "Starting Network Doctor Web Panel on http://${HOST}:${PORT}"
exec "$BIN" --web --host "$HOST" --port "$PORT"
