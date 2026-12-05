#!/bin/sh
# Builds the browser page into web/dist: the verifier for wasm32 plus static files.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}
cargo build --manifest-path "$root/Cargo.toml" --release --target wasm32-unknown-unknown -p cinderwick-web
mkdir -p "$root/web/dist"
cp "$target/wasm32-unknown-unknown/release/cinderwick_web.wasm" "$root/web/dist/cinderwick.wasm"
cp "$root/web/index.html" "$root/web/style.css" "$root/web/app.js" "$root/web/dist/"
ls -l "$root/web/dist"
