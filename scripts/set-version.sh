#!/usr/bin/env bash
# Called by semantic-release (prepare step): writes the release version into Cargo.toml
# and Cargo.lock. tauri.conf.json has no version, so Tauri uses Cargo's.
set -euo pipefail
v="$1"
sed -i -E '0,/^version = ".*"$/s//version = "'"$v"'"/' Cargo.toml
cargo update --workspace
grep -m1 '^version' Cargo.toml
