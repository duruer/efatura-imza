#!/usr/bin/env bash
# Copies the bundles of one target into dist/ under stable, unique names:
#   efatura-ws_<version>_<os>-<arch><suffix>
# usage: collect.sh <version> <bundle-triple> <os> <arch>
set -euo pipefail
v="$1"; triple="$2"; os="$3"; arch="$4"
b="target/$triple/release/bundle"
mkdir -p dist
name="efatura-ws_${v}_${os}-${arch}"
shopt -s nullglob
case "$os" in
  windows)
    for f in "$b"/nsis/*-setup.exe; do cp "$f" "dist/$name-setup.exe"; done
    for f in "$b"/nsis/*-setup.exe.sig; do cp "$f" "dist/$name-setup.exe.sig"; done
    cp "target/$triple/release/efatura-ws.exe" "dist/$name-portable.exe"
    ;;
  linux)
    for f in "$b"/appimage/*.AppImage; do cp "$f" "dist/$name.AppImage"; done
    for f in "$b"/appimage/*.AppImage.sig; do cp "$f" "dist/$name.AppImage.sig"; done
    for f in "$b"/deb/*.deb; do cp "$f" "dist/$name.deb"; done
    for f in "$b"/rpm/*.rpm; do cp "$f" "dist/$name.rpm"; done
    ;;
  macos)
    for f in "$b"/macos/*.app.tar.gz; do cp "$f" "dist/$name.app.tar.gz"; done
    for f in "$b"/macos/*.app.tar.gz.sig; do cp "$f" "dist/$name.app.tar.gz.sig"; done
    for f in "$b"/dmg/*.dmg; do cp "$f" "dist/$name.dmg"; done
    ;;
esac
ls -la dist
# every target must provide an updater artifact and its signature
ls dist/*.sig >/dev/null
