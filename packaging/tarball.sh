#!/usr/bin/env bash
# Build a relocatable tarball: dist/apw-<version>-<host-target>.tar.gz
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
HOST_TARGET="$(rustc -vV | awk '/^host: /{print $2}')"
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

# The macOS build is the command line only: no OpenTUI and no D-Bus.
BUILD_FLAG=
TAR_OWNER='--owner=0 --group=0 --numeric-owner'
case "$(uname -s)" in
    Darwin)
        BUILD_FLAG=--no-default-features
        TAR_OWNER=
        ;;
esac

NAME="apw-${VERSION}-${HOST_TARGET}"
STAGE="dist/${NAME}"
ARCHIVE="dist/${NAME}.tar.gz"

if [[ "${APW_SKIP_BUILD:-0}" != "1" ]]; then
  # shellcheck disable=SC2086
  cargo build --release --locked $BUILD_FLAG
fi

BIN="${TARGET_DIR}/release/apw"
if [[ ! -x "$BIN" ]]; then
  echo "error: no release binary at $BIN (unset APW_SKIP_BUILD to build it)" >&2
  exit 1
fi

rm -rf "$STAGE"
mkdir -p "$STAGE/bin" "$STAGE/docs"

install -m 0755 "$BIN" "$STAGE/bin/apw"
install -m 0644 LICENSE README.md "$STAGE/"
install -m 0644 docs/*.md "$STAGE/docs/"

rm -f "$ARCHIVE"
# shellcheck disable=SC2086
tar $TAR_OWNER -czf "$ARCHIVE" -C dist "$NAME"

echo "$ARCHIVE"
