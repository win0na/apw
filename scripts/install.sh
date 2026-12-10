#!/bin/sh
# Install apw from a GitHub release.
#
#   curl -fsSL https://raw.githubusercontent.com/win0na/apw/main/scripts/install.sh | sh
#
# Options:
#   --prefix DIR     install under DIR (default: $APW_PREFIX or ~/.local)
#   --version TAG    install a specific release tag (default: newest release)
#   -h, --help       show this text
set -eu

REPO=win0na/apw
PREFIX=${APW_PREFIX:-$HOME/.local}
VERSION=${APW_VERSION:-}

die() {
    echo "apw: $*" >&2
    exit 1
}

usage() {
    cat <<'EOF'
Install apw from a GitHub release.

  curl -fsSL https://raw.githubusercontent.com/win0na/apw/main/scripts/install.sh | sh

Options:
  --prefix DIR     install under DIR (default: $APW_PREFIX or ~/.local)
  --version TAG    install a specific release tag (default: newest release)
  -h, --help       show this text
EOF
}

while [ $# -gt 0 ]; do
    case $1 in
        --prefix)
            [ $# -ge 2 ] || die "--prefix needs a directory"
            PREFIX=$2
            shift 2
            ;;
        --version)
            [ $# -ge 2 ] || die "--version needs a tag such as v0.5.1"
            VERSION=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown option: $1"
            ;;
    esac
done

for tool in curl tar install; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done
if ! command -v sha256sum >/dev/null 2>&1 && ! command -v shasum >/dev/null 2>&1; then
    die "sha256sum or shasum is required"
fi

verify_checksum() {
    dir=$1
    file=$2
    if command -v sha256sum >/dev/null 2>&1; then
        (cd "$dir" && sha256sum -c "$file" >/dev/null)
    else
        (cd "$dir" && shasum -a 256 -c "$file" >/dev/null)
    fi
}

os=$(uname -s)
arch=$(uname -m)
case "$os" in
    Linux)
        case "$arch" in
            x86_64|amd64) target=x86_64-unknown-linux-gnu ;;
            aarch64|arm64)
                die "no aarch64 Linux release yet; build from source:
  cargo install --git https://github.com/$REPO --locked"
                ;;
            *) die "unsupported architecture: $arch" ;;
        esac
        ;;
    Darwin)
        case "$arch" in
            x86_64) target=x86_64-apple-darwin ;;
            arm64|aarch64) target=aarch64-apple-darwin ;;
            *) die "unsupported architecture: $arch" ;;
        esac
        ;;
    *) die "unsupported system: $os" ;;
esac

if [ -z "$VERSION" ]; then
    # `releases/latest` skips pre-releases, so fall back to the API while the
    # newest release is one.
    latest=$(curl -fsSL -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO/releases/latest" 2>/dev/null || true)
    VERSION=${latest##*/}
    case $VERSION in
        v[0-9]*) ;;
        *)
            VERSION=$(curl -fsSL "https://api.github.com/repos/$REPO/releases?per_page=1" 2>/dev/null |
                sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
            ;;
    esac
fi
case $VERSION in
    v[0-9]*) ;;
    *) die "cannot find a release; pass --version vX.Y.Z" ;;
esac

number=${VERSION#v}
archive="apw-$number-$target.tar.gz"
base="https://github.com/$REPO/releases/download/$VERSION"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "apw: downloading $archive"
if ! curl -fsSL "$base/$archive" -o "$tmp/$archive"; then
    if [ "$os" = Darwin ]; then
        die "no $archive in $VERSION; install with:
  nix profile install github:$REPO
  or build a checkout: cargo install --path . --locked --no-default-features"
    fi
    die "no $archive in $VERSION"
fi
curl -fsSL "$base/$archive.sha256" -o "$tmp/$archive.sha256" ||
    die "no checksum for $archive in $VERSION"
verify_checksum "$tmp" "$archive.sha256" ||
    die "checksum mismatch for $archive"

tar -xzf "$tmp/$archive" -C "$tmp"
tree="$tmp/apw-$number-$target"
[ -x "$tree/bin/apw" ] || die "archive has no bin/apw"

install -d "$PREFIX/bin"
install -m 0755 "$tree/bin/apw" "$PREFIX/bin/apw"

if "$PREFIX/bin/apw" --version >/dev/null 2>&1; then
    echo "apw: installed $PREFIX/bin/apw ($("$PREFIX/bin/apw" --version))"
else
    echo "apw: installed $PREFIX/bin/apw, but it did not start" >&2
    if [ "$os" = Darwin ]; then
        echo "apw: check Gatekeeper and that the archive matches $(uname -m)" >&2
    else
        echo "apw: check that glibc and libdbus-1 are present" >&2
    fi
fi

case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *) echo "apw: add $PREFIX/bin to PATH, then run: apw login" ;;
esac
