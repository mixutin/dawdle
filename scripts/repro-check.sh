#!/usr/bin/env bash
# Build the `dawdle` release binary twice from two copies of the source tree
# in different directories and compare SHA-256 hashes. Exits non-zero if they
# differ. See docs/RELEASE.md. Usage: scripts/repro-check.sh [target-triple]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
target=${1:-$(rustc -vV | sed -n 's/^host: //p')}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Fixed inputs. Paths are remapped so the checkout and cargo home locations do
# not leak into the binary (they would also identify the builder).
export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
export CARGO_INCREMENTAL=0
export TZ=UTC LC_ALL=C
cargo_home=${CARGO_HOME:-$HOME/.cargo}

build() {
    local dir=$1
    mkdir -p "$dir"
    git -C "$root" archive --format=tar HEAD | tar -x -C "$dir"
    (
        cd "$dir"
        RUSTFLAGS="--remap-path-prefix=$dir=/build --remap-path-prefix=$cargo_home=/cargo -C link-arg=-Wl,--build-id=none" \
            cargo build --release --locked --target "$target" -p dawdle-shell --quiet
    )
    sha256sum "$dir/target/$target/release/dawdle" | cut -d' ' -f1
}

a=$(build "$work/a")
b=$(build "$work/second-copy")
echo "build 1: $a"
echo "build 2: $b"
if [ "$a" = "$b" ]; then
    echo "reproducible"
else
    echo "NOT reproducible" >&2
    exit 1
fi
