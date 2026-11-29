#!/usr/bin/env bash
# Print the absolute path to the verified project-local uv executable for setup.sh.
set -euo pipefail
umask 077

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
version=0.13.10
case $(uname -m) in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=aarch64 ;;
    *) fail "Automatic Python setup supports x86-64 and ARM64. Install Python 3.11+ or uv and rerun setup." ;;
esac
case $(uname -s) in
    Darwin) target="$arch-apple-darwin" ;;
    Linux)
        libc=gnu
        if ! getconf GNU_LIBC_VERSION >/dev/null 2>&1 && [[ -e "/lib/ld-musl-$arch.so.1" ]]; then
            libc=musl
        fi
        target="$arch-unknown-linux-$libc"
        ;;
    *) fail "Automatic Python setup supports Linux and macOS. Install Python 3.11+ or uv and rerun setup." ;;
esac

# First hash: official GitHub release asset. Second hash: its extracted uv member.
case "$target" in
    x86_64-apple-darwin)
        archive_sha=153e03197588204c04fc4c81cc4bafbfa4280222a385e4ee36a87aeec0ae63b4
        binary_sha=4ae0c9d36977fe47218549301930c4f7f9cf6706a9a30d75ad23ed496769d589 ;;
    aarch64-apple-darwin)
        archive_sha=e419bf07533bdbf48795fc793601c834dd79db57a8c49ce8e25cfe3a8639958d
        binary_sha=4ff271e49765b1d8ed72cfbf720401941efccac6b2997ce87bb05ee790312ab3 ;;
    x86_64-unknown-linux-gnu)
        archive_sha=bf65ac1a0af10f92c522d91ac096c7c0a39657647b155577e7836c2cbbb4526c
        binary_sha=bfe31619b549d39d9031cb2cadc5a95d1258efcad746628a3a6212da4ae5dfbf ;;
    aarch64-unknown-linux-gnu)
        archive_sha=14590f644805a6234ffe071154340669e38137f38e60aa9629690119704107d2
        binary_sha=54d8e2847b8da2889015e590ef80c4203e0730cd1b0c314da6d2dd11d5817217 ;;
    x86_64-unknown-linux-musl)
        archive_sha=5597970380083a340b7983af05a84824b4db1c62b7059c796935b7fd6dc95fd2
        binary_sha=5e6321edc3a35a1b43abc599e3cd9a2de24f192a3b2ace054990ef5e35af0aa8 ;;
    aarch64-unknown-linux-musl)
        archive_sha=68174084fe40b6300361c5b2038066120dc62c92920c22a0f31f6fc74b066b57
        binary_sha=9d6f95eef03cdbae753ef3d4ec7a400bff46071a6cc8406448c5eeb2ad69a3b4 ;;
esac
if command -v sha256sum >/dev/null 2>&1; then
    hash_command=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
    hash_command=(shasum -a 256)
else
    fail "Install sha256sum or shasum to verify the Python bootstrap."
fi
matches_sha() {
    local actual
    actual=$("${hash_command[@]}" < "$1") || return 1
    [[ ${actual%% *} == "$2" ]]
}

directory="$project/.tools/uv/$version/$target"
binary="$directory/uv"
if [[ -L "$binary" || ( -e "$binary" && ! -f "$binary" ) ]]; then
    fail "Expected a regular uv executable at $binary."
fi
if [[ -x "$binary" ]] && matches_sha "$binary" "$binary_sha"; then
    printf '%s\n' "$binary"
    exit 0
fi

command -v curl >/dev/null 2>&1 || fail "Install curl to download the Python bootstrap."
mkdir -p "$directory"
staging=$(mktemp -d "$directory/.bootstrap-XXXXXXXX")
trap 'rm -rf -- "$staging"' EXIT
archive="$staging/uv.tar.gz"
url="https://github.com/astral-sh/uv/releases/download/$version/uv-$target.tar.gz"
printf 'Downloading verified uv %s for %s…\n' "$version" "$target" >&2
curl --disable --fail --location --silent --show-error --retry 3 --connect-timeout 15 \
    --max-time 180 --proto '=https' --proto-redir '=https' --output "$archive" "$url"
matches_sha "$archive" "$archive_sha" || fail "uv release archive SHA-256 mismatch."
tar -xOzf "$archive" "uv-$target/uv" > "$staging/uv"
matches_sha "$staging/uv" "$binary_sha" || fail "Extracted uv executable SHA-256 mismatch."
chmod 700 "$staging/uv"
mv -f -- "$staging/uv" "$binary"
printf '%s\n' "$binary"
