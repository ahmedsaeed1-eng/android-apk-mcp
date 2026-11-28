#!/usr/bin/env bash
set -euo pipefail

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
demo="$project/demo"
sdk_root=""
for candidate in "${ANDROID_HOME:-}" "${ANDROID_SDK_ROOT:-}" "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
    if [[ -n "$candidate" && -d "$candidate/build-tools" ]]; then
        sdk_root="$candidate"
        break
    fi
done
[[ -n "$sdk_root" ]] || fail "Android SDK was not found. Set ANDROID_HOME to its directory."

build_tools="$sdk_root/build-tools/36.0.0"
android_jar="$sdk_root/platforms/android-35/android.jar"
[[ -f "$android_jar" ]] || fail "Missing Android SDK platform 35. Run: sdkmanager 'platforms;android-35'"
for tool in aapt2 d8 zipalign apksigner; do
    [[ -x "$build_tools/$tool" ]] || fail "Missing SDK tool $tool. Run: sdkmanager 'build-tools;36.0.0'"
done
for tool in javac jar keytool; do
    command -v "$tool" >/dev/null || fail "Missing $tool. Install JDK 17 and add it to PATH."
done

output="$demo/out"
mkdir -p "$output" "$demo/.build"
stage=$(mktemp -d "$demo/.build/fixtures.XXXXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
key="$stage/fixture.p12"
# Both fixture versions use the same throwaway signing key.
ANDROID_APK_MCP_FIXTURE_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]')
export ANDROID_APK_MCP_FIXTURE_PASSWORD
keytool -genkeypair -keystore "$key" -storetype PKCS12 \
    -storepass:env ANDROID_APK_MCP_FIXTURE_PASSWORD -alias mcp-demo -keyalg RSA \
    -keysize 2048 -validity 3650 -dname 'CN=MCP Demo Fixture' -noprompt

for version in 1 2; do
    build="$stage/v$version"
    classes="$build/classes"
    dex="$build/dex"
    mkdir -p "$classes" "$dex"

    source="$demo/src/org/mcp/demo"
    sources=("$source/MainActivity.java")
    if [[ "$version" == 2 ]]; then
        sources+=("$source/AboutActivity.java")
    fi
    javac --release 8 -encoding UTF-8 -cp "$android_jar" -d "$classes" "${sources[@]}"
    "$build_tools/d8" --lib "$android_jar" --min-api 23 --output "$dex" \
        "$classes"/org/mcp/demo/*.class
    "$build_tools/aapt2" link -I "$android_jar" --manifest "$demo/manifest-v$version.xml" \
        -o "$build/unsigned.apk"
    jar uMf "$build/unsigned.apk" -C "$dex" classes.dex
    "$build_tools/zipalign" -f 4 "$build/unsigned.apk" "$build/aligned.apk"
    "$build_tools/apksigner" sign --ks "$key" --ks-key-alias mcp-demo \
        --ks-pass env:ANDROID_APK_MCP_FIXTURE_PASSWORD \
        --out "$stage/demo-v$version.apk" "$build/aligned.apk"
    "$build_tools/apksigner" verify "$stage/demo-v$version.apk"
done

mv -f "$stage/demo-v1.apk" "$stage/demo-v2.apk" "$output/"
printf '%s\n' "$output/demo-v1.apk" "$output/demo-v2.apk"
