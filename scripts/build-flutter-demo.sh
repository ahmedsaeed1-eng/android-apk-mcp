#!/usr/bin/env bash
set -euo pipefail

if ! command -v flutter >/dev/null; then
    printf '%s\n' 'Flutter was not found. Install Flutter 3.44.8 and add its bin directory to PATH.' >&2
    exit 1
fi

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
fixture="$project/demo/flutter"
cd -- "$fixture"

# Flutter fills in local.properties and the Gradle wrapper on a fresh checkout.
flutter pub get --enforce-lockfile
flutter build apk --release --target-platform android-arm64 --no-pub

output="$fixture/out"
mkdir -p "$output"
temporary_apk=$(mktemp "$output/.flutter-arm64.XXXXXXXXXX")
trap 'rm -f -- "$temporary_apk"' EXIT
cp "$fixture/build/app/outputs/flutter-apk/app-release.apk" "$temporary_apk"
mv -f "$temporary_apk" "$output/flutter-arm64.apk"
printf '%s\n' "$output/flutter-arm64.apk"
