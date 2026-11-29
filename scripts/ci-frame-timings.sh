#!/usr/bin/env bash
# Exercise the installed CLI against a private Android Virtual Device and the signed Java demo.
set -euo pipefail

image='system-images;android-35;default;x86_64'
sdk="${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK}"
managers=("$sdk"/cmdline-tools/*/bin/avdmanager)
adb="$sdk/platform-tools/adb"
emulator="$sdk/emulator/emulator"
port=5586
serial="emulator-$port"
package=org.mcp.demo
if "$adb" devices | awk -v target="$serial" '$1 == target { seen=1 } END { exit !seen }'; then
    echo "The test emulator port is already in use: $serial" >&2
    exit 1
fi

work=$(mktemp -d)
export ANDROID_AVD_HOME="$work/avd"
mkdir "$ANDROID_AVD_HOME"
pid=''
cleanup() {
    rc=$?
    if ((rc != 0)); then
        if [[ -f "$work/emulator.log" ]]; then tail -80 "$work/emulator.log" >&2; fi
        if [[ -s "$work/frames.json" ]]; then cat "$work/frames.json" >&2; fi
        if [[ -n "$pid" ]]; then
            timeout 6 "$adb" -s "$serial" logcat -d -t 80 'AndroidRuntime:E' '*:S' >&2 || true
        fi
    fi
    if [[ -n "$pid" ]]; then
        timeout 5 "$adb" -s "$serial" emu kill >/dev/null 2>&1 || true
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap cleanup EXIT
printf 'no\n' | "${managers[0]}" create avd --name frame-test --package "$image" --device pixel_2
"$emulator" -avd frame-test -port "$port" -accel on -gpu swiftshader -cores 2 -memory 2048 \
    -no-window -no-audio -no-boot-anim -no-snapshot >"$work/emulator.log" 2>&1 &
pid=$!
target=("$adb" -s "$serial")
deadline=$((SECONDS + 360))
until [[ $(timeout 6 "${target[@]}" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; do
    if ! kill -0 "$pid" 2>/dev/null || ((SECONDS >= deadline)); then
        echo 'The Android emulator did not finish booting.' >&2
        exit 1
    fi
    sleep 2
done

"${target[@]}" shell input keyevent KEYCODE_WAKEUP
"${target[@]}" shell wm dismiss-keyguard
"${target[@]}" install demo/out/demo-v2.apk
"${target[@]}" shell am start -W -n "$package/.MainActivity"
# Read the real button bounds so the test does not depend on density, insets or screen size.
"${target[@]}" shell uiautomator dump /data/local/tmp/demo-ui.xml >/dev/null
"${target[@]}" exec-out cat /data/local/tmp/demo-ui.xml >"$work/ui.xml"
point=$(python - "$work/ui.xml" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET

for button in ET.parse(sys.argv[1]).iter("node"):
    if button.get("package") == "org.mcp.demo" and button.get("text", "").casefold() == "add sample":
        x1, y1, x2, y2 = map(int, re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", button.attrib["bounds"]).groups())
        print((x1 + x2) // 2, (y1 + y2) // 2)
        break
else:
    raise SystemExit("Could not locate the demo's Add sample button.")
PY
)
read -r x y <<<"$point"
"${target[@]}" shell dumpsys gfxinfo "$package" reset >/dev/null
for _ in {1..8}; do "${target[@]}" shell input tap "$x" "$y"; done
android-apk-mcp frame-timings --package "$package" --serial "$serial" | tee "$work/frames.json"
# Confirm all reported intervals fit inside the independently sampled lifetime of this guest.
"${target[@]}" exec-out cat /proc/uptime >"$work/uptime"
python - "$work/frames.json" "$work/uptime" <<'PY'
import json
import sys
from decimal import Decimal
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text())
assert report["package"] == "org.mcp.demo" and report["format"] == "android-gfxinfo-framestats", report
assert report["status"] == "available" and report["observed_frames"] > 0, report
guest_uptime = Decimal(Path(sys.argv[2]).read_text().split()[0])
# Linux publishes /proc/uptime truncated to hundredths of a second.
upper_ns = int((guest_uptime + Decimal("0.01")) * 1_000_000_000)
assert report["clock_validation"] == "device_uptime", report
assert 0 < report["device_uptime_upper_bound_ns"] <= upper_ns, report
assert 0 < report["elapsed_ns"]["p50"] <= report["elapsed_ns"]["max"] <= upper_ns, report
PY
