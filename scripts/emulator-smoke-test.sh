#!/usr/bin/env bash
set -euo pipefail

for APK in "artifacts/OrbitSSH-android-debug.apk" "artifacts/OrbitSSH-android-release.apk"; do
  echo "=== Smoke testing $APK ==="
  adb uninstall com.orbitssh.mobile >/dev/null 2>&1 || true
  adb logcat -c
  adb install -r "$APK"
  adb shell am start -W -n com.orbitssh.mobile/.MainActivity
  sleep 6
  PID="$(adb shell pidof com.orbitssh.mobile | tr -d '\r')"
  echo "Running PID: $PID"
  test -n "$PID"
  CRASHES="$(adb logcat -d -b crash)"
  if [[ -n "$CRASHES" ]]; then
    echo "$CRASHES"
    exit 1
  fi
done
echo "=== Emulator cold-start smoke test passed for Debug & R8 Release APKs ==="
