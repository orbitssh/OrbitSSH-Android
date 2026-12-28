#!/usr/bin/env bash
set -euo pipefail

with_timeout() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout "$secs" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout "$secs" "$@"
  else
    "$@"
  fi
}

for APK in "app/build/outputs/apk/debug/app-debug.apk" "app/build/outputs/apk/release/app-release.apk"; do
  echo "=== Smoke testing $APK ==="
  test -f "$APK"
  with_timeout 30 adb uninstall com.orbitssh.mobile >/dev/null 2>&1 || true
  sleep 2
  with_timeout 15 adb logcat -c || true
  with_timeout 60 adb install -r "$APK"
  # Avoid `am start -W` binder hang after rapid uninstall/reinstall on headless SwiftShader API 34
  with_timeout 30 adb shell am start -n com.orbitssh.mobile/.MainActivity
  sleep 6

  PID="$(with_timeout 15 adb shell pidof com.orbitssh.mobile | tr -d '\r')"
  echo "Running PID: $PID"
  test -n "$PID"

  CRASHES="$(with_timeout 15 adb logcat -d -b crash)"
  if [[ -n "$CRASHES" ]]; then
    echo "Crash detected for $APK:"
    echo "$CRASHES"
    exit 1
  fi
  with_timeout 15 adb shell am force-stop com.orbitssh.mobile || true
done

echo "=== Emulator cold-start smoke test passed for Debug & R8 Release APKs ==="
