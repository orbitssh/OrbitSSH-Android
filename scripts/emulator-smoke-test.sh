#!/usr/bin/env bash
set -euo pipefail

for APK in "artifacts/OrbitSSH-android-debug.apk" "artifacts/OrbitSSH-android-release.apk"; do
  echo "=== Smoke testing $APK ==="
  timeout 30 adb uninstall com.orbitssh.mobile >/dev/null 2>&1 || true
  sleep 2
  timeout 15 adb logcat -c || true
  timeout 60 adb install -r "$APK"
  # Avoid `am start -W` binder hang after rapid uninstall/reinstall on headless SwiftShader API 34
  timeout 30 adb shell am start -n com.orbitssh.mobile/.MainActivity
  sleep 6

  PID="$(timeout 15 adb shell pidof com.orbitssh.mobile | tr -d '\r')"
  echo "Running PID: $PID"
  test -n "$PID"

  CRASHES="$(timeout 15 adb logcat -d -b crash)"
  if [[ -n "$CRASHES" ]]; then
    echo "Crash detected for $APK:"
    echo "$CRASHES"
    exit 1
  fi
  timeout 15 adb shell am force-stop com.orbitssh.mobile || true
done

echo "=== Emulator cold-start smoke test passed for Debug & R8 Release APKs ==="
