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

if [[ -f "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk" ]]; then
  echo "=== Running Android OS instrumentation tests (Keystore, SQLite WAL, JNI, lock/duress, app language) ==="
  with_timeout 30 adb uninstall com.orbitssh.mobile >/dev/null 2>&1 || true
  with_timeout 30 adb uninstall com.orbitssh.mobile.test >/dev/null 2>&1 || true
  with_timeout 60 adb install -r "app/build/outputs/apk/debug/app-debug.apk"
  with_timeout 60 adb install -r "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"
  INST_OUT="$(with_timeout 180 adb shell am instrument -w -e class com.orbitssh.mobile.ProductionHardeningInstrumentedTest,com.orbitssh.mobile.AppLanguageInstrumentedTest com.orbitssh.mobile.test/androidx.test.runner.AndroidJUnitRunner)"
  echo "$INST_OUT"
  if ! echo "$INST_OUT" | grep -q "OK (" || echo "$INST_OUT" | grep -qE "FAILURES!!!|INSTRUMENTATION_FAILED|Process crashed"; then
    echo "ERROR: Instrumentation test suite failed!" >&2
    exit 1
  fi
  with_timeout 30 adb uninstall com.orbitssh.mobile.test >/dev/null 2>&1 || true
  with_timeout 30 adb uninstall com.orbitssh.mobile >/dev/null 2>&1 || true
fi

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

  # Verify background -> lock/sleep -> wake -> foreground resume lifecycle stability
  with_timeout 15 adb shell input keyevent 3
  sleep 2
  with_timeout 15 adb shell input keyevent 223 || true
  sleep 1
  with_timeout 15 adb shell input keyevent 224 || true
  with_timeout 15 adb shell wm dismiss-keyguard || true
  with_timeout 30 adb shell am start -n com.orbitssh.mobile/.MainActivity
  sleep 3

  RESUME_PID="$(with_timeout 15 adb shell pidof com.orbitssh.mobile | tr -d '\r')"
  echo "Resumed PID: $RESUME_PID"
  test -n "$RESUME_PID"

  RESUME_CRASHES="$(with_timeout 15 adb logcat -d -b crash)"
  if [[ -n "$RESUME_CRASHES" ]]; then
    echo "Crash detected after background/lock resume for $APK:"
    echo "$RESUME_CRASHES"
    exit 1
  fi
  with_timeout 15 adb shell am force-stop com.orbitssh.mobile || true
done

echo "=== Emulator cold-start & background/lock-resume smoke test passed for Debug & R8 Release APKs ==="
