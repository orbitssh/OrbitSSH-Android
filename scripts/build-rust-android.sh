#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUST_DIR="$ROOT_DIR/rust"
JNI_OUT="$ROOT_DIR/core/bridge/src/main/jniLibs"
KT_OUT="$ROOT_DIR/core/bridge/src/main/java"
ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")

if [[ "${1:-}" == "--abis" && -n "${2:-}" ]]; then
  IFS=',' read -r -a ABIS <<< "$2"
fi

export PATH="$HOME/.cargo/bin:$PATH"
if [[ -z "${ANDROID_HOME:-}" && -d "$HOME/Library/Android/sdk" ]]; then
  export ANDROID_HOME="$HOME/Library/Android/sdk"
fi
if [[ -z "${ANDROID_NDK_HOME:-}" && -n "${ANDROID_HOME:-}" && -d "$ANDROID_HOME/ndk/27.2.12479018" ]]; then
  export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
fi

mkdir -p "$JNI_OUT" "$KT_OUT"

echo "==> Building host orbitssh-core for UniFFI metadata..."
(cd "$RUST_DIR" && cargo build --release -p orbitssh-core)

if [[ "$(uname -s)" == "Darwin" ]]; then
  HOST_LIB="$RUST_DIR/target/release/liborbitssh_core.dylib"
else
  HOST_LIB="$RUST_DIR/target/release/liborbitssh_core.so"
fi

echo "==> Generating Kotlin UniFFI bindings..."
(cd "$RUST_DIR" && cargo run --release -p uniffi-bindgen -- generate \
  --library "$HOST_LIB" \
  --config "$RUST_DIR/orbitssh-core/uniffi.toml" \
  --no-format \
  --language kotlin \
  --out-dir "$KT_OUT")

echo "==> Cross-compiling liborbitssh_core.so for ABIs: ${ABIS[*]}"
NDK_ARGS=()
for abi in "${ABIS[@]}"; do
  NDK_ARGS+=("-t" "$abi")
done

(cd "$RUST_DIR" && cargo ndk "${NDK_ARGS[@]}" -o "$JNI_OUT" build --release -p orbitssh-core)

echo "==> Done:"
find "$JNI_OUT" -name "*.so" -exec ls -lh {} \;
find "$KT_OUT/uniffi" -name "*.kt" | head -n 10
