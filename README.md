<p align="center">
  <img src="app/src/main/res/drawable-nodpi/orbitssh_logo.png" width="88" height="88" alt="OrbitSSH">
</p>

<h1 align="center">OrbitSSH for Android</h1>

<p align="center"><strong>Open-source native SSH &amp; SFTP client for Android — powered by Rust <code>russh</code>, Jetpack Compose, and Termux native terminal.</strong></p>

<p align="center">
  <a href="https://orbitssh.com">Website</a> ·
  <a href="https://github.com/orbitssh/OrbitSSH">Desktop Client</a> ·
  <a href="LICENSE">GPL-3.0-or-later</a>
</p>

## Architecture

OrbitSSH Android is built as a standalone, clean multi-module project with **zero billing, subscription, or payment UI**.

| Layer | Technology | Responsibility |
| --- | --- | --- |
| **SSH / SFTP / Crypto Core** | Rust `orbitssh-core` (`russh`, `russh-sftp`, `ring`, `zeroize`, `UniFFI`) | Async SSH transport, host key verification, Ed25519 key generation, atomic SFTP saves (`.partial` → rename) |
| **Terminal Engine** | Termux `terminal-emulator` + `terminal-view` (Apache-2.0) | Native Canvas rendering, ANSI/24-bit color, CJK width, IME compatibility, extra-keys bar, multi-line paste confirmation |
| **Session Lifecycle** | `SshSessionService` (`ForegroundService`) | Keeps multiple concurrent SSH & SFTP sessions alive across rotation and backgrounding |
| **UI & State** | Kotlin + Jetpack Compose (Material 3) + `ViewModel` / `StateFlow` | Midnight design language aligned with OrbitSSH Desktop; 4-tab layout (`Hosts`, `Sessions`, `Vault`, `Settings`) |
| **Localization** | Android string resources (`en`, `zh-rCN`) | Zero hardcoded UI strings |

## Module Structure

```text
OrbitSSH-Android/
├── rust/
│   ├── orbitssh-core/     # russh + russh-sftp + keygen + UniFFI exports
│   └── uniffi-bindgen/    # Kotlin binding generator
├── core/
│   ├── model/             # Pure Kotlin domain models & host/trust policies
│   ├── bridge/            # UniFFI Kotlin bindings & coroutine adapter
│   └── terminal/          # Termux native terminal wrapper, themes, extra keys, paste guard
├── service/
│   └── session/           # ForegroundService & multi-session manager
└── app/                   # Compose UI, Midnight theme, OrbitViewModel, i18n
```

## Build from Source

Prerequisites: JDK 17, Android SDK 35 (`build-tools;35.0.0`, `ndk;27.2.12479018`), Rust with `aarch64-linux-android` & `x86_64-linux-android` targets, and `cargo-ndk`.

```sh
# 1. Run Rust unit tests
cd rust && cargo test --locked && cd ..

# 2. Generate Kotlin UniFFI bindings and cross-compile Android .so libraries
./scripts/build-rust-android.sh

# 3. Run Android unit tests, Lint, and assemble debug APK
./gradlew --no-daemon :core:model:test :core:terminal:testDebugUnitTest :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
```

The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`.

## Security Baseline

- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, and `FLAG_SECURE` enabled on `MainActivity`.
- Strict host key verification: TOFU prompt for new hosts, hard block when a pinned fingerprint changes.
- Atomic remote file saves via sibling `.orbitssh-<uuid>.partial` temp file and rename.
- Multi-line paste confirmation dialog and control-character filtering.
- Private key and password buffers zeroized in Rust via `zeroize::Zeroizing`.
- No in-app purchases, pricing, or checkout flows.

## License

Licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
Uses [Termux terminal libraries](https://github.com/termux/termux-app) (Apache-2.0) and [russh](https://github.com/warp-tech/russh).
