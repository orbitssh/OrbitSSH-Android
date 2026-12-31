<p align="center">
  <img src="app/src/main/res/drawable-nodpi/orbitssh_logo.png" width="88" height="88" alt="OrbitSSH">
</p>

<h1 align="center">OrbitSSH for Android</h1>

<p align="center"><strong>An open-source SSH client for Android with SFTP file transfers, a native terminal, and end-to-end encrypted cloud sync.</strong></p>

<p align="center">
  <a href="https://orbitssh.com">Website</a> ·
  <a href="https://github.com/orbitssh/OrbitSSH">Desktop Client</a> ·
  <a href="LICENSE">GPL-3.0-or-later</a>
</p>

## Architecture

OrbitSSH Android is built as a standalone multi-module project with **zero billing, subscription, or payment UI**.

| Layer | Technology | Responsibility |
| --- | --- | --- |
| **SSH / SFTP / E2EE Core** | Rust `orbitssh-core` (`russh`, `russh-sftp`, `ring`, `argon2`, `curve25519-dalek`, `zeroize`, async `UniFFI`) | Non-blocking async SSH transport with configurable keepalive & disconnect event hook, decoupled TOFU & multi-round `keyboard-interactive` PAM MFA, per-host RFC 6238 `otpauth://totp` auto-fill, Jump Host (`direct-tcpip`), full Port Forwarding suite (`-L` Local, `-D` RFC 1928 SOCKS5, `-R` Remote), `Ed25519` / `ECDSA P-256` / `RSA` keygen & import, OpenSSH `~/.ssh/config` parser, isolated `exec` live server metrics, streaming length-verified SFTP upload/download/rename/chmod/delete + fail-closed `posix-rename@openssh.com` atomic writes, and Orbit Cloud / Team zero-knowledge E2EE + v1/v2 3-way merge |
| **Orbit Cloud & Team Sync** | `OrbitCloudSyncEngine` + `HttpsOrbitCloudTransport` | 100% wire-compatible with OrbitSSH Desktop (`PBKDF2-SHA256` zero-knowledge `authKey`, TOTP/YubiOTP MFA, `AES-256-GCM` `SyncedFile` with `ETag` conditional writes, Cloud Version History viewer & one-tap restore, pre-issued Duress Cloud Protection v2 ticket activation, lossless preservation of Desktop-only collections & Convergent Sync v2 registers, and X25519 Team shared host discovery/ephemeral connect) |
| **Encrypted Local Vault** | `:core:storage` (`SQLite` WAL + Android Keystore `AES-256-GCM` + `PBKDF2-HMAC-SHA256`) | Persists hosts, pinned host fingerprints, snippets, port-forward rules (`-L`/`-D`/`-R`), and hardware-encrypted private keys/passwords/TOTP secrets/cloud tokens/duress protection tickets; supports primary App Lock, Biometric Unlock, and isolated Duress workspace |
| **Terminal Engine** | Termux `terminal-emulator` + `terminal-view` (Apache-2.0) | Native Canvas rendering, ANSI/24-bit color, CJK Pinyin composing overlay, long-press/transcript copy, sticky extra-keys bar, multi-line paste confirmation, and in-place one-tap session reconnect preserving full scrollback |
| **Session Lifecycle** | `SshSessionService` (`ForegroundService` `specialUse`) + `SessionRepository` | Sequential FIFO input channel per session, background survival without Android 15 6-hour `dataSync` cap, cancellable 64 KiB streaming SFTP transfers, graceful SSH disconnect on service teardown |
| **UI & Localization** | Kotlin + Jetpack Compose (Material 3) + bilingual resources (`en`, `zh-rCN`) | Midnight theme shared with the desktop app; English and Simplified Chinese |

## App language

OrbitSSH uses your Android language preferences on first launch. English is the fallback
when none of your preferred languages are supported. To choose a language just for
OrbitSSH, open **Settings → App language**. Choose **Use system language**, **English**,
or **简体中文**. On Android 13 and later, the same preference is available in Android’s
per-app language settings. Changing the display language does not change your saved
hosts, SSH credentials, or the language used by a remote terminal.

## Module Structure

```text
OrbitSSH-Android/
├── rust/
│   ├── orbitssh-core/     # Async russh + streaming SFTP + Cloud/Team E2EE + v1/v2 merge + E2E tests
│   └── uniffi-bindgen/    # Kotlin UniFFI binding generator
├── core/
│   ├── model/             # Pure Kotlin domain models & host/trust/forwarding/SFTP/cloud policies
│   ├── bridge/            # Auto-triggered Gradle->Rust build, R8 rules & zeroizing coroutine bridge
│   ├── storage/           # SQLite WAL + Android Keystore AES-256-GCM + PBKDF2 lock verifier
│   └── terminal/          # Termux Canvas view, CJK IME composition, themes, extra keys, paste guard
├── service/
│   └── session/           # specialUse ForegroundService, FIFO writer, streaming SFTP & SessionRepository
└── app/                   # Compose UI, OrbitCloudSyncEngine, OrbitViewModel, BiometricPrompt, i18n
```

## Build from Source

Prerequisites: JDK 17, Android SDK 35 (`build-tools;35.0.0`, `ndk;27.2.12479018`), Rust with `aarch64-linux-android`, `armv7-linux-androideabi`, and `x86_64-linux-android` targets, and `cargo-ndk`.

Gradle automatically compiles `orbitssh-core` for Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86_64`) and generates Kotlin UniFFI bindings via `:core:bridge:buildRustAndroid` before compiling Kotlin:

```sh
# 1. Run Rust unit, SSH E2E, and real OpenSSH sftp-server interop tests
cd rust && ORBITSSH_REQUIRE_OPENSSH_SFTP=1 cargo test --locked && cd ..

# 2. Run all Gradle unit tests, Lint, Debug APK, Android OS androidTest APK, and R8-minified Release APK
./gradlew --no-daemon \
  test \
  lintDebug \
  :app:assembleDebug \
  :app:assembleDebugAndroidTest \
  :app:assembleRelease
```

Outputs:
- Debug APK: `app/build/outputs/apk/debug/app-debug.apk`
- R8-minified Release APK: `app/build/outputs/apk/release/app-release.apk`

## Security Baseline

- `android:allowBackup="false"`, `android:usesCleartextTraffic="false"`, and `FLAG_SECURE` enforced on `MainActivity`.
- Hardware-backed Android Keystore `AES-256-GCM` encryption (with per-record AAD) for SSH private keys, saved passwords, cloud tokens/baselines, and lock verifiers; plaintext secrets are passed as `ByteArray` / `Vec<u8>` and zeroized immediately after use.
- Zero-knowledge Orbit Cloud & Team cryptography: raw account passwords never leave the device (`auth:<email>` PBKDF2-HMAC-SHA256 210k), personal vaults use client-side `AES-256-GCM` (`PBKDF2` 600k / `Argon2id`) with `ETag` conditional writes and optimistic CAS (`mutationRevision`) so concurrent local edits are never overwritten by in-flight sync snapshots, and Team credentials are unsealed via X25519 + HKDF-SHA256 in memory only at connection time.
- Strict host key verification: async TOFU prompt (decoupled from network handshake timeout) and hard block when a pinned fingerprint changes, with fingerprint inspection and revocation in Settings.
- Streaming length-verified SFTP uploads and downloads running inside `SshSessionService` (surviving tab/mode switches): downloads stage via app-private `.partial` files with `fsync` + exact byte-count verification before committing to local SAF destinations (cleaning up placeholders on disconnect so zero half-files remain); uploads write sibling `.orbitssh-<uuid>.partial` with `posix-rename@openssh.com` atomic replacement, failing closed by default on legacy SFTP v3 servers without `posix-rename` (requiring explicit user confirmation for a separate, SHA-256 read-back verified `.<name>.orbitssh.bak` recovery copy before overwriting in place without unlinking the original path).
- Real `PBKDF2-HMAC-SHA256` (210,000 iterations) App Lock with persisted exponential backoff cooldown (5s–60s, clock-rollback clamped), cold-start & runtime locked-state heap purge, Android `BiometricPrompt` unlock (suppressed when locking inside duress mode), `VISIBILITY_SECRET` lock-screen foreground notification privacy, idle background auto-lock, and plausible-deniability business-layer isolated Duress workspace (disconnecting live sessions, purging primary vault/cloud state from memory, routing decoy edits to ephemeral storage with zero duress UI banners, blocking cloud/team/lock mutations with plausible-deniability sign-in behavior, and enforcing an offline pending duress-ticket sync barrier until `HTTP 204` activation completes).
- Verified across real OpenSSH `sftp-server` interop E2E tests (both modern `posix-rename@openssh.com` and `-P posix-rename` legacy v3 mode) and Android OS `androidTest` instrumentation covering hardware `AndroidKeyStore`, `SQLiteDatabase` WAL CAS/cooldown persistence, and live JNI UniFFI calls.
- Zero in-app purchases, pricing, or checkout flows.

## License

Licensed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).
Uses [Termux terminal libraries](https://github.com/termux/termux-app) (Apache-2.0) and [russh](https://github.com/warp-tech/russh).

### SFTP recovery and language changes

- Explicit legacy overwrites retain a verified, independent hidden `.<name>.orbitssh.bak` recovery copy if writing or verification is interrupted. Never delete an existing recovery copy automatically: a later overwrite fails closed until the user has inspected/recovered it. Use **Hidden files** and download the backup to inspect it, preserve the damaged file under a different name, then rename the backup into place if appropriate. The recovery copy is created with owner-only permissions; check the restored file permissions and ownership against your server's requirements. This is not atomic against concurrent third-party writes, and legacy servers without fsync cannot guarantee durability across a server power loss.
- Unsaved SFTP editor contents and pending legacy confirmation survive Activity/language recreation in the current ViewModel and session only. They are intentionally never serialized to Android saved state or disk; final Activity/process termination, session close, workspace lock, and duress switching discard them for privacy. Save your draft before deliberately closing or locking that workspace.
