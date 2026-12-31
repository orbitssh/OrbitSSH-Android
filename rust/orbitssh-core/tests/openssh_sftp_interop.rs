use std::collections::HashMap;
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orbitssh_core::{
    HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback, OrbitCoreError, OrbitSshClient,
    SshAuthMethod, SshConnectConfig,
};
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn locate_openssh_sftp_server() -> Option<PathBuf> {
    let candidates = [
        "/usr/libexec/sftp-server",
        "/usr/lib/openssh/sftp-server",
        "/usr/lib64/openssh/sftp-server",
        "/usr/sbin/sftp-server",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    if std::env::var("ORBITSSH_REQUIRE_OPENSSH_SFTP").as_deref() == Ok("1") {
        panic!("ORBITSSH_REQUIRE_OPENSSH_SFTP=1 but OpenSSH sftp-server binary was not found");
    }
    eprintln!("Skipping real OpenSSH sftp-server interop test: binary not found");
    None
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct SftpInteropServerHandler {
    sftp_bin: PathBuf,
    extra_args: Vec<String>,
    channels: Arc<Mutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl server::Handler for SftpInteropServerHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == "ops" && password == "interop-pw" {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let id = channel.id();
        self.channels.lock().unwrap().insert(id, channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        }
        let Some(channel) = self.channels.lock().unwrap().remove(&channel_id) else {
            let _ = session.channel_failure(channel_id);
            return Ok(());
        };
        let mut child = match Command::new(&self.sftp_bin)
            .args(&self.extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => {
                let _ = session.channel_failure(channel_id);
                return Ok(());
            }
        };

        let _ = session.channel_success(channel_id);
        let mut child_stdin = child.stdin.take().unwrap();
        let mut child_stdout = child.stdout.take().unwrap();
        let (mut ssh_reader, mut ssh_writer) = tokio::io::split(channel.into_stream());

        // Use std::process + dedicated blocking threads so tokio's `process` feature
        // does not need to be added to Cargo.toml / Cargo.lock.
        let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let stdin_thread = std::thread::spawn(move || {
            while let Ok(chunk) = in_rx.recv() {
                if child_stdin.write_all(&chunk).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            drop(child_stdin);
        });

        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let stdout_thread = std::thread::spawn(move || {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match child_stdout.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            let to_proc = tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match ssh_reader.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if in_tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
                drop(in_tx);
            });

            let from_proc = tokio::spawn(async move {
                while let Some(chunk) = out_rx.recv().await {
                    if ssh_writer.write_all(&chunk).await.is_err()
                        || ssh_writer.flush().await.is_err()
                    {
                        break;
                    }
                }
                let _ = ssh_writer.shutdown().await;
            });

            let _ = tokio::join!(to_proc, from_proc);
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdin_thread.join();
            let _ = stdout_thread.join();
        });

        Ok(())
    }
}

struct AcceptAllVerifier;

#[async_trait::async_trait]
impl HostKeyVerifierCallback for AcceptAllVerifier {
    async fn verify_host_key(&self, _host: String, _port: u16, _info: HostKeyInfo) -> HostKeyDecision {
        HostKeyDecision::Accept
    }
}

async fn start_sftp_sshd(sftp_bin: PathBuf, extra_args: Vec<&str>) -> u16 {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(10)),
        keys: vec![host_key],
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = SftpInteropServerHandler {
        sftp_bin,
        extra_args: extra_args.into_iter().map(str::to_string).collect(),
        channels: Arc::new(Mutex::new(HashMap::new())),
    };

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let cfg = config.clone();
            let h = handler.clone();
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(cfg, socket, h).await {
                    let _ = session.await;
                }
            });
        }
    });

    port
}

fn dir_entry_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_openssh_sftp_server_modern_atomic_upload_chmod_download_rename_and_delete() {
    let Some(sftp_bin) = locate_openssh_sftp_server() else {
        return;
    };
    let tmp = TempDirGuard::new("orbitssh-sftp-modern");
    let port = start_sftp_sshd(sftp_bin, vec![]).await;

    let client = OrbitSshClient::new();
    let ssh = client
        .connect(
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port,
                username: "ops".into(),
                timeout_secs: 5,
                keepalive_interval_secs: 15,
                totp_uri: None,
            },
            SshAuthMethod::Password {
                password_utf8: b"interop-pw".to_vec(),
            },
            Arc::new(AcceptAllVerifier),
            None,
        )
        .await
        .expect("connect to local SSH server backed by real OpenSSH sftp-server");

    let sftp = ssh.open_sftp().await.expect("open real SFTP subsystem");
    let remote_dir = format!("{}/nested", tmp.path().to_string_lossy());
    sftp.mkdir(remote_dir.clone()).await.expect("mkdir should succeed");

    // 1. Multi-chunk 200 KiB upload
    let payload: Vec<u8> = (0..(200 * 1024)).map(|i| (i * 37 + 13) as u8).collect();
    let remote_file = format!("{remote_dir}/bundle.bin");
    let upload = sftp
        .begin_upload(remote_file.clone(), Some(payload.len() as u64), false)
        .await
        .expect("begin_upload");
    for chunk in payload.chunks(64 * 1024) {
        upload.write_chunk(chunk.to_vec()).await.expect("write_chunk");
    }
    upload.finish().await.expect("finish modern upload");
    assert_eq!(fs::read(&remote_file).unwrap(), payload);

    // 2. chmod 0640 and verify atomic overwrite preserves mode and leaves zero .partial files
    sftp.chmod(remote_file.clone(), 0o640).await.expect("chmod 0640");
    let updated: Vec<u8> = b"updated-atomic-payload-via-real-openssh-posix-rename".to_vec();
    sftp.write_file_safe(remote_file.clone(), updated.clone(), false)
        .await
        .expect("modern overwrite via posix-rename@openssh.com must succeed");
    assert_eq!(fs::read(&remote_file).unwrap(), updated);
    let mode = fs::metadata(&remote_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o640, "mode must be preserved across posix-rename overwrite");
    let names = dir_entry_names(Path::new(&remote_dir));
    assert!(
        names.iter().all(|n| !n.ends_with(".partial")),
        "no leftover .partial files allowed, found: {names:?}"
    );

    // 3. Length-verified streaming download
    let dl = sftp.begin_download(remote_file.clone()).await.expect("begin_download");
    assert_eq!(dl.total_bytes(), updated.len() as u64);
    let mut received = Vec::new();
    loop {
        let chunk = dl.read_chunk(64 * 1024).await.expect("read_chunk");
        if chunk.is_empty() {
            break;
        }
        received.extend_from_slice(&chunk);
    }
    assert_eq!(dl.finish_verified().await.expect("finish_verified"), updated.len() as u64);
    assert_eq!(received, updated);

    // 4. Rename & recursive delete
    let renamed = format!("{remote_dir}/bundle-renamed.bin");
    sftp.rename_entry(remote_file.clone(), renamed.clone())
        .await
        .expect("rename_entry");
    assert!(Path::new(&renamed).exists());
    assert!(!Path::new(&remote_file).exists());

    sftp.remove_entry_recursive(remote_dir.clone())
        .await
        .expect("remove_entry_recursive");
    assert!(!Path::new(&remote_dir).exists());

    ssh.disconnect().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_openssh_sftp_server_legacy_v3_denied_posix_rename_fails_closed_and_overwrites_safely() {
    let Some(sftp_bin) = locate_openssh_sftp_server() else {
        return;
    };
    let tmp = TempDirGuard::new("orbitssh-sftp-legacy");
    // Disable only POSIX rename; leave hard links available to catch unsafe
    // fallback assumptions on real OpenSSH servers.
    let port = start_sftp_sshd(sftp_bin, vec!["-P", "posix-rename"]).await;

    let client = OrbitSshClient::new();
    let ssh = client
        .connect(
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port,
                username: "ops".into(),
                timeout_secs: 5,
                keepalive_interval_secs: 15,
                totp_uri: None,
            },
            SshAuthMethod::Password {
                password_utf8: b"interop-pw".to_vec(),
            },
            Arc::new(AcceptAllVerifier),
            None,
        )
        .await
        .expect("connect to legacy-mode OpenSSH sftp-server");

    let sftp = ssh.open_sftp().await.expect("open legacy SFTP subsystem");
    let remote_file = format!("{}/legacy-target.conf", tmp.path().to_string_lossy());

    // 1. Brand-new file upload succeeds even without posix-rename
    let original = b"original-production-config-content".to_vec();
    sftp.write_file_safe(remote_file.clone(), original.clone(), false)
        .await
        .expect("brand-new file upload must succeed on legacy SFTP v3");
    sftp.chmod(remote_file.clone(), 0o600).await.expect("chmod 0600");

    // 2. Default overwrite (allow_legacy_overwrite = false) MUST fail closed & leave original intact
    let denied_err = sftp
        .write_file_safe(remote_file.clone(), b"should-not-replace".to_vec(), false)
        .await;
    assert!(
        matches!(denied_err, Err(OrbitCoreError::SftpNonAtomicUnsupported)),
        "expected SftpNonAtomicUnsupported, got: {denied_err:?}"
    );
    assert_eq!(fs::read(&remote_file).unwrap(), original);
    let names_after_deny = dir_entry_names(tmp.path());
    assert!(
        names_after_deny.iter().all(|n| !n.ends_with(".partial")),
        "failed-closed overwrite must clean up .partial files: {names_after_deny:?}"
    );

    // 3. Explicit legacy overwrite (allow_legacy_overwrite = true) succeeds with verified backup & in-place write
    let replacement = b"safely-overwritten-with-backup-verification".to_vec();
    sftp.write_file_safe(remote_file.clone(), replacement.clone(), true)
        .await
        .expect("confirmed legacy overwrite must succeed");
    assert_eq!(fs::read(&remote_file).unwrap(), replacement);
    let mode = fs::metadata(&remote_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "permissions must be preserved during legacy overwrite");

    let names_after_ok = dir_entry_names(tmp.path());
    assert!(
        names_after_ok
            .iter()
            .all(|n| !n.ends_with(".partial") && !n.ends_with(".orbitssh.bak")),
        "completed legacy overwrite must remove temp and backup files: {names_after_ok:?}"
    );

    ssh.disconnect().await;
}
