use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelWriteHalf, Disconnect};
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};
use zeroize::Zeroizing;

use crate::host_key::{HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback};
use crate::sftp::OrbitSftpSession;
use crate::OrbitCoreError;

#[derive(Debug, Clone, uniffi::Record)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub timeout_secs: u64,
}

#[derive(Clone, uniffi::Enum)]
pub enum SshAuthMethod {
    Password {
        password_utf8: Vec<u8>,
    },
    PrivateKey {
        pem_utf8: Vec<u8>,
        passphrase_utf8: Option<Vec<u8>>,
    },
}

impl fmt::Debug for SshAuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshAuthMethod::Password { .. } => f
                .debug_struct("SshAuthMethod::Password")
                .field("password_utf8", &"<redacted>")
                .finish(),
            SshAuthMethod::PrivateKey {
                passphrase_utf8, ..
            } => f
                .debug_struct("SshAuthMethod::PrivateKey")
                .field("pem_utf8", &"<redacted>")
                .field(
                    "passphrase_utf8",
                    &passphrase_utf8.as_ref().map(|_| "<redacted>"),
                )
                .finish(),
        }
    }
}

#[uniffi::export(with_foreign)]
pub trait TerminalOutputListener: Send + Sync {
    fn on_output(&self, data: Vec<u8>);
    fn on_closed(&self, reason: String);
}

struct OrbitClientHandler {
    host: String,
    port: u16,
    verifier: Arc<dyn HostKeyVerifierCallback>,
    last_decision: Arc<Mutex<Option<HostKeyDecision>>>,
    awaiting_user_verification: Arc<AtomicBool>,
}

struct VerificationPauseGuard(Arc<AtomicBool>);

impl VerificationPauseGuard {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for VerificationPauseGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl client::Handler for OrbitClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let info = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => HostKeyInfo {
                algorithm: key.algorithm().to_string(),
                fingerprint_sha256: key.fingerprint(HashAlg::Sha256).to_string(),
            },
            PublicKeyOrCertificate::Certificate(cert) => HostKeyInfo {
                algorithm: cert.algorithm().to_string(),
                fingerprint_sha256: cert.public_key().fingerprint(HashAlg::Sha256).to_string(),
            },
        };

        // Pause the network handshake watchdog while waiting on human TOFU confirmation.
        let _pause = VerificationPauseGuard::enter(self.awaiting_user_verification.clone());
        let decision = self
            .verifier
            .verify_host_key(self.host.clone(), self.port, info)
            .await;
        if let Ok(mut guard) = self.last_decision.lock() {
            *guard = Some(decision);
        }
        Ok(decision == HostKeyDecision::Accept)
    }
}

/// Runs an async handshake future with a network-only timeout that pauses while
/// `awaiting_user` is true (e.g., while a user reviews an interactive TOFU prompt).
async fn with_pausable_network_timeout<T, F>(
    timeout_dur: Duration,
    awaiting_user: Arc<AtomicBool>,
    fut: F,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    let tick = Duration::from_millis(100);
    let watchdog = async move {
        let mut elapsed = Duration::ZERO;
        loop {
            tokio::time::sleep(tick).await;
            if !awaiting_user.load(Ordering::SeqCst) {
                elapsed += tick;
                if elapsed >= timeout_dur {
                    return;
                }
            }
        }
    };

    tokio::select! {
        res = fut => Ok(res),
        _ = watchdog => Err(()),
    }
}

async fn establish_authenticated_session<S>(
    stream: S,
    config: SshConnectConfig,
    auth: SshAuthMethod,
    verifier: Arc<dyn HostKeyVerifierCallback>,
) -> Result<Arc<OrbitSshSession>, OrbitCoreError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = config.host.trim().to_string();
    let username = config.username.trim().to_string();
    let timeout_dur = Duration::from_secs(config.timeout_secs.clamp(2, 120));

    let last_decision = Arc::new(Mutex::new(None));
    let awaiting_user = Arc::new(AtomicBool::new(false));
    let handler = OrbitClientHandler {
        host: host.clone(),
        port: config.port,
        verifier,
        last_decision: last_decision.clone(),
        awaiting_user_verification: awaiting_user.clone(),
    };
    let russh_config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(300)),
        keepalive_interval: Some(Duration::from_secs(15)),
        keepalive_max: 3,
        ..Default::default()
    });

    let handshake_res = with_pausable_network_timeout(
        timeout_dur,
        awaiting_user,
        client::connect_stream(russh_config, stream, handler),
    )
    .await;

    let mut session = match handshake_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Ok(guard) = last_decision.lock() {
                match *guard {
                    Some(HostKeyDecision::Changed) => return Err(OrbitCoreError::HostKeyChanged),
                    Some(HostKeyDecision::Reject) => return Err(OrbitCoreError::HostKeyRejected),
                    _ => {}
                }
            }
            return Err(OrbitCoreError::Connection {
                detail: e.to_string(),
            });
        }
        Err(()) => {
            return Err(OrbitCoreError::Connection {
                detail: "SSH handshake timed out".to_string(),
            });
        }
    };

    let auth_fut = async {
        match auth {
            SshAuthMethod::Password { password_utf8 } => {
                let pw_bytes = Zeroizing::new(password_utf8);
                let pw_str =
                    std::str::from_utf8(&pw_bytes).map_err(|_| OrbitCoreError::InvalidInput {
                        detail: "Password is not valid UTF-8".to_string(),
                    })?;
                session
                    .authenticate_password(username, pw_str)
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })
                    .map(|r| r.success())
            }
            SshAuthMethod::PrivateKey {
                pem_utf8,
                passphrase_utf8,
            } => {
                let pem_zero = Zeroizing::new(pem_utf8);
                let pem_str =
                    std::str::from_utf8(&pem_zero).map_err(|_| OrbitCoreError::InvalidInput {
                        detail: "Private key PEM is not valid UTF-8".to_string(),
                    })?;
                let pass_zero = passphrase_utf8.map(Zeroizing::new);
                let pass_str = match pass_zero.as_ref() {
                    Some(b) => Some(std::str::from_utf8(b).map_err(|_| {
                        OrbitCoreError::InvalidInput {
                            detail: "Passphrase is not valid UTF-8".to_string(),
                        }
                    })?),
                    None => None,
                };
                let key_pair = decode_secret_key(pem_str, pass_str).map_err(|e| {
                    OrbitCoreError::Authentication {
                        detail: format!("Invalid private key: {e}"),
                    }
                })?;
                let best_hash = session
                    .best_supported_rsa_hash()
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })?
                    .flatten();
                let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key_pair), best_hash);
                session
                    .authenticate_publickey(username, key_with_hash)
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })
                    .map(|r| r.success())
            }
        }
    };

    let auth_ok = match tokio::time::timeout(timeout_dur, auth_fut).await {
        Ok(res) => res?,
        Err(_) => {
            let _ = session
                .disconnect(Disconnect::ByApplication, "", "en")
                .await;
            return Err(OrbitCoreError::Connection {
                detail: "SSH authentication timed out".to_string(),
            });
        }
    };

    if !auth_ok {
        let _ = session
            .disconnect(Disconnect::ByApplication, "", "en")
            .await;
        return Err(OrbitCoreError::Authentication {
            detail: "Server rejected credentials".to_string(),
        });
    }

    Ok(Arc::new(OrbitSshSession {
        handle: Arc::new(AsyncMutex::new(Some(session))),
        channel_tx: Arc::new(AsyncMutex::new(None)),
    }))
}

#[derive(Default, uniffi::Object)]
pub struct OrbitSshClient;

#[uniffi::export]
impl OrbitSshClient {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl OrbitSshClient {
    pub async fn connect(
        &self,
        config: SshConnectConfig,
        auth: SshAuthMethod,
        verifier: Arc<dyn HostKeyVerifierCallback>,
    ) -> Result<Arc<OrbitSshSession>, OrbitCoreError> {
        let host = config.host.trim();
        let username = config.username.trim();
        if host.is_empty() || username.is_empty() || config.port == 0 {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Host, port, and username are required".to_string(),
            });
        }
        let timeout_dur = Duration::from_secs(config.timeout_secs.clamp(2, 120));
        let socket = tokio::time::timeout(timeout_dur, TcpStream::connect((host, config.port)))
            .await
            .map_err(|_| OrbitCoreError::Connection {
                detail: "TCP connection timed out".to_string(),
            })?
            .map_err(|e| OrbitCoreError::Connection {
                detail: e.to_string(),
            })?;
        let _ = socket.set_nodelay(true);

        establish_authenticated_session(socket, config, auth, verifier).await
    }

    /// Connects to `config` by tunneling `direct-tcpip` through an already authenticated
    /// `jump_session` (bastion / ProxyJump), performing full independent host-key verification
    /// and authentication against the target server.
    pub async fn connect_via_jump(
        &self,
        jump_session: Arc<OrbitSshSession>,
        config: SshConnectConfig,
        auth: SshAuthMethod,
        verifier: Arc<dyn HostKeyVerifierCallback>,
    ) -> Result<Arc<OrbitSshSession>, OrbitCoreError> {
        let host = config.host.trim().to_string();
        let username = config.username.trim();
        if host.is_empty() || username.is_empty() || config.port == 0 {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Target host, port, and username are required".to_string(),
            });
        }
        let timeout_dur = Duration::from_secs(config.timeout_secs.clamp(2, 120));
        let jump_channel = {
            let guard = jump_session.handle.lock().await;
            let h = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            tokio::time::timeout(
                timeout_dur,
                h.channel_open_direct_tcpip(host.clone(), config.port as u32, "127.0.0.1", 0),
            )
            .await
            .map_err(|_| OrbitCoreError::Connection {
                detail: "Jump host tunnel timed out".to_string(),
            })?
            .map_err(|e| OrbitCoreError::Connection {
                detail: format!("Jump host direct-tcpip failed: {e}"),
            })?
        };

        establish_authenticated_session(jump_channel.into_stream(), config, auth, verifier).await
    }
}

#[derive(uniffi::Object)]
pub struct OrbitPortForward {
    bound_port: u16,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
}

#[uniffi::export]
impl OrbitPortForward {
    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    pub fn stop(&self) {
        if let Ok(mut guard) = self.stop_tx.lock() {
            if let Some(tx) = guard.take() {
                let _ = tx.send(true);
            }
        }
    }
}

impl Drop for OrbitPortForward {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(uniffi::Object)]
pub struct OrbitSshSession {
    handle: Arc<AsyncMutex<Option<Handle<OrbitClientHandler>>>>,
    channel_tx: Arc<AsyncMutex<Option<ChannelWriteHalf<Msg>>>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl OrbitSshSession {
    pub async fn open_shell(
        &self,
        cols: u32,
        rows: u32,
        listener: Arc<dyn TerminalOutputListener>,
    ) -> Result<(), OrbitCoreError> {
        let channel = {
            let guard = self.handle.lock().await;
            let h = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            h.channel_open_session()
                .await
                .map_err(|e| OrbitCoreError::Terminal {
                    detail: e.to_string(),
                })?
        };

        channel
            .request_pty(
                false,
                "xterm-256color",
                cols.clamp(1, 500),
                rows.clamp(1, 500),
                0,
                0,
                &[],
            )
            .await
            .map_err(|e| OrbitCoreError::Terminal {
                detail: e.to_string(),
            })?;

        channel
            .request_shell(false)
            .await
            .map_err(|e| OrbitCoreError::Terminal {
                detail: e.to_string(),
            })?;

        let (mut read_half, write_half) = channel.split();
        *self.channel_tx.lock().await = Some(write_half);
        let tx_ref = self.channel_tx.clone();

        tokio::spawn(async move {
            let reason = loop {
                match read_half.wait().await {
                    Some(ChannelMsg::Data { data }) => {
                        listener.on_output(data.to_vec());
                    }
                    Some(ChannelMsg::ExtendedData { data, .. }) => {
                        listener.on_output(data.to_vec());
                    }
                    Some(ChannelMsg::ExitStatus { exit_status }) => {
                        break format!("exit {exit_status}");
                    }
                    Some(ChannelMsg::Eof) | None => {
                        break "closed".to_string();
                    }
                    _ => {}
                }
            };
            *tx_ref.lock().await = None;
            listener.on_closed(reason);
        });

        Ok(())
    }

    pub async fn write_input(&self, data: Vec<u8>) -> Result<(), OrbitCoreError> {
        let guard = self.channel_tx.lock().await;
        let tx = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
        tx.data(&data[..])
            .await
            .map_err(|e| OrbitCoreError::Terminal {
                detail: e.to_string(),
            })
    }

    pub async fn resize_pty(&self, cols: u32, rows: u32) -> Result<(), OrbitCoreError> {
        let guard = self.channel_tx.lock().await;
        let tx = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
        tx.window_change(cols.clamp(1, 500), rows.clamp(1, 500), 0, 0)
            .await
            .map_err(|e| OrbitCoreError::Terminal {
                detail: e.to_string(),
            })
    }

    pub async fn open_sftp(&self) -> Result<Arc<OrbitSftpSession>, OrbitCoreError> {
        let channel = {
            let guard = self.handle.lock().await;
            let h = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            h.channel_open_session()
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })?
        };
        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        let sftp = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| OrbitCoreError::Sftp {
                detail: e.to_string(),
            })?;
        Ok(Arc::new(OrbitSftpSession::new(sftp)))
    }

    /// Starts a real SSH local port forward (`-L bind_host:local_port:remote_host:remote_port`).
    pub async fn start_local_forward(
        &self,
        bind_host: String,
        local_port: u16,
        remote_host: String,
        remote_port: u16,
    ) -> Result<Arc<OrbitPortForward>, OrbitCoreError> {
        let clean_bind = bind_host.trim().to_string();
        let clean_remote = remote_host.trim().to_string();
        if clean_bind.is_empty() || clean_remote.is_empty() || remote_port == 0 {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Valid bind host, remote host, and remote port are required".to_string(),
            });
        }
        {
            let guard = self.handle.lock().await;
            if guard.is_none() {
                return Err(OrbitCoreError::Closed);
            }
        }

        let listener = TcpListener::bind((clean_bind.as_str(), local_port))
            .await
            .map_err(|e| OrbitCoreError::PortForward {
                detail: e.to_string(),
            })?;
        let actual_port = listener
            .local_addr()
            .map_err(|e| OrbitCoreError::PortForward {
                detail: e.to_string(),
            })?
            .port();

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let handle_ref = self.handle.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let (mut inbound, peer) = match accept_res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        };
                        let handle_clone = handle_ref.clone();
                        let target_host = clean_remote.clone();
                        tokio::spawn(async move {
                            let channel = {
                                let guard = handle_clone.lock().await;
                                let Some(h) = guard.as_ref() else { return; };
                                match h.channel_open_direct_tcpip(
                                    target_host,
                                    remote_port as u32,
                                    peer.ip().to_string(),
                                    peer.port() as u32,
                                ).await {
                                    Ok(ch) => ch,
                                    Err(_) => return,
                                }
                            };
                            let mut tunnel = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut tunnel).await;
                        });
                    }
                }
            }
        });

        Ok(Arc::new(OrbitPortForward {
            bound_port: actual_port,
            stop_tx: Mutex::new(Some(stop_tx)),
        }))
    }

    pub async fn disconnect(&self) {
        *self.channel_tx.lock().await = None;
        if let Some(h) = self.handle.lock().await.take() {
            let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }
}
