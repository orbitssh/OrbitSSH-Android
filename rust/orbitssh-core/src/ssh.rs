use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, ChannelWriteHalf, Disconnect};
use russh_sftp::client::SftpSession;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::host_key::{HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback};
use crate::sftp::OrbitSftpSession;
use crate::OrbitCoreError;

fn shared_runtime() -> Result<Arc<Runtime>, OrbitCoreError> {
    static RT: OnceLock<Arc<Runtime>> = OnceLock::new();
    if let Some(rt) = RT.get() {
        return Ok(rt.clone());
    }
    let rt = Arc::new(
        Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("orbitssh-rt")
            .enable_all()
            .build()
            .map_err(|e| OrbitCoreError::Connection { detail: e.to_string() })?,
    );
    let _ = RT.set(rt.clone());
    Ok(RT.get().cloned().unwrap_or(rt))
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub timeout_secs: u64,
}

#[derive(Debug, Clone, uniffi::Enum)]
pub enum SshAuthMethod {
    Password {
        password: String,
    },
    PrivateKey {
        pem: String,
        passphrase: Option<String>,
    },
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
        let decision = self
            .verifier
            .verify_host_key(self.host.clone(), self.port, info);
        if let Ok(mut guard) = self.last_decision.lock() {
            *guard = Some(decision);
        }
        Ok(decision == HostKeyDecision::Accept)
    }
}

#[derive(uniffi::Object)]
pub struct OrbitSshClient {
    runtime: Arc<Runtime>,
}

#[uniffi::export]
impl OrbitSshClient {
    #[uniffi::constructor]
    pub fn new() -> Result<Arc<Self>, OrbitCoreError> {
        Ok(Arc::new(Self {
            runtime: shared_runtime()?,
        }))
    }

    pub fn connect(
        &self,
        config: SshConnectConfig,
        auth: SshAuthMethod,
        verifier: Arc<dyn HostKeyVerifierCallback>,
    ) -> Result<Arc<OrbitSshSession>, OrbitCoreError> {
        let host = config.host.trim().to_string();
        let username = config.username.trim().to_string();
        if host.is_empty() || username.is_empty() || config.port == 0 {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Host, port, and username are required".to_string(),
            });
        }
        let timeout_dur = Duration::from_secs(config.timeout_secs.clamp(5, 120));
        let last_decision = Arc::new(Mutex::new(None));
        let handler = OrbitClientHandler {
            host: host.clone(),
            port: config.port,
            verifier,
            last_decision: last_decision.clone(),
        };
        let russh_config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(300)),
            keepalive_interval: Some(Duration::from_secs(15)),
            keepalive_max: 3,
            ..Default::default()
        });

        let runtime = self.runtime.clone();
        let handle = runtime.block_on(async move {
            let connect_fut = client::connect(russh_config, (host.as_str(), config.port), handler);
            let mut session = match tokio::time::timeout(timeout_dur, connect_fut).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    if let Ok(guard) = last_decision.lock() {
                        match *guard {
                            Some(HostKeyDecision::Changed) => {
                                return Err(OrbitCoreError::HostKeyChanged);
                            }
                            Some(HostKeyDecision::Reject) => {
                                return Err(OrbitCoreError::HostKeyRejected);
                            }
                            _ => {}
                        }
                    }
                    return Err(OrbitCoreError::Connection {
                        detail: e.to_string(),
                    });
                }
                Err(_) => {
                    return Err(OrbitCoreError::Connection {
                        detail: "Connection timed out".to_string(),
                    });
                }
            };

            let auth_ok = match auth {
                SshAuthMethod::Password { password } => {
                    let pw = Zeroizing::new(password);
                    session
                        .authenticate_password(username, pw.as_str())
                        .await
                        .map_err(|e| OrbitCoreError::Authentication {
                            detail: e.to_string(),
                        })?
                        .success()
                }
                SshAuthMethod::PrivateKey { pem, passphrase } => {
                    let pem_zero = Zeroizing::new(pem);
                    let pass_zero = passphrase.map(Zeroizing::new);
                    let key_pair = decode_secret_key(
                        pem_zero.as_str(),
                        pass_zero.as_ref().map(|p| p.as_str()),
                    )
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: format!("Invalid private key: {e}"),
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
                        })?
                        .success()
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
            Ok(session)
        })?;

        Ok(Arc::new(OrbitSshSession {
            runtime: self.runtime.clone(),
            handle: Arc::new(AsyncMutex::new(Some(handle))),
            channel_tx: Arc::new(AsyncMutex::new(None)),
        }))
    }
}

#[derive(uniffi::Object)]
pub struct OrbitSshSession {
    runtime: Arc<Runtime>,
    handle: Arc<AsyncMutex<Option<Handle<OrbitClientHandler>>>>,
    channel_tx: Arc<AsyncMutex<Option<ChannelWriteHalf<Msg>>>>,
}

#[uniffi::export]
impl OrbitSshSession {
    pub fn open_shell(
        &self,
        cols: u32,
        rows: u32,
        listener: Arc<dyn TerminalOutputListener>,
    ) -> Result<(), OrbitCoreError> {
        let handle_ref = self.handle.clone();
        let tx_ref = self.channel_tx.clone();
        let runtime = self.runtime.clone();

        runtime.clone().block_on(async move {
            let channel = {
                let guard = handle_ref.lock().await;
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
            *tx_ref.lock().await = Some(write_half);

            runtime.spawn(async move {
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
        })
    }

    pub fn write_input(&self, data: Vec<u8>) -> Result<(), OrbitCoreError> {
        let tx_ref = self.channel_tx.clone();
        self.runtime.block_on(async move {
            let guard = tx_ref.lock().await;
            let tx = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            tx.data(&data[..])
                .await
                .map_err(|e| OrbitCoreError::Terminal {
                    detail: e.to_string(),
                })
        })
    }

    pub fn resize_pty(&self, cols: u32, rows: u32) -> Result<(), OrbitCoreError> {
        let tx_ref = self.channel_tx.clone();
        self.runtime.block_on(async move {
            let guard = tx_ref.lock().await;
            let tx = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            tx.window_change(cols.clamp(1, 500), rows.clamp(1, 500), 0, 0)
                .await
                .map_err(|e| OrbitCoreError::Terminal {
                    detail: e.to_string(),
                })
        })
    }

    pub fn open_sftp(&self) -> Result<Arc<OrbitSftpSession>, OrbitCoreError> {
        let handle_ref = self.handle.clone();
        let runtime = self.runtime.clone();
        let sftp = runtime.clone().block_on(async move {
            let channel = {
                let guard = handle_ref.lock().await;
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
            SftpSession::new(channel.into_stream())
                .await
                .map_err(|e| OrbitCoreError::Sftp {
                    detail: e.to_string(),
                })
        })?;
        Ok(Arc::new(OrbitSftpSession::new(runtime, sftp)))
    }

    pub fn disconnect(&self) {
        let handle_ref = self.handle.clone();
        let tx_ref = self.channel_tx.clone();
        let _ = self.runtime.block_on(async move {
            *tx_ref.lock().await = None;
            if let Some(h) = handle_ref.lock().await.take() {
                let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
            }
        });
    }
}
