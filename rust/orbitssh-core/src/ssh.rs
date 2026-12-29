use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use russh::client::{
    self, AuthResult, ChannelOpenHandle, DisconnectReason, Handle, KeyboardInteractiveAuthResponse,
    Msg, Session,
};
use russh::keys::{decode_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, ChannelWriteHalf, Disconnect, MethodKind};
use russh_sftp::client::SftpSession;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};
use zeroize::Zeroizing;

use crate::host_key::{HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback};
use crate::sftp::OrbitSftpSession;
use crate::totp::generate_host_totp_code;
use crate::OrbitCoreError;

const MAX_KI_ROUNDS: usize = 6;
const MAX_EXEC_OUTPUT_BYTES: usize = 128 * 1024;

type RemoteForwardMap = Arc<Mutex<HashMap<u16, (String, u16)>>>;
type TransportCloseHook = Arc<Mutex<Option<Arc<dyn Fn(String) + Send + Sync>>>>;

#[derive(Debug, Clone, uniffi::Record)]
pub struct SshConnectConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub timeout_secs: u64,
    /// Periodic SSH keepalive interval in seconds (`0` disables keepalives).
    pub keepalive_interval_secs: u32,
    /// Optional `otpauth://totp/...` URI or Base32 secret for automatic MFA OTP fill.
    pub totp_uri: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyboardInteractivePrompt {
    pub prompt: String,
    pub echo: bool,
}

#[uniffi::export(with_foreign)]
#[async_trait::async_trait]
pub trait KeyboardInteractiveCallback: Send + Sync {
    async fn respond(
        &self,
        name: String,
        instructions: String,
        prompts: Vec<KeyboardInteractivePrompt>,
    ) -> Vec<String>;
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RemoteServerStats {
    pub kernel: String,
    pub uptime_summary: String,
    pub load_avg: String,
    pub mem_total_mb: u64,
    pub mem_used_mb: u64,
    pub disk_total_gb: f64,
    pub disk_used_gb: f64,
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
    remote_forwards: RemoteForwardMap,
    transport_connected: Arc<AtomicBool>,
    transport_close_hook: TransportCloseHook,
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

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target_opt = self
            .remote_forwards
            .lock()
            .ok()
            .and_then(|map| map.get(&(connected_port as u16)).cloned());

        let Some((target_host, target_port)) = target_opt else {
            return Ok(());
        };

        match TcpStream::connect((target_host.as_str(), target_port)).await {
            Ok(mut local_stream) => {
                reply.accept().await;
                let mut ssh_stream = channel.into_stream();
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut local_stream).await;
                });
            }
            Err(_) => {
                // Dropping `reply` sends AdministrativelyProhibited / ConnectionFailed
            }
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        self.transport_connected.store(false, Ordering::SeqCst);
        let desc = match &reason {
            DisconnectReason::ReceivedDisconnect(info) => {
                if info.message.trim().is_empty() {
                    "server disconnected".to_string()
                } else {
                    info.message.trim().to_string()
                }
            }
            DisconnectReason::Error(err) => err.to_string(),
        };
        if let Ok(mut guard) = self.transport_close_hook.lock() {
            if let Some(hook) = guard.take() {
                hook(desc);
            }
        }
        match reason {
            DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            DisconnectReason::Error(e) => Err(e),
        }
    }
}

/// Runs an async future with a network-only watchdog that pauses while `awaiting_user` is true
/// (e.g., while waiting on human TOFU confirmation or interactive MFA challenge input).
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

fn is_otp_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    lower.contains("verification")
        || lower.contains("authenticator")
        || lower.contains("totp")
        || lower.contains("otp")
        || lower.contains("two-factor")
        || lower.contains("2fa")
        || lower.contains("token")
        || lower.contains("security code")
        || lower.contains("passcode")
        || prompt.contains("验证码")
        || prompt.contains("动态")
}

fn is_password_prompt(prompt: &str) -> bool {
    let lower = prompt.to_ascii_lowercase();
    (lower.contains("password") || prompt.contains("密码")) && !is_otp_prompt(prompt)
}

async fn run_keyboard_interactive_flow(
    session: &mut Handle<OrbitClientHandler>,
    username: &str,
    fallback_password: Option<&str>,
    totp_uri: Option<&str>,
    ki_callback: Option<&Arc<dyn KeyboardInteractiveCallback>>,
    awaiting_user: &Arc<AtomicBool>,
) -> Result<bool, OrbitCoreError> {
    let mut step = session
        .authenticate_keyboard_interactive_start(username.to_string(), None::<String>)
        .await
        .map_err(|e| OrbitCoreError::Authentication {
            detail: e.to_string(),
        })?;

    let mut used_fallback_password = false;
    let mut used_totp = false;

    for _ in 0..MAX_KI_ROUNDS {
        match step {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                if prompts.is_empty() {
                    step = session
                        .authenticate_keyboard_interactive_respond(Vec::new())
                        .await
                        .map_err(|e| OrbitCoreError::Authentication {
                            detail: e.to_string(),
                        })?;
                    continue;
                }

                // Attempt automatic password / RFC 6238 TOTP satisfaction before prompting user UI
                let mut auto_answers: Vec<Option<String>> = Vec::with_capacity(prompts.len());
                for p in &prompts {
                    if !used_totp && is_otp_prompt(&p.prompt) {
                        if let Some(uri) = totp_uri.filter(|s| !s.trim().is_empty()) {
                            let now_secs = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs();
                            if let Ok(totp) = generate_host_totp_code(uri.to_string(), now_secs) {
                                used_totp = true;
                                auto_answers.push(Some(totp.code));
                                continue;
                            }
                        }
                    }
                    if !used_fallback_password && is_password_prompt(&p.prompt) {
                        if let Some(pw) = fallback_password.filter(|s| !s.is_empty()) {
                            used_fallback_password = true;
                            auto_answers.push(Some(pw.to_string()));
                            continue;
                        }
                    }
                    auto_answers.push(None);
                }

                let responses: Vec<String> = if auto_answers.iter().all(Option::is_some) {
                    auto_answers.into_iter().map(|a| a.unwrap()).collect()
                } else if let Some(cb) = ki_callback {
                    let ui_prompts: Vec<KeyboardInteractivePrompt> = prompts
                        .iter()
                        .map(|p| KeyboardInteractivePrompt {
                            prompt: p.prompt.clone(),
                            echo: p.echo,
                        })
                        .collect();
                    let _pause = VerificationPauseGuard::enter(awaiting_user.clone());
                    let user_replies = cb.respond(name, instructions, ui_prompts).await;
                    if user_replies.len() != prompts.len() {
                        return Err(OrbitCoreError::Authentication {
                            detail: "Interactive authentication cancelled".to_string(),
                        });
                    }
                    user_replies
                } else {
                    return Ok(false);
                };

                step = session
                    .authenticate_keyboard_interactive_respond(responses)
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })?;
            }
        }
    }

    Ok(false)
}

async fn establish_authenticated_session<S>(
    stream: S,
    config: SshConnectConfig,
    auth: SshAuthMethod,
    verifier: Arc<dyn HostKeyVerifierCallback>,
    ki_callback: Option<Arc<dyn KeyboardInteractiveCallback>>,
) -> Result<Arc<OrbitSshSession>, OrbitCoreError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let host = config.host.trim().to_string();
    let username = config.username.trim().to_string();
    let timeout_dur = Duration::from_secs(config.timeout_secs.clamp(2, 120));
    let keepalive = if config.keepalive_interval_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(u64::from(
            config.keepalive_interval_secs.clamp(5, 300),
        )))
    };

    let last_decision = Arc::new(Mutex::new(None));
    let awaiting_user = Arc::new(AtomicBool::new(false));
    let remote_forwards: RemoteForwardMap = Arc::new(Mutex::new(HashMap::new()));
    let transport_connected = Arc::new(AtomicBool::new(true));
    let transport_close_hook: TransportCloseHook = Arc::new(Mutex::new(None));
    let handler = OrbitClientHandler {
        host: host.clone(),
        port: config.port,
        verifier,
        last_decision: last_decision.clone(),
        awaiting_user_verification: awaiting_user.clone(),
        remote_forwards: remote_forwards.clone(),
        transport_connected: transport_connected.clone(),
        transport_close_hook: transport_close_hook.clone(),
    };
    let russh_config = Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: keepalive,
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });

    let handshake_res = with_pausable_network_timeout(
        timeout_dur,
        awaiting_user.clone(),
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

    let totp_uri = config.totp_uri.clone();
    let awaiting_for_auth = awaiting_user.clone();
    let auth_fut = async {
        match auth {
            SshAuthMethod::Password { password_utf8 } => {
                let pw_bytes = Zeroizing::new(password_utf8);
                let pw_str =
                    std::str::from_utf8(&pw_bytes).map_err(|_| OrbitCoreError::InvalidInput {
                        detail: "Password is not valid UTF-8".to_string(),
                    })?;

                if pw_str.is_empty() {
                    // Explicit keyboard-interactive / MFA login when no upfront password was typed
                    return run_keyboard_interactive_flow(
                        &mut session,
                        &username,
                        None,
                        totp_uri.as_deref(),
                        ki_callback.as_ref(),
                        &awaiting_for_auth,
                    )
                    .await;
                }

                let res = session
                    .authenticate_password(username.clone(), pw_str)
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })?;

                match res {
                    AuthResult::Success => Ok(true),
                    AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    } => {
                        if remaining_methods.contains(&MethodKind::KeyboardInteractive) {
                            let fb_pw = if partial_success { None } else { Some(pw_str) };
                            run_keyboard_interactive_flow(
                                &mut session,
                                &username,
                                fb_pw,
                                totp_uri.as_deref(),
                                ki_callback.as_ref(),
                                &awaiting_for_auth,
                            )
                            .await
                        } else {
                            Ok(false)
                        }
                    }
                }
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
                let res = session
                    .authenticate_publickey(username.clone(), key_with_hash)
                    .await
                    .map_err(|e| OrbitCoreError::Authentication {
                        detail: e.to_string(),
                    })?;

                match res {
                    AuthResult::Success => Ok(true),
                    AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    } => {
                        if partial_success
                            && remaining_methods.contains(&MethodKind::KeyboardInteractive)
                        {
                            run_keyboard_interactive_flow(
                                &mut session,
                                &username,
                                None,
                                totp_uri.as_deref(),
                                ki_callback.as_ref(),
                                &awaiting_for_auth,
                            )
                            .await
                        } else {
                            Ok(false)
                        }
                    }
                }
            }
        }
    };

    let auth_ok = match with_pausable_network_timeout(timeout_dur, awaiting_user, auth_fut).await {
        Ok(res) => res?,
        Err(()) => {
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
        remote_forwards,
        transport_connected,
        transport_close_hook,
    }))
}

async fn handle_socks5_client(
    mut stream: TcpStream,
    peer_ip: String,
    peer_port: u16,
    handle_ref: Arc<AsyncMutex<Option<Handle<OrbitClientHandler>>>>,
) -> Result<(), std::io::Error> {
    // 1. SOCKS5 Greeting: [VER=0x05, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Ok(());
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // 2. SOCKS5 Request: [VER=0x05, CMD, RSV=0x00, ATYP, DST.ADDR, DST.PORT]
    let mut req_head = [0u8; 4];
    stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        let _ = stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let target_host = match req_head[3] {
        0x01 => {
            let mut ip4 = [0u8; 4];
            stream.read_exact(&mut ip4).await?;
            Ipv4Addr::from(ip4).to_string()
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let dlen = len_buf[0] as usize;
            if dlen == 0 {
                return Ok(());
            }
            let mut domain = vec![0u8; dlen];
            stream.read_exact(&mut domain).await?;
            match String::from_utf8(domain) {
                Ok(s) => s,
                Err(_) => return Ok(()),
            }
        }
        0x04 => {
            let mut ip6 = [0u8; 16];
            stream.read_exact(&mut ip6).await?;
            Ipv6Addr::from(ip6).to_string()
        }
        _ => {
            let _ = stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    let channel_res = {
        let guard = handle_ref.lock().await;
        match guard.as_ref() {
            Some(h) => {
                h.channel_open_direct_tcpip(
                    target_host,
                    u32::from(target_port),
                    peer_ip,
                    u32::from(peer_port),
                )
                .await
            }
            None => return Ok(()),
        }
    };

    match channel_res {
        Ok(ch) => {
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let mut tunnel = ch.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut tunnel).await;
        }
        Err(_) => {
            let _ = stream
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
        }
    }
    Ok(())
}

fn parse_server_stats_output(output: &str) -> RemoteServerStats {
    let mut kernel = String::new();
    let mut uptime_summary = String::new();
    let mut load_avg = String::new();
    let mut mem_total_mb = 0u64;
    let mut mem_used_mb = 0u64;
    let mut disk_total_gb = 0.0f64;
    let mut disk_used_gb = 0.0f64;

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ORBIT_KERNEL=") {
            kernel = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("ORBIT_UPTIME=") {
            uptime_summary = rest.trim().to_string();
        } else if let Some(rest) = trimmed.strip_prefix("ORBIT_LOAD=") {
            let toks: Vec<&str> = rest.split_whitespace().take(3).collect();
            load_avg = toks.join(" ");
        } else if let Some(rest) = trimmed.strip_prefix("ORBIT_MEM_KB=") {
            let toks: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if toks.len() >= 2 && toks[0] > 0 {
                let total_kb = toks[0];
                let avail_kb = toks[1].min(total_kb);
                mem_total_mb = total_kb / 1024;
                mem_used_mb = total_kb.saturating_sub(avail_kb) / 1024;
            }
        } else if let Some(rest) = trimmed.strip_prefix("ORBIT_DISK_KB=") {
            let toks: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if toks.len() >= 2 && toks[0] > 0 {
                disk_total_gb = ((toks[0] as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0;
                disk_used_gb = ((toks[1] as f64) / (1024.0 * 1024.0) * 10.0).round() / 10.0;
            }
        }
    }

    RemoteServerStats {
        kernel: if kernel.is_empty() {
            "Unknown".to_string()
        } else {
            kernel
        },
        uptime_summary: if uptime_summary.is_empty() {
            "-".to_string()
        } else {
            uptime_summary
        },
        load_avg: if load_avg.is_empty() {
            "-".to_string()
        } else {
            load_avg
        },
        mem_total_mb,
        mem_used_mb,
        disk_total_gb,
        disk_used_gb,
    }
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
        ki_callback: Option<Arc<dyn KeyboardInteractiveCallback>>,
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

        establish_authenticated_session(socket, config, auth, verifier, ki_callback).await
    }

    pub async fn connect_via_jump(
        &self,
        jump_session: Arc<OrbitSshSession>,
        config: SshConnectConfig,
        auth: SshAuthMethod,
        verifier: Arc<dyn HostKeyVerifierCallback>,
        ki_callback: Option<Arc<dyn KeyboardInteractiveCallback>>,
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

        establish_authenticated_session(
            jump_channel.into_stream(),
            config,
            auth,
            verifier,
            ki_callback,
        )
        .await
    }
}

struct RemoteCancelAction {
    handle: Arc<AsyncMutex<Option<Handle<OrbitClientHandler>>>>,
    remote_forwards: RemoteForwardMap,
    bind_address: String,
    remote_port: u16,
}

#[derive(uniffi::Object)]
pub struct OrbitPortForward {
    bound_port: u16,
    stop_tx: Mutex<Option<watch::Sender<bool>>>,
    remote_cancel: Mutex<Option<RemoteCancelAction>>,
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
        if let Ok(mut rguard) = self.remote_cancel.lock() {
            if let Some(cancel) = rguard.take() {
                if let Ok(mut map) = cancel.remote_forwards.lock() {
                    map.remove(&cancel.remote_port);
                }
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let guard = cancel.handle.lock().await;
                        if let Some(h) = guard.as_ref() {
                            let _ = h
                                .cancel_tcpip_forward(cancel.bind_address, u32::from(cancel.remote_port))
                                .await;
                        }
                    });
                }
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
    remote_forwards: RemoteForwardMap,
    transport_connected: Arc<AtomicBool>,
    transport_close_hook: TransportCloseHook,
}

#[uniffi::export]
impl OrbitSshSession {
    pub fn is_connected(&self) -> bool {
        self.transport_connected.load(Ordering::SeqCst)
    }

    pub fn register_disconnect_listener(&self, listener: Arc<dyn TerminalOutputListener>) {
        let fired = Arc::new(AtomicBool::new(false));
        let listener_ref = listener.clone();
        let fired_ref = fired.clone();
        let hook: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |reason: String| {
            if !fired_ref.swap(true, Ordering::SeqCst) {
                listener_ref.on_closed(reason);
            }
        });
        if !self.transport_connected.load(Ordering::SeqCst) {
            hook("disconnected".to_string());
            return;
        }
        if let Ok(mut guard) = self.transport_close_hook.lock() {
            *guard = Some(hook);
        }
    }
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
        let closed_once = Arc::new(AtomicBool::new(false));
        let listener_for_hook = listener.clone();
        let closed_for_hook = closed_once.clone();
        if let Ok(mut guard) = self.transport_close_hook.lock() {
            *guard = Some(Arc::new(move |reason: String| {
                if !closed_for_hook.swap(true, Ordering::SeqCst) {
                    listener_for_hook.on_closed(reason);
                }
            }));
        }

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
            if !closed_once.swap(true, Ordering::SeqCst) {
                listener.on_closed(reason);
            }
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

    /// Executes a non-interactive command over an isolated SSH `exec` channel without
    /// polluting the user's live PTY shell or shell command history.
    pub async fn exec_command(
        &self,
        command: String,
        timeout_secs: u64,
    ) -> Result<String, OrbitCoreError> {
        if command.trim().is_empty() {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Exec command cannot be empty".to_string(),
            });
        }
        let mut channel = {
            let guard = self.handle.lock().await;
            let h = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            h.channel_open_session()
                .await
                .map_err(|e| OrbitCoreError::Terminal {
                    detail: e.to_string(),
                })?
        };
        let dur = Duration::from_secs(timeout_secs.clamp(2, 60));
        let collect_fut = async {
            channel
                .exec(true, command.into_bytes())
                .await
                .map_err(|e| OrbitCoreError::Terminal {
                    detail: e.to_string(),
                })?;
            let mut out = Vec::new();
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(out.len());
                        if remaining > 0 {
                            let take = remaining.min(data.len());
                            out.extend_from_slice(&data[..take]);
                        }
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
            Ok::<String, OrbitCoreError>(String::from_utf8_lossy(&out).to_string())
        };

        tokio::time::timeout(dur, collect_fut)
            .await
            .map_err(|_| OrbitCoreError::Terminal {
                detail: "Remote command execution timed out".to_string(),
            })?
    }

    /// Probes CPU load, RAM usage, `/` disk usage, kernel, and uptime over an isolated `exec` channel.
    pub async fn probe_server_stats(&self) -> Result<RemoteServerStats, OrbitCoreError> {
        let probe_script = concat!(
            "echo \"ORBIT_KERNEL=$(uname -srm 2>/dev/null)\"; ",
            "if [ -r /proc/loadavg ]; then echo \"ORBIT_LOAD=$(cat /proc/loadavg)\"; ",
            "else echo \"ORBIT_LOAD=$(uptime 2>/dev/null | sed 's/.*load average[s]*: //; s/,//g')\"; fi; ",
            "if [ -r /proc/meminfo ]; then ",
            "awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{if(a==0)a=f; print \"ORBIT_MEM_KB=\"t\" \"a}' /proc/meminfo; ",
            "fi; ",
            "df -Pk / 2>/dev/null | awk 'NR==2{print \"ORBIT_DISK_KB=\"$2\" \"$3}'; ",
            "echo \"ORBIT_UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed 's/ load average.*//')\""
        );
        let raw = self.exec_command(probe_script.to_string(), 10).await?;
        Ok(parse_server_stats_output(&raw))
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

    /// Starts an SSH local port forward (`-L bind_host:local_port:remote_host:remote_port`).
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
                                    u32::from(remote_port),
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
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
            remote_cancel: Mutex::new(None),
        }))
    }

    /// Starts a dynamic RFC 1928 SOCKS5 proxy (`-D bind_host:local_port`) tunneling TCP
    /// destinations over `direct-tcpip`.
    pub async fn start_dynamic_forward(
        &self,
        bind_host: String,
        local_port: u16,
    ) -> Result<Arc<OrbitPortForward>, OrbitCoreError> {
        let clean_bind = bind_host.trim().to_string();
        if clean_bind.is_empty() {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Valid bind host is required".to_string(),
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
                        let (inbound, peer) = match accept_res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        };
                        let handle_clone = handle_ref.clone();
                        tokio::spawn(async move {
                            let _ = handle_socks5_client(
                                inbound,
                                peer.ip().to_string(),
                                peer.port(),
                                handle_clone,
                            ).await;
                        });
                    }
                }
            }
        });

        Ok(Arc::new(OrbitPortForward {
            bound_port: actual_port,
            stop_tx: Mutex::new(Some(stop_tx)),
            remote_cancel: Mutex::new(None),
        }))
    }

    /// Starts an SSH remote port forward (`-R remote_bind_host:remote_port:local_target_host:local_target_port`).
    pub async fn start_remote_forward(
        &self,
        remote_bind_host: String,
        remote_port: u16,
        local_target_host: String,
        local_target_port: u16,
    ) -> Result<Arc<OrbitPortForward>, OrbitCoreError> {
        let clean_remote_bind = remote_bind_host.trim().to_string();
        let clean_local_target = local_target_host.trim().to_string();
        if clean_remote_bind.is_empty()
            || clean_local_target.is_empty()
            || remote_port == 0
            || local_target_port == 0
        {
            return Err(OrbitCoreError::InvalidInput {
                detail: "Valid remote bind address/port and local target host/port are required"
                    .to_string(),
            });
        }

        let allocated = {
            let guard = self.handle.lock().await;
            let h = guard.as_ref().ok_or(OrbitCoreError::Closed)?;
            h.tcpip_forward(clean_remote_bind.clone(), u32::from(remote_port))
                .await
                .map_err(|e| OrbitCoreError::PortForward {
                    detail: e.to_string(),
                })?
        };
        let actual_remote_port = if allocated > 0 && allocated <= 65535 {
            allocated as u16
        } else {
            remote_port
        };

        if let Ok(mut map) = self.remote_forwards.lock() {
            map.insert(actual_remote_port, (clean_local_target, local_target_port));
        }

        Ok(Arc::new(OrbitPortForward {
            bound_port: actual_remote_port,
            stop_tx: Mutex::new(None),
            remote_cancel: Mutex::new(Some(RemoteCancelAction {
                handle: self.handle.clone(),
                remote_forwards: self.remote_forwards.clone(),
                bind_address: clean_remote_bind,
                remote_port: actual_remote_port,
            })),
        }))
    }

    pub async fn disconnect(&self) {
        self.transport_connected.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.transport_close_hook.lock() {
            let _ = guard.take();
        }
        if let Ok(mut map) = self.remote_forwards.lock() {
            map.clear();
        }
        *self.channel_tx.lock().await = None;
        if let Some(h) = self.handle.lock().await.take() {
            let _ = h.disconnect(Disconnect::ByApplication, "", "en").await;
        }
    }
}
