use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use orbitssh_core::{
    generate_ed25519_key, generate_host_totp_code, HostKeyDecision, HostKeyInfo,
    HostKeyVerifierCallback, OrbitCoreError, OrbitSshClient, SshAuthMethod, SshConnectConfig,
    TerminalOutputListener,
};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Pty};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TEST_TOTP_URI: &str =
    "otpauth://totp/OrbitSSH:e2e?secret=JBSWY3DPEHPK3PXP&digits=6&period=30&algorithm=SHA1";

#[derive(Clone)]
struct TestServerHandler {
    expected_user: String,
    expected_password: String,
    allowed_pubkey_fp: Option<String>,
    require_ki_totp: bool,
    shell_channels: HashSet<ChannelId>,
}

impl server::Handler for TestServerHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.require_ki_totp {
            let mut methods = MethodSet::empty();
            methods.push(MethodKind::KeyboardInteractive);
            return Ok(Auth::Reject {
                proceed_with_methods: Some(methods),
                partial_success: false,
            });
        }
        if user == self.expected_user && password == self.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        if user != self.expected_user || !self.require_ki_totp {
            return Ok(Auth::reject());
        }
        match response {
            None => Ok(Auth::Partial {
                name: "PAM MFA".into(),
                instructions: "Enter password and TOTP".into(),
                prompts: vec![
                    ("Password: ".into(), false),
                    ("Verification code: ".into(), false),
                ]
                .into(),
            }),
            Some(mut resp) => {
                let pw = resp
                    .next()
                    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
                    .unwrap_or_default();
                let otp = resp
                    .next()
                    .and_then(|b| std::str::from_utf8(&b).ok().map(str::to_string))
                    .unwrap_or_default();
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let valid_cur = generate_host_totp_code(TEST_TOTP_URI.to_string(), now)
                    .unwrap()
                    .code;
                let valid_prev =
                    generate_host_totp_code(TEST_TOTP_URI.to_string(), now.saturating_sub(30))
                        .unwrap()
                        .code;
                if pw == self.expected_password && (otp == valid_cur || otp == valid_prev) {
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let fp = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        if user == self.expected_user && self.allowed_pubkey_fp.as_deref() == Some(fp.as_str()) {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shell_channels.insert(channel);
        let _ = session.channel_success(channel);
        let _ = session.data(channel, b"READY\n".to_vec());
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let mock_stats = concat!(
            "ORBIT_KERNEL=Linux 6.12.0-orbit x86_64\n",
            "ORBIT_LOAD=0.18 0.24 0.19\n",
            "ORBIT_MEM_KB=8388608 6291456\n",
            "ORBIT_DISK_KB=104857600 41943040\n",
            "ORBIT_UPTIME=up 14 days, 3 hours\n"
        );
        let _ = session.data(channel, mock_stats.as_bytes().to_vec());
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shell_channels.contains(&channel) {
            let _ = session.data(channel, data.to_vec());
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let target = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(&target).await {
            Ok(mut outbound) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut outbound).await;
                });
            }
            Err(_) => {}
        }
        Ok(())
    }
}

async fn start_test_sshd(
    expected_user: &str,
    expected_password: &str,
    allowed_pubkey_fp: Option<String>,
    require_ki_totp: bool,
) -> (u16, String) {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let host_fp = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let config = Arc::new(server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(10)),
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let proto = TestServerHandler {
        expected_user: expected_user.to_string(),
        expected_password: expected_password.to_string(),
        allowed_pubkey_fp,
        require_ki_totp,
        shell_channels: HashSet::new(),
    };

    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let cfg = config.clone();
            let handler = proto.clone();
            tokio::spawn(async move {
                if let Ok(session) = server::run_stream(cfg, socket, handler).await {
                    let _ = session.await;
                }
            });
        }
    });

    (port, host_fp)
}

struct TestVerifier {
    decision: HostKeyDecision,
    delay: Duration,
    seen_fp: Arc<Mutex<Option<String>>>,
}

#[async_trait::async_trait]
impl HostKeyVerifierCallback for TestVerifier {
    async fn verify_host_key(&self, _host: String, _port: u16, info: HostKeyInfo) -> HostKeyDecision {
        *self.seen_fp.lock().unwrap() = Some(info.fingerprint_sha256);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.decision
    }
}

struct BufferingOutput {
    buf: Arc<Mutex<Vec<u8>>>,
}

impl TerminalOutputListener for BufferingOutput {
    fn on_output(&self, data: Vec<u8>) {
        self.buf.lock().unwrap().extend_from_slice(&data);
    }

    fn on_closed(&self, _reason: String) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_to_end_tofu_mfa_totp_shell_jump_forwards_socks5_and_stats() {
    let generated = generate_ed25519_key("e2e@orbitssh".to_string()).unwrap();
    let (bastion_port, bastion_fp) = start_test_sshd(
        "ops",
        "s3cret-pass",
        Some(generated.fingerprint_sha256.clone()),
        false,
    )
    .await;
    let (mfa_target_port, target_fp) =
        start_test_sshd("targetuser", "target-pw", None, true).await;

    let client = OrbitSshClient::new();

    // 1. Key-changed hard block must fail with HostKeyChanged
    let changed_err = client
        .connect(
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port: bastion_port,
                username: "ops".into(),
                timeout_secs: 5,
                keepalive_interval_secs: 15,
                totp_uri: None,
            },
            SshAuthMethod::Password {
                password_utf8: b"s3cret-pass".to_vec(),
            },
            Arc::new(TestVerifier {
                decision: HostKeyDecision::Changed,
                delay: Duration::ZERO,
                seen_fp: Arc::new(Mutex::new(None)),
            }),
            None,
        )
        .await;
    assert!(matches!(changed_err, Err(OrbitCoreError::HostKeyChanged)));

    // 2. Delayed TOFU prompt (2.3s user review > 2s network timeout!) + Ed25519 key auth
    let seen_bastion_fp = Arc::new(Mutex::new(None));
    let bastion_session = client
        .connect(
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port: bastion_port,
                username: "ops".into(),
                timeout_secs: 2,
                keepalive_interval_secs: 15,
                totp_uri: None,
            },
            SshAuthMethod::PrivateKey {
                pem_utf8: generated.private_key_openssh.clone(),
                passphrase_utf8: None,
            },
            Arc::new(TestVerifier {
                decision: HostKeyDecision::Accept,
                delay: Duration::from_millis(2300),
                seen_fp: seen_bastion_fp.clone(),
            }),
            None,
        )
        .await
        .expect("TOFU human wait must not trigger network timeout");
    assert_eq!(
        seen_bastion_fp.lock().unwrap().as_deref(),
        Some(bastion_fp.as_str())
    );

    // 3. Isolated `exec` server stats probe (must NOT touch shell PTY)
    let stats = bastion_session.probe_server_stats().await.unwrap();
    assert_eq!(stats.kernel, "Linux 6.12.0-orbit x86_64");
    assert_eq!(stats.load_avg, "0.18 0.24 0.19");
    assert_eq!(stats.mem_total_mb, 8192);
    assert_eq!(stats.mem_used_mb, 2048);
    assert!((stats.disk_total_gb - 100.0).abs() < 0.2);

    // 4. Shell PTY ordered rapid sequential writes
    let out_buf = Arc::new(Mutex::new(Vec::new()));
    bastion_session
        .open_shell(
            80,
            24,
            Arc::new(BufferingOutput {
                buf: out_buf.clone(),
            }),
        )
        .await
        .unwrap();

    let mut expected_payload = String::new();
    for i in 0..40 {
        let token = format!("[{i:02}]");
        expected_payload.push_str(&token);
        bastion_session
            .write_input(token.into_bytes())
            .await
            .unwrap();
    }

    for _ in 0..40 {
        let snapshot = String::from_utf8_lossy(&out_buf.lock().unwrap()).to_string();
        if snapshot.contains(&expected_payload) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let final_out = String::from_utf8_lossy(&out_buf.lock().unwrap()).to_string();
    assert!(
        final_out.contains(&expected_payload),
        "expected ordered shell stream, got: {final_out}"
    );

    // 5. Jump host (`connect_via_jump`) + PAM `keyboard-interactive` MFA with automatic RFC 6238 TOTP!
    let seen_target_fp = Arc::new(Mutex::new(None));
    let jumped_session = client
        .connect_via_jump(
            bastion_session.clone(),
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port: mfa_target_port,
                username: "targetuser".into(),
                timeout_secs: 5,
                keepalive_interval_secs: 15,
                totp_uri: Some(TEST_TOTP_URI.to_string()),
            },
            SshAuthMethod::Password {
                password_utf8: b"target-pw".to_vec(),
            },
            Arc::new(TestVerifier {
                decision: HostKeyDecision::Accept,
                delay: Duration::ZERO,
                seen_fp: seen_target_fp.clone(),
            }),
            None,
        )
        .await
        .expect("Jump host connection with keyboard-interactive + TOTP should succeed");
    assert_eq!(
        seen_target_fp.lock().unwrap().as_deref(),
        Some(target_fp.as_str())
    );

    // 6. Local Port Forwarding (`-L`) AND Dynamic SOCKS5 Proxy (`-D`) over `bastion_session`
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = backend_listener.accept().await {
                let mut req = [0u8; 4];
                if sock.read_exact(&mut req).await.is_ok() && &req == b"PING" {
                    let _ = sock.write_all(b"PONG").await;
                }
            }
        }
    });

    let forward = bastion_session
        .start_local_forward("127.0.0.1".into(), 0, "127.0.0.1".into(), backend_port)
        .await
        .expect("local forward should bind");
    let mut fwd_client = TcpStream::connect(("127.0.0.1", forward.bound_port()))
        .await
        .unwrap();
    fwd_client.write_all(b"PING").await.unwrap();
    let mut pong = [0u8; 4];
    fwd_client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
    forward.stop();

    // Dynamic SOCKS5 (`-D`) handshake + domain CONNECT tunnel
    let socks = bastion_session
        .start_dynamic_forward("127.0.0.1".into(), 0)
        .await
        .expect("SOCKS5 dynamic forward should bind");
    let mut s5 = TcpStream::connect(("127.0.0.1", socks.bound_port()))
        .await
        .unwrap();
    // Greeting: VER=5, NMETHODS=1, METHOD=0 (No Auth)
    s5.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greet_reply = [0u8; 2];
    s5.read_exact(&mut greet_reply).await.unwrap();
    assert_eq!(greet_reply, [0x05, 0x00]);

    // CONNECT to IPv4 127.0.0.1:backend_port
    let mut connect_req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    connect_req.extend_from_slice(&backend_port.to_be_bytes());
    s5.write_all(&connect_req).await.unwrap();
    let mut conn_reply = [0u8; 10];
    s5.read_exact(&mut conn_reply).await.unwrap();
    assert_eq!(conn_reply[0..2], [0x05, 0x00]);

    s5.write_all(b"PING").await.unwrap();
    let mut socks_pong = [0u8; 4];
    s5.read_exact(&mut socks_pong).await.unwrap();
    assert_eq!(&socks_pong, b"PONG");
    socks.stop();

    jumped_session.disconnect().await;
    bastion_session.disconnect().await;
}
