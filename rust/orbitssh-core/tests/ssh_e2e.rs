use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orbitssh_core::{
    generate_ed25519_key, HostKeyDecision, HostKeyInfo, HostKeyVerifierCallback, OrbitCoreError,
    OrbitSshClient, SshAuthMethod, SshConnectConfig, TerminalOutputListener,
};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Pty};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct TestServerHandler {
    expected_user: String,
    expected_password: String,
    allowed_pubkey_fp: Option<String>,
    shell_channels: HashSet<ChannelId>,
}

impl server::Handler for TestServerHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.expected_user && password == self.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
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
            Err(_) => {
                // Dropping reply automatically rejects channel
            }
        }
        Ok(())
    }
}

async fn start_test_sshd(
    expected_user: &str,
    expected_password: &str,
    allowed_pubkey_fp: Option<String>,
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
async fn end_to_end_tofu_delay_pubkey_shell_order_jump_and_local_forward() {
    let generated = generate_ed25519_key("e2e@orbitssh".to_string()).unwrap();
    let (bastion_port, bastion_fp) = start_test_sshd(
        "ops",
        "s3cret-pass",
        Some(generated.fingerprint_sha256.clone()),
    )
    .await;
    let (target_port, target_fp) = start_test_sshd("targetuser", "target-pw", None).await;

    let client = OrbitSshClient::new();

    // 1. Key-changed hard block must fail with HostKeyChanged
    let changed_err = client
        .connect(
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port: bastion_port,
                username: "ops".into(),
                timeout_secs: 5,
            },
            SshAuthMethod::Password {
                password_utf8: b"s3cret-pass".to_vec(),
            },
            Arc::new(TestVerifier {
                decision: HostKeyDecision::Changed,
                delay: Duration::ZERO,
                seen_fp: Arc::new(Mutex::new(None)),
            }),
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
        )
        .await
        .expect("TOFU human wait must not trigger network timeout");
    assert_eq!(seen_bastion_fp.lock().unwrap().as_deref(), Some(bastion_fp.as_str()));

    // 3. Shell PTY ordered rapid sequential writes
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

    // 4. Jump host (`connect_via_jump` through bastion to target!)
    let seen_target_fp = Arc::new(Mutex::new(None));
    let jumped_session = client
        .connect_via_jump(
            bastion_session.clone(),
            SshConnectConfig {
                host: "127.0.0.1".into(),
                port: target_port,
                username: "targetuser".into(),
                timeout_secs: 5,
            },
            SshAuthMethod::Password {
                password_utf8: b"target-pw".to_vec(),
            },
            Arc::new(TestVerifier {
                decision: HostKeyDecision::Accept,
                delay: Duration::ZERO,
                seen_fp: seen_target_fp.clone(),
            }),
        )
        .await
        .expect("Jump host connection should succeed");
    assert_eq!(seen_target_fp.lock().unwrap().as_deref(), Some(target_fp.as_str()));

    // 5. Local Port Forwarding (`-L`) over `bastion_session` to an in-process TCP service
    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = backend_listener.accept().await {
            let mut req = [0u8; 4];
            if sock.read_exact(&mut req).await.is_ok() && &req == b"PING" {
                let _ = sock.write_all(b"PONG").await;
            }
        }
    });

    let forward = bastion_session
        .start_local_forward("127.0.0.1".into(), 0, "127.0.0.1".into(), backend_port)
        .await
        .expect("local forward should bind");
    let local_fwd_port = forward.bound_port();
    assert!(local_fwd_port > 0);

    let mut fwd_client = TcpStream::connect(("127.0.0.1", local_fwd_port))
        .await
        .unwrap();
    fwd_client.write_all(b"PING").await.unwrap();
    let mut pong = [0u8; 4];
    fwd_client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");

    forward.stop();
    jumped_session.disconnect().await;
    bastion_session.disconnect().await;
}
