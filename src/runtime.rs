//! Authenticated two-peer runtime: mutual TLS bootstrap plus AEAD-protected UDP.
//!
//! TCP is used only to authenticate both peers and pin their certificates.
//! Heartbeats and receiver reports use UDP so a one-way IP impairment does not
//! also suppress the surviving direction through TCP acknowledgement traffic.
//! A unique session PSK is provisioned out of band and expanded into distinct
//! per-direction, per-message-kind ChaCha20-Poly1305 keys.

use crate::{
    decode_frame, encode_frame, nonce::PersistentNonceSequence, BidirectionalDelivery, Direction,
    DirectionHealth, DirectionState, MessageKind, ReceiptPolicy, ReplayWindow, ReportHistory,
    SessionHealth, SessionState,
};
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    future::{self, Future},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{oneshot, Notify},
    time,
};
use tokio_rustls::{
    rustls::{
        pki_types::{CertificateDer, PrivateKeyDer, ServerName},
        server::WebPkiClientVerifier,
        ClientConfig, RootCertStore, ServerConfig,
    },
    TlsAcceptor, TlsConnector,
};

const AUTH_INBOUND: u8 = 0b01;
const AUTH_OUTBOUND: u8 = 0b10;
const MAX_REPORT_GAP: u64 = 4096;
const MAX_PENDING_INBOUND: usize = 256;
const MAX_UDP_PACKET: usize = 1200;
const REPORT_RECEIVED: u8 = 0;
const REPORT_MISSING: u8 = 1;
const REPORT_ACKNOWLEDGED: u8 = 2;
const DATAGRAM_HEADER_LEN: usize = 13;
const MAX_PENDING_REPORTS: usize = 256;
const MAX_SEEN_REPORTS: usize = 512;
// Includes the first send. At the 800 ms ceiling, this retains reports for ~17 s.
const REPORT_MAX_TRANSMISSIONS: u8 = 24;
const REPORT_RETRY_BASE: Duration = Duration::from_millis(100);
const REPORT_RETRY_MAX: Duration = Duration::from_millis(800);
const REPORT_RETRY_TICK: Duration = Duration::from_millis(50);
const AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub local_is_a: bool,
    pub bind_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub peer_id: String,
    pub ca_certificate_der: Vec<u8>,
    pub local_certificate_der: Vec<u8>,
    pub local_private_key_der: Vec<u8>,
    pub expected_peer_sha256: [u8; 32],
    pub session_id: [u8; 16],
    /// Unique 32-byte secret provisioned to both peers for this session.
    pub shared_session_key: [u8; 32],
    pub probe_interval: Duration,
    pub observation_timeout: Duration,
    pub receipt_policy: ReceiptPolicy,
    /// Durable per-peer nonce journal, retained across restarts.
    pub nonce_state_path: PathBuf,
}

/// Read-only runtime status shared with native app shells and diagnostics.
#[derive(Debug, Clone)]
pub struct PeerRuntimeStatus {
    pub phase: String,
    pub session: String,
    pub a_to_b: String,
    pub b_to_a: String,
    pub error: String,
}

impl Default for PeerRuntimeStatus {
    fn default() -> Self {
        Self {
            phase: "idle".to_owned(),
            session: "Unknown".to_owned(),
            a_to_b: "Unknown".to_owned(),
            b_to_a: "Unknown".to_owned(),
            error: String::new(),
        }
    }
}

impl PeerRuntimeStatus {
    pub fn wire_format(&self) -> String {
        let error = self.error.replace(['\r', '\n'], " ");
        format!(
            "phase={}\nsession={}\na_to_b={}\nb_to_a={}\nerror={}",
            self.phase, self.session, self.a_to_b, self.b_to_a, error
        )
    }
}

#[derive(Default)]
struct AuthGate {
    flags: AtomicU8,
    notify: Notify,
}

impl AuthGate {
    fn mark(&self, flag: u8) {
        self.flags.fetch_or(flag, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    async fn wait_for_mutual_auth(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.flags.load(Ordering::Acquire) == (AUTH_INBOUND | AUTH_OUTBOUND) {
                return;
            }
            notified.await;
        }
    }
}

#[derive(Clone)]
struct DirectionalKeys {
    a_to_b_probe: [u8; 32],
    a_to_b_receipt: [u8; 32],
    b_to_a_probe: [u8; 32],
    b_to_a_receipt: [u8; 32],
}

impl DirectionalKeys {
    fn new(shared: &[u8; 32], session_id: &[u8; 16]) -> Result<Self> {
        Ok(Self {
            a_to_b_probe: derive_key(shared, session_id, b"ARES/v1/A-to-B/probe")?,
            a_to_b_receipt: derive_key(shared, session_id, b"ARES/v1/A-to-B/receipt")?,
            b_to_a_probe: derive_key(shared, session_id, b"ARES/v1/B-to-A/probe")?,
            b_to_a_receipt: derive_key(shared, session_id, b"ARES/v1/B-to-A/receipt")?,
        })
    }

    fn get(&self, direction: Direction, kind: MessageKind) -> &[u8; 32] {
        match (direction, kind) {
            (Direction::AToB, MessageKind::Probe) => &self.a_to_b_probe,
            (Direction::AToB, MessageKind::Acknowledgement) => &self.a_to_b_receipt,
            (Direction::BToA, MessageKind::Probe) => &self.b_to_a_probe,
            (Direction::BToA, MessageKind::Acknowledgement) => &self.b_to_a_receipt,
            (_, MessageKind::Data) => unreachable!("data is not enabled in the heartbeat runtime"),
        }
    }
}

/// Local expiry policy for evidence that was previously fresh. This layer
/// never invents a directional failure: silence downgrades to Degraded, and a
/// stale direction needs multiple fresh positive observations before returning
/// to Healthy.
#[derive(Debug, Clone, Copy, Default)]
struct DirectionEvidenceFreshness {
    last_positive_count: u64,
    last_missing_count: u64,
    last_positive_at: Option<time::Instant>,
    last_missing_at: Option<time::Instant>,
    last_any_at: Option<time::Instant>,
    stale: bool,
    recovery_required: bool,
    recovery_successes: u32,
}

impl DirectionEvidenceFreshness {
    fn evaluate(
        &mut self,
        underlying: DirectionState,
        positive_count: u64,
        missing_count: u64,
        now: time::Instant,
        stale_after: Duration,
        required_successes: u32,
    ) -> (DirectionState, bool) {
        let new_positive = positive_count.saturating_sub(self.last_positive_count);
        let new_missing = missing_count.saturating_sub(self.last_missing_count);
        self.last_positive_count = self.last_positive_count.max(positive_count);
        self.last_missing_count = self.last_missing_count.max(missing_count);

        if new_positive > 0 {
            self.stale = false;
            self.last_positive_at = Some(now);
            self.last_any_at = Some(now);
            if self.recovery_required {
                self.recovery_successes = self
                    .recovery_successes
                    .saturating_add(new_positive.min(u64::from(u32::MAX)) as u32);
                if self.recovery_successes >= required_successes {
                    self.recovery_required = false;
                    self.recovery_successes = 0;
                }
            }
        }

        if new_missing > 0 {
            self.last_missing_at = Some(now);
            self.last_any_at = Some(now);
            // Fresh receiver-observed absence refreshes negative evidence only.
            self.stale = false;
            self.recovery_successes = 0;
        }

        let relevant_time = match underlying {
            DirectionState::Healthy | DirectionState::Recovering => self.last_positive_at,
            DirectionState::Failed => self.last_missing_at,
            DirectionState::Degraded => self.last_any_at,
            DirectionState::Unknown | DirectionState::Starting | DirectionState::Closed => None,
        };

        if !self.stale
            && relevant_time
                .map(|observed| now.duration_since(observed) >= stale_after)
                .unwrap_or(false)
        {
            self.stale = true;
            self.recovery_required = true;
            self.recovery_successes = 0;
        }

        let effective = if (self.stale
            && matches!(
                underlying,
                DirectionState::Healthy | DirectionState::Failed | DirectionState::Recovering
            ))
            || (self.recovery_required && underlying == DirectionState::Healthy)
        {
            DirectionState::Degraded
        } else {
            underlying
        };
        let fresh = !self.stale
            && !(self.recovery_required && underlying == DirectionState::Healthy)
            && relevant_time
                .map(|observed| now.duration_since(observed) < stale_after)
                .unwrap_or(false);

        (effective, fresh)
    }
}

fn derive_key(shared: &[u8; 32], session_id: &[u8; 16], label: &[u8]) -> Result<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(Some(session_id), shared);
    let mut key = [0_u8; 32];
    hkdf.expand(label, &mut key)
        .map_err(|_| anyhow!("HKDF output length rejected"))?;
    Ok(key)
}

pub async fn run_peer(config: PeerConfig) -> Result<()> {
    run_peer_inner(config, None, future::pending::<()>()).await
}

/// Native app shells can stop the runtime and read directional health without
/// scraping process logs.
pub async fn run_peer_with_shutdown(
    config: PeerConfig,
    status: Arc<Mutex<PeerRuntimeStatus>>,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    run_peer_inner(config, Some(status), async move {
        let _ = shutdown.await;
    })
    .await
}

async fn run_peer_inner<F>(
    config: PeerConfig,
    status: Option<Arc<Mutex<PeerRuntimeStatus>>>,
    shutdown: F,
) -> Result<()>
where
    F: Future<Output = ()>,
{
    if config.probe_interval.is_zero() || config.observation_timeout <= config.probe_interval {
        bail!("observation timeout must exceed a non-zero probe interval");
    }
    if let Some(shared) = status.as_ref() {
        if let Ok(mut snapshot) = shared.lock() {
            snapshot.phase = "starting".to_owned();
            snapshot.error.clear();
        }
    }

    let nonce_sequence = Arc::new(Mutex::new(
        PersistentNonceSequence::open(&config.nonce_state_path).with_context(|| {
            format!(
                "open durable nonce journal {}",
                config.nonce_state_path.display()
            )
        })?,
    ));
    let (acceptor, connector) = build_tls(&config)?;
    let listener = TcpListener::bind(config.bind_addr)
        .await
        .with_context(|| format!("bind TCP {}", config.bind_addr))?;
    let udp = Arc::new(
        UdpSocket::bind(config.bind_addr)
            .await
            .with_context(|| format!("bind UDP {}", config.bind_addr))?,
    );
    let keys = Arc::new(DirectionalKeys::new(
        &config.shared_session_key,
        &config.session_id,
    )?);
    let delivery = Arc::new(Mutex::new(BidirectionalDelivery::new(
        config.receipt_policy,
    )?));
    let config = Arc::new(config);
    let auth = Arc::new(AuthGate::default());
    if let Some(shared) = status.as_ref() {
        if let Ok(mut snapshot) = shared.lock() {
            snapshot.phase = "connecting".to_owned();
        }
    }

    let monitor_delivery = Arc::clone(&delivery);
    let monitor_role = config.local_is_a;
    let monitor_status = status.clone();
    let freshness_timeout = config.observation_timeout.saturating_mul(3);
    let recovery_required = config.receipt_policy.recovery_successes;
    tokio::spawn(async move {
        let mut ticker = time::interval(Duration::from_secs(1));
        let mut freshness = [DirectionEvidenceFreshness::default(); 2];
        loop {
            ticker.tick().await;
            if let Ok(state) = monitor_delivery.lock() {
                let now = time::Instant::now();
                let directions = [Direction::AToB, Direction::BToA];
                let mut directional = [DirectionState::Unknown; 2];
                let mut evidence_fresh = [false; 2];

                for (index, direction) in directions.into_iter().enumerate() {
                    let ledger = state.direction(direction);
                    (directional[index], evidence_fresh[index]) = freshness[index].evaluate(
                        ledger.state(),
                        ledger.confirmed_received(),
                        ledger.confirmed_missing(),
                        now,
                        freshness_timeout,
                        recovery_required,
                    );
                }

                let session = SessionHealth {
                    a_to_b: DirectionHealth {
                        state: directional[0],
                        ..DirectionHealth::default()
                    },
                    b_to_a: DirectionHealth {
                        state: directional[1],
                        ..DirectionHealth::default()
                    },
                }
                .state();

                if let Some(shared) = monitor_status.as_ref() {
                    if let Ok(mut snapshot) = shared.lock() {
                        if snapshot.phase != "stopping" && snapshot.phase != "stopped" {
                            snapshot.session = format!("{session:?}");
                            snapshot.a_to_b = format!("{:?}", directional[0]);
                            snapshot.b_to_a = format!("{:?}", directional[1]);
                        }
                    }
                }
                println!(
                    "ARES_STATE local={} session={:?} a_to_b={:?} b_to_a={:?} a_to_b_fresh={} b_to_a_fresh={}",
                    local_name(monitor_role),
                    session,
                    directional[0],
                    directional[1],
                    evidence_fresh[0],
                    evidence_fresh[1]
                );
            }
        }
    });

    let accept_task = accept_loop(listener, acceptor, Arc::clone(&auth), Arc::clone(&config));
    let connect_task = connect_loop(
        connector,
        Arc::clone(&auth),
        Arc::clone(&config),
        status.clone(),
    );
    let udp_task = udp_supervisor(
        udp,
        delivery,
        keys,
        nonce_sequence,
        Arc::clone(&auth),
        config,
        status.clone(),
    );

    tokio::select! {
        result = accept_task => result,
        result = connect_task => result,
        result = udp_task => result,
        _ = shutdown => {
            if let Some(shared) = status.as_ref() {
                if let Ok(mut snapshot) = shared.lock() {
                    snapshot.phase = "stopped".to_owned();
                }
            }
            Ok(())
        },
    }
}

fn build_tls(config: &PeerConfig) -> Result<(TlsAcceptor, TlsConnector)> {
    let ca = CertificateDer::from(config.ca_certificate_der.clone());
    let certificate = CertificateDer::from(config.local_certificate_der.clone());
    let key = PrivateKeyDer::try_from(config.local_private_key_der.clone())
        .map_err(|error| anyhow!("invalid local private key: {error}"))?;

    let mut roots = RootCertStore::empty();
    roots.add(ca)?;
    let roots = Arc::new(roots);

    let client_verifier = WebPkiClientVerifier::builder(Arc::clone(&roots)).build()?;
    let server = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(vec![certificate.clone()], key.clone_key())?;
    let client = ClientConfig::builder()
        .with_root_certificates(Arc::clone(&roots))
        .with_client_auth_cert(vec![certificate], key)?;

    Ok((
        TlsAcceptor::from(Arc::new(server)),
        TlsConnector::from(Arc::new(client)),
    ))
}

/// Keep the mutually authenticated TLS control channel observable for the
/// lifetime of the UDP session. A closed channel invalidates the bootstrap
/// authentication; unexpected payload is rejected because this channel is
/// deliberately not an application-data transport.
async fn await_authenticated_control_channel<R>(stream: &mut R, peer_id: &str) -> Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut byte = [0_u8; 1];
    match stream.read(&mut byte).await {
        Ok(0) => bail!(
            "authenticated TLS control channel closed by peer {peer_id}; stop this session and provision fresh credentials before reconnecting"
        ),
        Ok(_) => bail!(
            "unexpected application data on the authenticated TLS control channel from peer {peer_id}"
        ),
        Err(error) => Err(error).with_context(|| {
            format!("authenticated TLS control channel failed for peer {peer_id}")
        }),
    }
}

async fn accept_loop(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    auth: Arc<AuthGate>,
    config: Arc<PeerConfig>,
) -> Result<()> {
    loop {
        let (tcp, remote_addr) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let acceptor = acceptor.clone();
        let auth = Arc::clone(&auth);
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            let result = async {
                let tls = time::timeout(Duration::from_secs(8), acceptor.accept(tcp))
                    .await
                    .context("inbound TLS handshake timed out")??;
                verify_peer_pin(
                    tls.get_ref().1.peer_certificates(),
                    &config.expected_peer_sha256,
                )?;
                eprintln!(
                    "ARES_AUTHENTICATED local={} peer={} remote={remote_addr}",
                    local_name(config.local_is_a),
                    config.peer_id
                );
                auth.mark(AUTH_INBOUND);
                let mut tls = tls;
                await_authenticated_control_channel(&mut tls, &config.peer_id).await
            }
            .await;
            if let Err(error) = result {
                eprintln!("ARES_INBOUND_AUTH_FAILED error={error:#}");
            }
        });
    }
}

fn set_connection_detail(status: &Option<Arc<Mutex<PeerRuntimeStatus>>>, detail: String) {
    if let Some(shared) = status.as_ref() {
        if let Ok(mut snapshot) = shared.lock() {
            if snapshot.phase == "connecting" {
                snapshot.error = detail.replace(['\r', '\n'], " ");
            }
        }
    }
}

async fn connect_loop(
    connector: TlsConnector,
    auth: Arc<AuthGate>,
    config: Arc<PeerConfig>,
    status: Option<Arc<Mutex<PeerRuntimeStatus>>>,
) -> Result<()> {
    let server_name = ServerName::try_from(config.peer_id.clone())
        .map_err(|_| anyhow!("peer id must be a valid DNS name for certificate SAN"))?;
    loop {
        let tcp = match time::timeout(Duration::from_secs(5), TcpStream::connect(config.peer_addr))
            .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                set_connection_detail(&status, format!("Cannot reach {}: {}. Check the other phone's LAN IP, shared Wi-Fi, and port {}.", config.peer_addr, error, config.peer_addr.port()));
                eprintln!("ARES_CONNECT_RETRY peer={} error={error}", config.peer_id);
                time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            Err(_) => {
                set_connection_detail(&status, format!("Connection to {} timed out. Confirm both phones are on the same LAN and the peer IP is correct.", config.peer_addr));
                eprintln!("ARES_CONNECT_RETRY peer={} timeout", config.peer_id);
                time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        tcp.set_nodelay(true)?;
        let tls = match time::timeout(
            Duration::from_secs(8),
            connector.connect(server_name.clone(), tcp),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                set_connection_detail(&status, format!("TLS authentication failed: {error}. Confirm that A and B use matching bundles from the same provisioning run."));
                eprintln!("ARES_TLS_RETRY peer={} error={error}", config.peer_id);
                time::sleep(Duration::from_millis(500)).await;
                continue;
            }
            Err(_) => {
                set_connection_detail(&status, format!("TLS authentication with {} timed out. Check that the other peer is running with its matching credential bundle.", config.peer_addr));
                eprintln!("ARES_TLS_RETRY peer={} timeout", config.peer_id);
                time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        verify_peer_pin(
            tls.get_ref().1.peer_certificates(),
            &config.expected_peer_sha256,
        )?;
        eprintln!(
            "ARES_OUTBOUND_AUTHENTICATED local={} peer={}",
            local_name(config.local_is_a),
            config.peer_id
        );
        set_connection_detail(&status, String::new());
        auth.mark(AUTH_OUTBOUND);
        let mut tls = tls;
        await_authenticated_control_channel(&mut tls, &config.peer_id).await?;
    }
}

async fn udp_supervisor(
    socket: Arc<UdpSocket>,
    delivery: Arc<Mutex<BidirectionalDelivery>>,
    keys: Arc<DirectionalKeys>,
    nonce_sequence: Arc<Mutex<PersistentNonceSequence>>,
    auth: Arc<AuthGate>,
    config: Arc<PeerConfig>,
    status: Option<Arc<Mutex<PeerRuntimeStatus>>>,
) -> Result<()> {
    auth.wait_for_mutual_auth().await;
    if let Some(shared) = status.as_ref() {
        if let Ok(mut snapshot) = shared.lock() {
            snapshot.phase = "monitoring".to_owned();
        }
    }
    eprintln!(
        "ARES_UDP_SESSION_READY local={} peer={}",
        local_name(config.local_is_a),
        config.peer_id
    );
    let sender = send_loop(
        Arc::clone(&socket),
        Arc::clone(&delivery),
        Arc::clone(&keys),
        Arc::clone(&nonce_sequence),
        Arc::clone(&config),
    );
    let receiver = receive_loop(socket, delivery, keys, nonce_sequence, config);
    tokio::try_join!(sender, receiver)?;
    Ok(())
}

async fn send_loop(
    socket: Arc<UdpSocket>,
    delivery: Arc<Mutex<BidirectionalDelivery>>,
    keys: Arc<DirectionalKeys>,
    nonce_sequence: Arc<Mutex<PersistentNonceSequence>>,
    config: Arc<PeerConfig>,
) -> Result<()> {
    let direction = local_to_peer(config.local_is_a);
    let key = keys.get(direction, MessageKind::Probe);
    let mut sequence = 0_u64;
    let mut ticker = time::interval(config.probe_interval);
    ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        let next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| anyhow!("probe sequence exhausted"))?;
        let frame = encode_frame(MessageKind::Probe, config.session_id, next_sequence, &[])?;
        let nonce = next_nonce(&nonce_sequence)?;
        let datagram = seal_frame(&frame, key, &config.session_id, nonce)?;
        match socket.send_to(&datagram, config.peer_addr).await {
            Ok(sent) if sent == datagram.len() => {}
            Ok(_) => {
                eprintln!(
                    "ARES_PROBE_SEND_FAILED local={} reason=non_atomic_datagram",
                    local_name(config.local_is_a)
                );
                continue;
            }
            Err(error) => {
                eprintln!(
                    "ARES_PROBE_SEND_RETRY local={} error={error}",
                    local_name(config.local_is_a)
                );
                continue;
            }
        }
        sequence = next_sequence;
        let mut state = delivery
            .lock()
            .map_err(|_| anyhow!("delivery mutex poisoned"))?;
        let ledger = state.direction_mut(direction);
        match ledger.record_sent(sequence) {
            Ok(()) => {}
            Err(crate::ReceiptError::PendingLimitReached) => {
                ledger.expire_oldest_unconfirmed();
                ledger.record_sent(sequence)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

async fn receive_loop(
    socket: Arc<UdpSocket>,
    delivery: Arc<Mutex<BidirectionalDelivery>>,
    keys: Arc<DirectionalKeys>,
    nonce_sequence: Arc<Mutex<PersistentNonceSequence>>,
    config: Arc<PeerConfig>,
) -> Result<()> {
    let inbound_direction = peer_to_local(config.local_is_a);
    let outbound_direction = local_to_peer(config.local_is_a);
    let mut expected = delivery
        .lock()
        .map_err(|_| anyhow!("delivery mutex poisoned"))?
        .direction(inbound_direction)
        .last_observed_sequence()
        .saturating_add(1);
    let mut pending = BTreeSet::new();
    // The sender uses one nonce counter across all outbound message kinds,
    // so the receiver must use one replay window across all authenticated
    // incoming kinds as well. Advance it only after AEAD and session binding.
    let mut inbound_replay = ReplayWindow::new();
    let mut report_outbox = ReportOutbox::default();
    let mut report_inbox = ReportInbox::default();
    let mut retry_ticker = time::interval(REPORT_RETRY_TICK);
    retry_ticker.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    let report_channel = ReportChannel {
        socket: socket.as_ref(),
        keys: keys.as_ref(),
        nonce_sequence: &nonce_sequence,
        config: config.as_ref(),
        direction: outbound_direction,
    };
    let deadline = time::sleep(config.observation_timeout);
    tokio::pin!(deadline);
    let mut buffer = [0_u8; MAX_UDP_PACKET];

    loop {
        tokio::select! {
            received = socket.recv_from(&mut buffer) => {
                let (length, remote_addr) = received?;
                if remote_addr != config.peer_addr {
                    continue;
                }
                let kind = match datagram_kind(&buffer[..length]) {
                    Ok(kind) if kind != MessageKind::Data => kind,
                    _ => continue,
                };
                let plaintext = match open_datagram(
                    &buffer[..length],
                    keys.get(inbound_direction, kind),
                    &config.session_id,
                ) {
                    Ok(frame) => frame,
                    Err(_) => continue,
                };
                let frame = decode_frame(&plaintext)?;
                if frame.session_id != config.session_id {
                    continue;
                }
                let nonce_counter = match datagram_nonce_counter(&buffer[..length]) {
                    Ok(counter) => counter,
                    Err(_) => continue,
                };
                if frame.kind == MessageKind::Data
                    || inbound_replay.accept(nonce_counter).is_err()
                {
                    continue;
                }
                match frame.kind {
                    MessageKind::Probe => {
                        if frame.sequence < expected
                            || frame.sequence.saturating_sub(expected) > MAX_REPORT_GAP
                            || pending.len() >= MAX_PENDING_INBOUND
                        {
                            continue;
                        }
                        pending.insert(frame.sequence);
                        while pending.remove(&expected) {
                            apply_observed_received(&delivery, inbound_direction, expected)?;
                            report_channel
                                .queue(&mut report_outbox, expected, REPORT_RECEIVED)
                                .await?;
                            expected = expected.saturating_add(1);
                            deadline.as_mut().reset(time::Instant::now() + config.observation_timeout);
                        }
                    }
                    MessageKind::Acknowledgement => {
                        if frame.payload.len() != 1 {
                            continue;
                        }
                        let status = frame.payload[0];
                        match status {
                            REPORT_ACKNOWLEDGED => {
                                report_outbox.acknowledge(frame.sequence);
                            }
                            REPORT_RECEIVED | REPORT_MISSING => {
                                if let Some(previous) = report_inbox.status(frame.sequence) {
                                    if previous == status {
                                        report_channel
                                            .send(frame.sequence, REPORT_ACKNOWLEDGED)
                                            .await
                                            .unwrap_or_else(|error| {
                                                eprintln!(
                                                    "ARES_REPORT_ACK_SEND_RETRY local={} error={error}",
                                                    local_name(config.local_is_a)
                                                );
                                            });
                                    }
                                    continue;
                                }

                                let result = {
                                    let mut state = delivery
                                        .lock()
                                        .map_err(|_| anyhow!("delivery mutex poisoned"))?;
                                    match status {
                                        REPORT_RECEIVED => state
                                            .direction_mut(outbound_direction)
                                            .record_remote_received(frame.sequence),
                                        REPORT_MISSING => state
                                            .direction_mut(outbound_direction)
                                            .record_remote_missing(frame.sequence),
                                        _ => unreachable!(),
                                    }
                                };
                                match result {
                                    Ok(()) => {
                                        report_inbox.remember(frame.sequence, status);
                                        report_channel
                                            .send(frame.sequence, REPORT_ACKNOWLEDGED)
                                            .await
                                            .unwrap_or_else(|error| {
                                                eprintln!(
                                                    "ARES_REPORT_ACK_SEND_RETRY local={} error={error}",
                                                    local_name(config.local_is_a)
                                                );
                                            });
                                    }
                                    Err(crate::ReceiptError::UnknownOrAlreadyReported(_))
                                    | Err(crate::ReceiptError::ReportSequenceNotIncreasing { .. }) => {}
                                    Err(error) => return Err(error.into()),
                                }
                            }
                            _ => continue,
                        }
                    }
                    MessageKind::Data => continue,
                }
            }
            _ = &mut deadline => {
                apply_observed_missing(&delivery, inbound_direction, expected)?;
                report_channel
                    .queue(&mut report_outbox, expected, REPORT_MISSING)
                    .await?;
                expected = expected.saturating_add(1);
                while pending.remove(&expected) {
                    apply_observed_received(&delivery, inbound_direction, expected)?;
                    report_channel
                        .queue(&mut report_outbox, expected, REPORT_RECEIVED)
                        .await?;
                    expected = expected.saturating_add(1);
                }
                deadline.as_mut().reset(time::Instant::now() + config.observation_timeout);
            }
            _ = retry_ticker.tick() => {
                let (retry, expired) = report_outbox.due(time::Instant::now());
                if expired > 0 {
                    eprintln!("ARES_REPORT_RETRY_EXHAUSTED local={} count={expired}", local_name(config.local_is_a));
                }
                for (sequence, status) in retry {
                    report_channel
                        .send(sequence, status)
                        .await
                        .unwrap_or_else(|error| {
                            eprintln!(
                                "ARES_REPORT_RETRY_SEND_FAILED local={} sequence={sequence} error={error}",
                                local_name(config.local_is_a)
                            );
                        });
                }
            }
        }
    }
}

struct ReportChannel<'a> {
    socket: &'a UdpSocket,
    keys: &'a DirectionalKeys,
    nonce_sequence: &'a Arc<Mutex<PersistentNonceSequence>>,
    config: &'a PeerConfig,
    direction: Direction,
}

impl ReportChannel<'_> {
    async fn queue(&self, outbox: &mut ReportOutbox, sequence: u64, status: u8) -> Result<()> {
        if outbox.is_full() {
            eprintln!(
                "ARES_REPORT_OUTBOX_FULL local={} sequence={sequence}; dropping report without inferring remote loss",
                local_name(self.config.local_is_a)
            );
            return Ok(());
        }
        outbox.insert(sequence, status, time::Instant::now())?;
        if let Err(error) = self.send(sequence, status).await {
            eprintln!(
                "ARES_REPORT_SEND_RETRY local={} sequence={sequence} error={error}",
                local_name(self.config.local_is_a)
            );
        }
        Ok(())
    }

    async fn send(&self, sequence: u64, status: u8) -> Result<()> {
        let frame = encode_frame(
            MessageKind::Acknowledgement,
            self.config.session_id,
            sequence,
            &[status],
        )?;
        let nonce = next_nonce(self.nonce_sequence)?;
        let datagram = seal_frame(
            &frame,
            self.keys.get(self.direction, MessageKind::Acknowledgement),
            &self.config.session_id,
            nonce,
        )?;
        let sent = self
            .socket
            .send_to(&datagram, self.config.peer_addr)
            .await?;
        if sent != datagram.len() {
            bail!("UDP receipt datagram was not sent atomically");
        }
        Ok(())
    }
}

fn next_nonce(sequence: &Arc<Mutex<PersistentNonceSequence>>) -> Result<[u8; 12]> {
    sequence
        .lock()
        .map_err(|_| anyhow!("nonce sequence mutex poisoned"))?
        .next_nonce()
        .context("persist next AEAD nonce")
}

#[derive(Debug, Clone, Copy)]
struct PendingReport {
    status: u8,
    transmissions: u8,
    retry_at: time::Instant,
}

#[derive(Debug, Default)]
struct ReportOutbox {
    pending: BTreeMap<u64, PendingReport>,
    /// Retained after ACK so a later peer gap request can be serviced even
    /// though no retry is currently pending.
    history: ReportHistory,
}

impl ReportOutbox {
    fn insert(&mut self, sequence: u64, status: u8, now: time::Instant) -> Result<()> {
        if self.pending.contains_key(&sequence) {
            bail!("duplicate local report sequence {sequence}");
        }
        if self.pending.len() >= MAX_PENDING_REPORTS {
            bail!("pending report outbox reached its configured bound");
        }
        self.history
            .remember(sequence, status)
            .map_err(|error| anyhow!("invalid retained report history: {error:?}"))?;
        self.pending.insert(
            sequence,
            PendingReport {
                status,
                transmissions: 1,
                retry_at: now + REPORT_RETRY_BASE,
            },
        );
        Ok(())
    }

    fn is_full(&self) -> bool {
        self.pending.len() >= MAX_PENDING_REPORTS
    }

    #[cfg(test)]
    fn replay_range(&self, from: u64, through: u64) -> crate::ResyncPlan {
        self.history.replay_range(from, through)
    }

    fn acknowledge(&mut self, sequence: u64) -> bool {
        self.pending.remove(&sequence).is_some()
    }

    fn due(&mut self, now: time::Instant) -> (Vec<(u64, u8)>, usize) {
        let due: Vec<u64> = self
            .pending
            .iter()
            .filter_map(|(sequence, report)| (report.retry_at <= now).then_some(*sequence))
            .collect();
        let mut retransmit = Vec::new();
        let mut expired = 0;
        for sequence in due {
            let Some(report) = self.pending.get_mut(&sequence) else {
                continue;
            };
            if report.transmissions >= REPORT_MAX_TRANSMISSIONS {
                self.pending.remove(&sequence);
                expired += 1;
                continue;
            }
            report.transmissions += 1;
            let multiplier = 1_u32 << u32::from(report.transmissions.saturating_sub(1).min(3));
            let delay = REPORT_RETRY_BASE
                .saturating_mul(multiplier)
                .min(REPORT_RETRY_MAX);
            report.retry_at = now + delay;
            retransmit.push((sequence, report.status));
        }
        (retransmit, expired)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.pending.len()
    }
}

#[derive(Debug, Default)]
struct ReportInbox {
    statuses: BTreeMap<u64, u8>,
    arrival_order: VecDeque<u64>,
}

impl ReportInbox {
    fn status(&self, sequence: u64) -> Option<u8> {
        self.statuses.get(&sequence).copied()
    }

    fn remember(&mut self, sequence: u64, status: u8) {
        if self.statuses.contains_key(&sequence) {
            return;
        }
        self.statuses.insert(sequence, status);
        self.arrival_order.push_back(sequence);
        while self.arrival_order.len() > MAX_SEEN_REPORTS {
            if let Some(expired) = self.arrival_order.pop_front() {
                self.statuses.remove(&expired);
            }
        }
    }
}

fn seal_frame(
    frame: &[u8],
    key: &[u8; 32],
    session_id: &[u8; 16],
    nonce: [u8; 12],
) -> Result<Vec<u8>> {
    let decoded = decode_frame(frame)?;
    let mut header = [0_u8; DATAGRAM_HEADER_LEN];
    header[0] = decoded.kind as u8;
    header[1..].copy_from_slice(&nonce);
    let mut aad = [0_u8; 16 + DATAGRAM_HEADER_LEN];
    aad[..16].copy_from_slice(session_id);
    aad[16..].copy_from_slice(&header);
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("invalid ChaCha20-Poly1305 key"))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: frame,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("UDP frame encryption failed"))?;
    let mut datagram = Vec::with_capacity(DATAGRAM_HEADER_LEN + ciphertext.len());
    datagram.extend_from_slice(&header);
    datagram.extend_from_slice(&ciphertext);
    Ok(datagram)
}

fn open_datagram(datagram: &[u8], key: &[u8; 32], session_id: &[u8; 16]) -> Result<Vec<u8>> {
    if datagram.len() < DATAGRAM_HEADER_LEN + AEAD_TAG_LEN {
        bail!("truncated encrypted UDP datagram");
    }
    let kind = MessageKind::try_from(datagram[0])?;
    let nonce: [u8; 12] = datagram[1..DATAGRAM_HEADER_LEN]
        .try_into()
        .map_err(|_| anyhow!("invalid UDP nonce header"))?;
    let mut aad = [0_u8; 16 + DATAGRAM_HEADER_LEN];
    aad[..16].copy_from_slice(session_id);
    aad[16..].copy_from_slice(&datagram[..DATAGRAM_HEADER_LEN]);
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| anyhow!("invalid ChaCha20-Poly1305 key"))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &datagram[DATAGRAM_HEADER_LEN..],
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("UDP datagram authentication failed"))?;
    let frame = decode_frame(&plaintext)?;
    if frame.kind != kind {
        bail!("encrypted datagram kind does not match authenticated frame");
    }
    Ok(plaintext)
}

fn datagram_nonce_counter(datagram: &[u8]) -> Result<u64> {
    if datagram.len() < DATAGRAM_HEADER_LEN {
        bail!("truncated UDP nonce header");
    }
    let nonce = &datagram[1..DATAGRAM_HEADER_LEN];
    if nonce[..4] != [0_u8; 4] {
        bail!("unsupported non-zero UDP nonce prefix");
    }
    Ok(u64::from_be_bytes(
        nonce[4..]
            .try_into()
            .map_err(|_| anyhow!("invalid UDP nonce counter"))?,
    ))
}

fn datagram_kind(datagram: &[u8]) -> Result<MessageKind> {
    let kind = *datagram
        .first()
        .ok_or_else(|| anyhow!("empty UDP datagram"))?;
    Ok(MessageKind::try_from(kind)?)
}

fn apply_observed_received(
    delivery: &Arc<Mutex<BidirectionalDelivery>>,
    direction: Direction,
    sequence: u64,
) -> Result<()> {
    let mut state = delivery
        .lock()
        .map_err(|_| anyhow!("delivery mutex poisoned"))?;
    match state
        .direction_mut(direction)
        .record_observed_received(sequence)
    {
        Ok(()) => Ok(()),
        Err(crate::ReceiptError::ReportSequenceNotIncreasing { .. }) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn apply_observed_missing(
    delivery: &Arc<Mutex<BidirectionalDelivery>>,
    direction: Direction,
    sequence: u64,
) -> Result<()> {
    let mut state = delivery
        .lock()
        .map_err(|_| anyhow!("delivery mutex poisoned"))?;
    match state
        .direction_mut(direction)
        .record_observed_missing(sequence)
    {
        Ok(()) => Ok(()),
        Err(crate::ReceiptError::ReportSequenceNotIncreasing { .. }) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn verify_peer_pin(certificates: Option<&[CertificateDer<'_>]>, expected: &[u8; 32]) -> Result<()> {
    let leaf = certificates
        .and_then(|certificates| certificates.first())
        .ok_or_else(|| anyhow!("peer did not present a certificate"))?;
    let actual: [u8; 32] = Sha256::digest(leaf.as_ref()).into();
    if actual != *expected {
        bail!("peer certificate SHA-256 pin mismatch");
    }
    Ok(())
}

fn local_to_peer(local_is_a: bool) -> Direction {
    if local_is_a {
        Direction::AToB
    } else {
        Direction::BToA
    }
}

fn peer_to_local(local_is_a: bool) -> Direction {
    if local_is_a {
        Direction::BToA
    } else {
        Direction::AToB
    }
}

fn local_name(local_is_a: bool) -> &'static str {
    if local_is_a {
        "a"
    } else {
        "b"
    }
}

/// Snapshot for a supervisor, CLI, or metrics exporter.
pub fn session_snapshot(
    delivery: &BidirectionalDelivery,
) -> (SessionState, DirectionState, DirectionState) {
    (
        delivery.state(),
        delivery.direction(Direction::AToB).state(),
        delivery.direction(Direction::BToA).state(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_probe_round_trips_with_session_binding() {
        let key = [0x5a; 32];
        let session_id = [0x11; 16];
        let frame = encode_frame(MessageKind::Probe, session_id, 42, &[]).unwrap();
        let datagram = seal_frame(&frame, &key, &session_id, test_nonce(42)).unwrap();
        let kind = datagram_kind(&datagram).unwrap();
        assert_eq!(kind, MessageKind::Probe);
        let plaintext = open_datagram(&datagram, &key, &session_id).unwrap();
        let decoded = decode_frame(&plaintext).unwrap();
        assert_eq!(decoded.kind, MessageKind::Probe);
        assert_eq!(decoded.sequence, 42);
        assert_eq!(decoded.session_id, session_id);
    }

    #[test]
    fn encrypted_datagram_rejects_ciphertext_tampering_and_wrong_session() {
        let key = [0x33; 32];
        let session_id = [0x22; 16];
        let frame = encode_frame(
            MessageKind::Acknowledgement,
            session_id,
            7,
            &[REPORT_MISSING],
        )
        .unwrap();
        let mut datagram = seal_frame(&frame, &key, &session_id, test_nonce(7)).unwrap();
        let last = datagram.len() - 1;
        datagram[last] ^= 0x80;
        assert!(open_datagram(&datagram, &key, &session_id).is_err());

        let clean = seal_frame(&frame, &key, &session_id, test_nonce(7)).unwrap();
        assert!(open_datagram(&clean, &key, &[0x44; 16]).is_err());

        let mut nonce_header_tampered = clean.clone();
        nonce_header_tampered[1] ^= 0x01;
        assert!(open_datagram(&nonce_header_tampered, &key, &session_id).is_err());
        assert!(datagram_nonce_counter(&clean).is_ok());
        nonce_header_tampered[1] = 0x01;
        assert!(datagram_nonce_counter(&nonce_header_tampered).is_err());
    }

    fn test_nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0_u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }

    #[test]
    fn report_outbox_retries_with_a_bounded_schedule_and_stops_on_ack() {
        let now = time::Instant::now();
        let mut outbox = ReportOutbox::default();
        outbox.insert(7, REPORT_MISSING, now).unwrap();
        assert_eq!(outbox.len(), 1);
        assert!(outbox.due(now + Duration::from_millis(99)).0.is_empty());

        let (retry, expired) = outbox.due(now + REPORT_RETRY_BASE);
        assert_eq!(retry, vec![(7, REPORT_MISSING)]);
        assert_eq!(expired, 0);
        assert!(outbox.acknowledge(7));
        assert!(!outbox.acknowledge(7));
        let (retry, expired) = outbox.due(now + Duration::from_secs(10));
        assert!(retry.is_empty());
        assert_eq!(expired, 0);
        assert_eq!(outbox.len(), 0);
    }

    #[test]
    fn acknowledged_report_remains_available_for_bounded_resynchronization() {
        let now = time::Instant::now();
        let mut outbox = ReportOutbox::default();
        outbox.insert(1, REPORT_RECEIVED, now).unwrap();
        outbox.insert(2, REPORT_MISSING, now).unwrap();
        outbox.insert(3, REPORT_RECEIVED, now).unwrap();

        assert!(outbox.acknowledge(1));
        assert!(outbox.acknowledge(2));
        assert!(outbox.acknowledge(3));
        assert!(outbox.pending.is_empty());
        assert_eq!(
            outbox.replay_range(1, 3),
            crate::ResyncPlan::Replay(vec![
                crate::ReportRecord {
                    sequence: 1,
                    outcome: REPORT_RECEIVED
                },
                crate::ReportRecord {
                    sequence: 2,
                    outcome: REPORT_MISSING
                },
                crate::ReportRecord {
                    sequence: 3,
                    outcome: REPORT_RECEIVED
                },
            ])
        );
    }

    #[test]
    fn report_outbox_reports_when_gap_is_older_than_retention() {
        let mut outbox = ReportOutbox::default();
        for sequence in 1..=(crate::MAX_REPORT_HISTORY as u64 + 1) {
            outbox
                .insert(sequence, REPORT_RECEIVED, time::Instant::now())
                .unwrap();
            assert!(outbox.acknowledge(sequence));
        }
        assert!(matches!(
            outbox.replay_range(1, 2),
            crate::ResyncPlan::RestartSession { .. }
        ));
    }

    #[test]
    fn report_outbox_enforces_its_hard_capacity() {
        let now = time::Instant::now();
        let mut outbox = ReportOutbox::default();
        for sequence in 1..=MAX_PENDING_REPORTS as u64 {
            outbox.insert(sequence, REPORT_RECEIVED, now).unwrap();
        }
        assert!(outbox.is_full());
        assert_eq!(outbox.len(), MAX_PENDING_REPORTS);
        assert!(outbox
            .insert(MAX_PENDING_REPORTS as u64 + 1, REPORT_MISSING, now,)
            .is_err());
        assert_eq!(outbox.len(), MAX_PENDING_REPORTS);
    }

    #[test]
    fn report_outbox_exhausts_retries_and_removes_bounded_state() {
        let now = time::Instant::now();
        let mut outbox = ReportOutbox::default();
        outbox.insert(11, REPORT_RECEIVED, now).unwrap();

        let mut current = now;
        for _ in 0..(REPORT_MAX_TRANSMISSIONS - 1) {
            current += REPORT_RETRY_MAX;
            let (retry, expired) = outbox.due(current);
            assert_eq!(retry, vec![(11, REPORT_RECEIVED)]);
            assert_eq!(expired, 0);
        }
        current += REPORT_RETRY_MAX;
        let (retry, expired) = outbox.due(current);
        assert!(retry.is_empty());
        assert_eq!(expired, 1);
        assert_eq!(outbox.len(), 0);
    }

    #[test]
    fn exact_datagram_replay_is_rejected_after_authentication() {
        let key = [0x61; 32];
        let session_id = [0x19; 16];
        let frame = encode_frame(MessageKind::Probe, session_id, 1, &[]).unwrap();
        let datagram = seal_frame(&frame, &key, &session_id, test_nonce(100)).unwrap();

        // Authentication is checked before replay state is advanced.
        let plaintext = open_datagram(&datagram, &key, &session_id).unwrap();
        assert!(decode_frame(&plaintext).is_ok());
        let nonce = datagram_nonce_counter(&datagram).unwrap();
        let mut replay = ReplayWindow::new();
        assert!(replay.accept(nonce).is_ok());
        assert!(replay.accept(nonce).is_err());

        // An unauthenticated, tampered datagram does not consume its nonce.
        let mut tampered = datagram.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(open_datagram(&tampered, &key, &session_id).is_err());
        assert_eq!(replay.highest_seen(), Some(100));
    }

    #[test]
    fn one_replay_window_handles_interleaved_probe_and_report_nonces() {
        let mut replay = ReplayWindow::new();

        // The nonce counter is shared by Probe and Acknowledgement frames.
        assert!(replay.accept(100).is_ok()); // Probe
        assert!(replay.accept(102).is_ok()); // Acknowledgement
        assert!(replay.accept(101).is_ok()); // reordered Probe
        assert!(replay.accept(102).is_err()); // replayed Acknowledgement
    }

    #[test]
    fn duplicate_authenticated_report_is_idempotent_and_can_be_acknowledged_again() {
        let mut ledger = BidirectionalDelivery::new(ReceiptPolicy::default()).unwrap();
        ledger
            .direction_mut(Direction::AToB)
            .record_sent(1)
            .unwrap();
        let mut inbox = ReportInbox::default();

        assert_eq!(inbox.status(1), None);
        ledger
            .direction_mut(Direction::AToB)
            .record_remote_received(1)
            .unwrap();
        inbox.remember(1, REPORT_RECEIVED);

        // An identical replay is recognized from the bounded inbox history;
        // the runtime re-sends ACK-of-ACK without applying it a second time.
        assert_eq!(inbox.status(1), Some(REPORT_RECEIVED));
        assert_eq!(ledger.direction(Direction::AToB).confirmed_received(), 1);
        assert_eq!(ledger.direction(Direction::AToB).pending_count(), 0);
    }

    #[test]
    fn peer_pin_accepts_exact_certificate_and_rejects_wrong_or_missing_pin() {
        let certificate = CertificateDer::from(vec![1_u8, 2, 3, 4]);
        let expected: [u8; 32] = Sha256::digest(certificate.as_ref()).into();
        assert!(verify_peer_pin(Some(std::slice::from_ref(&certificate)), &expected).is_ok());
        assert!(verify_peer_pin(Some(std::slice::from_ref(&certificate)), &[0_u8; 32]).is_err());
        assert!(verify_peer_pin(Some(&[]), &expected).is_err());
    }

    #[test]
    fn session_keys_are_separated_by_direction_and_message_kind() {
        let keys = DirectionalKeys::new(&[0x77; 32], &[0x88; 16]).unwrap();
        assert_ne!(
            keys.get(Direction::AToB, MessageKind::Probe),
            keys.get(Direction::AToB, MessageKind::Acknowledgement)
        );
        assert_ne!(
            keys.get(Direction::AToB, MessageKind::Probe),
            keys.get(Direction::BToA, MessageKind::Probe)
        );
    }
    #[test]
    fn stale_healthy_evidence_requires_two_new_confirmations_to_recover() {
        let now = time::Instant::now();
        let stale_after = Duration::from_secs(3);
        let mut freshness = DirectionEvidenceFreshness::default();

        assert_eq!(
            freshness.evaluate(DirectionState::Healthy, 4, 0, now, stale_after, 2),
            (DirectionState::Healthy, true)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                4,
                0,
                now + stale_after + Duration::from_millis(1),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, false)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                5,
                0,
                now + stale_after + Duration::from_millis(200),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, false)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                6,
                0,
                now + stale_after + Duration::from_millis(400),
                stale_after,
                2,
            ),
            (DirectionState::Healthy, true)
        );
    }

    #[test]
    fn stale_failure_evidence_downgrades_and_fresh_missing_reports_restore_failure() {
        let now = time::Instant::now();
        let stale_after = Duration::from_secs(3);
        let mut freshness = DirectionEvidenceFreshness::default();

        assert_eq!(
            freshness.evaluate(DirectionState::Failed, 0, 3, now, stale_after, 2),
            (DirectionState::Failed, true)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Failed,
                0,
                3,
                now + stale_after + Duration::from_millis(1),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, false)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Failed,
                0,
                4,
                now + stale_after + Duration::from_millis(200),
                stale_after,
                2,
            ),
            (DirectionState::Failed, true)
        );
    }

    #[test]
    fn stale_path_is_not_called_one_way_when_the_reverse_path_is_unknown() {
        let now = time::Instant::now();
        let stale_after = Duration::from_secs(3);
        let mut a_to_b = DirectionEvidenceFreshness::default();
        let mut b_to_a = DirectionEvidenceFreshness::default();

        assert_eq!(
            a_to_b
                .evaluate(DirectionState::Healthy, 10, 0, now, stale_after, 2)
                .0,
            DirectionState::Healthy
        );
        assert_eq!(
            b_to_a
                .evaluate(DirectionState::Healthy, 10, 0, now, stale_after, 2)
                .0,
            DirectionState::Healthy
        );

        let later = now + stale_after + Duration::from_millis(1);
        let a_to_b_state = a_to_b
            .evaluate(DirectionState::Healthy, 10, 0, later, stale_after, 2)
            .0;
        let b_to_a_state = b_to_a
            .evaluate(DirectionState::Failed, 0, 2, later, stale_after, 2)
            .0;
        let session = SessionHealth {
            a_to_b: DirectionHealth {
                state: a_to_b_state,
                ..DirectionHealth::default()
            },
            b_to_a: DirectionHealth {
                state: b_to_a_state,
                ..DirectionHealth::default()
            },
        }
        .state();
        assert_eq!(session, SessionState::Degraded);
    }
    #[tokio::test]
    async fn authenticated_control_channel_detects_peer_close() {
        let (peer, mut local) = tokio::io::duplex(64);
        drop(peer);

        let error = await_authenticated_control_channel(&mut local, "b")
            .await
            .expect_err("closed authenticated channel must terminate the session");
        assert!(error.to_string().contains("closed by peer b"));
    }

    #[tokio::test]
    async fn authenticated_control_channel_rejects_unexpected_payload() {
        let (mut peer, mut local) = tokio::io::duplex(64);
        tokio::io::AsyncWriteExt::write_all(&mut peer, b"x")
            .await
            .unwrap();

        let error = await_authenticated_control_channel(&mut local, "a")
            .await
            .expect_err("control channel must not carry application payload");
        assert!(error.to_string().contains("unexpected application data"));
    }

    #[tokio::test]
    async fn auth_gate_waits_for_both_directions_without_losing_wakeups() {
        let gate = Arc::new(AuthGate::default());
        let waiter_gate = Arc::clone(&gate);
        let waiter = tokio::spawn(async move {
            waiter_gate.wait_for_mutual_auth().await;
        });

        tokio::task::yield_now().await;
        gate.mark(AUTH_INBOUND);
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        gate.mark(AUTH_OUTBOUND);
        time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("mutual-auth gate waiter was not notified")
            .expect("mutual-auth gate task panicked");
    }

    #[test]
    fn fresh_negative_report_does_not_bypass_stale_recovery_hysteresis() {
        let now = time::Instant::now();
        let stale_after = Duration::from_secs(3);
        let mut freshness = DirectionEvidenceFreshness::default();

        freshness.evaluate(DirectionState::Healthy, 4, 0, now, stale_after, 2);
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                4,
                0,
                now + stale_after + Duration::from_millis(1),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, false)
        );

        assert_eq!(
            freshness.evaluate(
                DirectionState::Degraded,
                4,
                1,
                now + stale_after + Duration::from_millis(100),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, true)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                5,
                1,
                now + stale_after + Duration::from_millis(200),
                stale_after,
                2,
            ),
            (DirectionState::Degraded, false)
        );
        assert_eq!(
            freshness.evaluate(
                DirectionState::Healthy,
                6,
                1,
                now + stale_after + Duration::from_millis(300),
                stale_after,
                2,
            ),
            (DirectionState::Healthy, true)
        );
    }
}
