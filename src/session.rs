use crate::{Direction, DirectionHealth, DirectionState};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};

/// Derived session health. It never replaces the per-direction records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Unknown,
    Starting,
    BidirectionalHealthy,
    Degraded,
    OneWay,
    Unavailable,
    Closed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionHealth {
    pub a_to_b: DirectionHealth,
    pub b_to_a: DirectionHealth,
}

impl SessionHealth {
    pub fn direction(&self, direction: Direction) -> &DirectionHealth {
        match direction {
            Direction::AToB => &self.a_to_b,
            Direction::BToA => &self.b_to_a,
        }
    }

    pub fn direction_mut(&mut self, direction: Direction) -> &mut DirectionHealth {
        match direction {
            Direction::AToB => &mut self.a_to_b,
            Direction::BToA => &mut self.b_to_a,
        }
    }

    /// Derive aggregate health without assuming direction independence.
    ///
    /// One healthy direction is not enough for a healthy session. A confirmed
    /// failed/closed opposite direction is reported as OneWay; incomplete or
    /// recovering evidence remains Degraded rather than being called healthy.
    pub fn state(&self) -> SessionState {
        use DirectionState as D;
        use SessionState as S;

        let a = self.a_to_b.state;
        let b = self.b_to_a.state;

        if a == D::Closed && b == D::Closed {
            return S::Closed;
        }
        if a == D::Unknown && b == D::Unknown {
            return S::Unknown;
        }
        if a == D::Healthy && b == D::Healthy {
            return S::BidirectionalHealthy;
        }
        if (a == D::Healthy && matches!(b, D::Failed | D::Closed))
            || (b == D::Healthy && matches!(a, D::Failed | D::Closed))
        {
            return S::OneWay;
        }
        if matches!(a, D::Failed | D::Closed) && matches!(b, D::Failed | D::Closed) {
            return S::Unavailable;
        }
        if matches!(a, D::Failed | D::Closed) || matches!(b, D::Failed | D::Closed) {
            return S::Degraded;
        }
        if a == D::Healthy || b == D::Healthy {
            return S::Degraded;
        }
        if a == D::Starting || b == D::Starting {
            return S::Starting;
        }
        S::Degraded
    }
}

/// Current wire-negotiation bounds. These are protocol constants, not the
/// transport MTU; the selected datagram ceiling is further capped locally.
pub const SESSION_PROTOCOL_MIN: u8 = 1;
pub const SESSION_PROTOCOL_MAX: u8 = 1;
pub const SESSION_HELLO_LEN: usize = 50;
pub const MAX_NEGOTIATED_DATAGRAM: u16 = 1200;
pub const MAX_OFFERED_DATAGRAM: u16 = 65_507;
pub const MIN_NEGOTIATED_DATAGRAM: u16 = 256;

/// Capability bits are part of the authenticated negotiation transcript.
pub const CAP_DIRECTIONAL_PROBES: u64 = 1 << 0;
pub const CAP_REPORT_RESYNC: u64 = 1 << 1;
pub const CAP_RELIABLE_STREAMS: u64 = 1 << 2;
pub const CAP_UNRELIABLE_DATAGRAMS: u64 = 1 << 3;
pub const CAP_AUDIO_VIDEO: u64 = 1 << 4;
pub const KNOWN_CAPABILITIES: u64 = CAP_DIRECTIONAL_PROBES
    | CAP_REPORT_RESYNC
    | CAP_RELIABLE_STREAMS
    | CAP_UNRELIABLE_DATAGRAMS
    | CAP_AUDIO_VIDEO;
pub const REQUIRED_CAPABILITIES: u64 = CAP_DIRECTIONAL_PROBES | CAP_REPORT_RESYNC;

const SESSION_HELLO_MAGIC: [u8; 4] = *b"ARSH";
const SESSION_TRANSCRIPT_DOMAIN: &[u8] = b"ARES/session-transcript/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PeerRole {
    A = 1,
    B = 2,
}

impl TryFrom<u8> for PeerRole {
    type Error = NegotiationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::A),
            2 => Ok(Self::B),
            other => Err(NegotiationError::InvalidRole(other)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolRange {
    pub minimum: u8,
    pub maximum: u8,
}

impl ProtocolRange {
    pub fn new(minimum: u8, maximum: u8) -> Result<Self, NegotiationError> {
        if minimum == 0 || minimum > maximum {
            return Err(NegotiationError::InvalidVersionRange { minimum, maximum });
        }
        Ok(Self { minimum, maximum })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHello {
    pub role: PeerRole,
    pub versions: ProtocolRange,
    pub capabilities: u64,
    pub maximum_datagram: u16,
    /// Must come from an operating-system cryptographic random source.
    /// Never use a timestamp, process ID, session counter, or ordinary PRNG.
    pub nonce: [u8; 32],
}

impl SessionHello {
    pub fn new(
        role: PeerRole,
        versions: ProtocolRange,
        capabilities: u64,
        maximum_datagram: u16,
        nonce: [u8; 32],
    ) -> Result<Self, NegotiationError> {
        if !(MIN_NEGOTIATED_DATAGRAM..=MAX_OFFERED_DATAGRAM).contains(&maximum_datagram) {
            return Err(NegotiationError::InvalidDatagramLimit(maximum_datagram));
        }
        if nonce.iter().all(|byte| *byte == 0) {
            return Err(NegotiationError::ZeroNonce);
        }
        Ok(Self {
            role,
            versions,
            capabilities,
            maximum_datagram,
            nonce,
        })
    }

    /// Encode a fixed-size hello. The TLS channel authenticates these bytes;
    /// this codec alone is not an authentication mechanism.
    pub fn encode(&self) -> [u8; SESSION_HELLO_LEN] {
        let mut bytes = [0_u8; SESSION_HELLO_LEN];
        bytes[..4].copy_from_slice(&SESSION_HELLO_MAGIC);
        bytes[4] = self.role as u8;
        bytes[5] = self.versions.minimum;
        bytes[6] = self.versions.maximum;
        bytes[7] = 0;
        bytes[8..16].copy_from_slice(&self.capabilities.to_be_bytes());
        bytes[16..18].copy_from_slice(&self.maximum_datagram.to_be_bytes());
        bytes[18..50].copy_from_slice(&self.nonce);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, NegotiationError> {
        if bytes.len() != SESSION_HELLO_LEN {
            return Err(NegotiationError::InvalidHelloLength {
                actual: bytes.len(),
                expected: SESSION_HELLO_LEN,
            });
        }
        if bytes[..4] != SESSION_HELLO_MAGIC {
            return Err(NegotiationError::InvalidHelloMagic);
        }
        if bytes[7] != 0 {
            return Err(NegotiationError::ReservedBitsSet(bytes[7]));
        }
        let role = PeerRole::try_from(bytes[4])?;
        let versions = ProtocolRange::new(bytes[5], bytes[6])?;
        let capabilities = u64::from_be_bytes(
            bytes[8..16]
                .try_into()
                .map_err(|_| NegotiationError::InvalidHelloMagic)?,
        );
        let maximum_datagram = u16::from_be_bytes(
            bytes[16..18]
                .try_into()
                .map_err(|_| NegotiationError::InvalidHelloMagic)?,
        );
        let nonce: [u8; 32] = bytes[18..50]
            .try_into()
            .map_err(|_| NegotiationError::InvalidHelloMagic)?;
        Self::new(role, versions, capabilities, maximum_datagram, nonce)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NegotiatedSession {
    pub protocol_version: u8,
    pub capabilities: u64,
    pub maximum_datagram: u16,
    /// Public epoch identifier derived from both random nonces and the
    /// canonical A-then-B hello transcript. Secret keys must come from the
    /// authenticated transport exporter, not from this identifier.
    pub session_id: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiationError {
    InvalidRole(u8),
    SamePeerRole,
    InvalidVersionRange { minimum: u8, maximum: u8 },
    NoCommonProtocolVersion,
    MissingRequiredCapabilities { missing: u64 },
    InvalidDatagramLimit(u16),
    ZeroNonce,
    InvalidHelloLength { actual: usize, expected: usize },
    InvalidHelloMagic,
    ReservedBitsSet(u8),
}

impl core::fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidRole(role) => write!(f, "invalid peer role {role}"),
            Self::SamePeerRole => write!(f, "session negotiation requires one A and one B peer"),
            Self::InvalidVersionRange { minimum, maximum } => {
                write!(f, "invalid protocol version range {minimum}..={maximum}")
            }
            Self::NoCommonProtocolVersion => write!(f, "peers have no common protocol version"),
            Self::MissingRequiredCapabilities { missing } => {
                write!(f, "required capabilities missing: {missing:#x}")
            }
            Self::InvalidDatagramLimit(limit) => {
                write!(f, "invalid maximum datagram size {limit}")
            }
            Self::ZeroNonce => write!(f, "session hello nonce must not be all zero"),
            Self::InvalidHelloLength { actual, expected } => {
                write!(
                    f,
                    "invalid session hello length {actual}, expected {expected}"
                )
            }
            Self::InvalidHelloMagic => write!(f, "invalid session hello magic or field encoding"),
            Self::ReservedBitsSet(value) => {
                write!(f, "reserved session hello bits set: {value:#x}")
            }
        }
    }
}

impl std::error::Error for NegotiationError {}

/// Negotiate one version and the intersection of supported capabilities.
/// The canonical transcript is always ordered A then B, independent of which
/// endpoint runs this function. Callers must authenticate the hello exchange
/// over the pinned TLS channel before trusting its result.
pub fn negotiate_session(
    local: &SessionHello,
    remote: &SessionHello,
) -> Result<NegotiatedSession, NegotiationError> {
    if local.role == remote.role {
        return Err(NegotiationError::SamePeerRole);
    }
    let (a, b) = if local.role == PeerRole::A {
        (local, remote)
    } else {
        (remote, local)
    };

    let minimum = a.versions.minimum.max(b.versions.minimum);
    let maximum = a.versions.maximum.min(b.versions.maximum);
    if minimum > maximum {
        return Err(NegotiationError::NoCommonProtocolVersion);
    }

    let capabilities = a.capabilities & b.capabilities & KNOWN_CAPABILITIES;
    let missing = REQUIRED_CAPABILITIES & !capabilities;
    if missing != 0 {
        return Err(NegotiationError::MissingRequiredCapabilities { missing });
    }

    let maximum_datagram = a
        .maximum_datagram
        .min(b.maximum_datagram)
        .min(MAX_NEGOTIATED_DATAGRAM);
    if maximum_datagram < MIN_NEGOTIATED_DATAGRAM {
        return Err(NegotiationError::InvalidDatagramLimit(maximum_datagram));
    }

    let mut hasher = Sha256::new();
    hasher.update(SESSION_TRANSCRIPT_DOMAIN);
    hasher.update(a.encode());
    hasher.update(b.encode());
    let digest = hasher.finalize();
    let mut session_id = [0_u8; 16];
    session_id.copy_from_slice(&digest[..16]);

    Ok(NegotiatedSession {
        protocol_version: maximum,
        capabilities,
        maximum_datagram,
        session_id,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportRecord {
    pub sequence: u64,
    /// 0 = receiver confirmed receipt; 1 = receiver confirmed missing.
    pub outcome: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResyncPlan {
    Replay(Vec<ReportRecord>),
    RestartSession {
        requested_from: u64,
        requested_through: u64,
        oldest_retained: Option<u64>,
        newest_retained: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportHistoryError {
    ZeroCapacity,
    CapacityTooLarge { requested: usize, maximum: usize },
    InvalidOutcome(u8),
    ConflictingDuplicate(u64),
    SequenceNotIncreasing { previous: u64, next: u64 },
}

/// Bounded replay history for reports already sent or acknowledged. It is
/// separate from the retry outbox: ACK-of-ACK may retire retry state while a
/// recent report remains available for gap repair.
#[derive(Debug, Clone)]
pub struct ReportHistory {
    maximum_entries: usize,
    entries: BTreeMap<u64, u8>,
    insertion_order: VecDeque<u64>,
    last_sequence: Option<u64>,
}

impl Default for ReportHistory {
    fn default() -> Self {
        Self::new(MAX_REPORT_HISTORY).expect("the protocol report history bound is non-zero")
    }
}

pub const MAX_REPORT_HISTORY: usize = 512;
pub const MAX_RESYNC_BATCH: u64 = 64;

impl ReportHistory {
    pub fn new(maximum_entries: usize) -> Result<Self, ReportHistoryError> {
        if maximum_entries == 0 {
            return Err(ReportHistoryError::ZeroCapacity);
        }
        if maximum_entries > MAX_REPORT_HISTORY {
            return Err(ReportHistoryError::CapacityTooLarge {
                requested: maximum_entries,
                maximum: MAX_REPORT_HISTORY,
            });
        }
        Ok(Self {
            maximum_entries,
            entries: BTreeMap::new(),
            insertion_order: VecDeque::new(),
            last_sequence: None,
        })
    }

    pub fn remember(&mut self, sequence: u64, outcome: u8) -> Result<(), ReportHistoryError> {
        if outcome > 1 {
            return Err(ReportHistoryError::InvalidOutcome(outcome));
        }
        if let Some(previous) = self.entries.get(&sequence) {
            return if *previous == outcome {
                Ok(())
            } else {
                Err(ReportHistoryError::ConflictingDuplicate(sequence))
            };
        }
        if let Some(previous) = self.last_sequence {
            if sequence <= previous {
                return Err(ReportHistoryError::SequenceNotIncreasing {
                    previous,
                    next: sequence,
                });
            }
        }

        self.entries.insert(sequence, outcome);
        self.insertion_order.push_back(sequence);
        self.last_sequence = Some(sequence);
        while self.insertion_order.len() > self.maximum_entries {
            if let Some(expired) = self.insertion_order.pop_front() {
                self.entries.remove(&expired);
            }
        }
        Ok(())
    }

    pub fn oldest_retained(&self) -> Option<u64> {
        self.insertion_order.front().copied()
    }

    pub fn newest_retained(&self) -> Option<u64> {
        self.insertion_order.back().copied()
    }

    /// Return a bounded ordered replay batch. If any requested sequence has
    /// expired from history or the range exceeds the replay batch limit, the
    /// caller must establish a fresh authenticated session epoch rather than
    /// skip the gap or fabricate receipt evidence.
    pub fn replay_range(&self, from: u64, through: u64) -> ResyncPlan {
        let restart = || ResyncPlan::RestartSession {
            requested_from: from,
            requested_through: through,
            oldest_retained: self.oldest_retained(),
            newest_retained: self.newest_retained(),
        };
        if from == 0 || through < from || through.saturating_sub(from) >= MAX_RESYNC_BATCH {
            return restart();
        }

        let mut reports = Vec::with_capacity((through - from + 1) as usize);
        for sequence in from..=through {
            let Some(outcome) = self.entries.get(&sequence).copied() else {
                return restart();
            };
            reports.push(ReportRecord { sequence, outcome });
        }
        ResyncPlan::Replay(reports)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionLifecycleState {
    Dormant,
    Negotiating,
    Active {
        session_id: [u8; 16],
        protocol_version: u8,
    },
    Resynchronizing {
        session_id: [u8; 16],
        protocol_version: u8,
        missing_from: u64,
        missing_through: u64,
    },
    RestartRequired,
    Closed,
}

/// Transport-independent lifecycle guard. The transport adapter performs the
/// authenticated exchange and invokes these transitions only after validating
/// its transcript and peer identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLifecycle {
    state: SessionLifecycleState,
}

impl Default for SessionLifecycle {
    fn default() -> Self {
        Self {
            state: SessionLifecycleState::Dormant,
        }
    }
}

impl SessionLifecycle {
    pub fn state(&self) -> SessionLifecycleState {
        self.state
    }

    pub fn begin_negotiation(&mut self) -> bool {
        if matches!(
            self.state,
            SessionLifecycleState::Dormant | SessionLifecycleState::RestartRequired
        ) {
            self.state = SessionLifecycleState::Negotiating;
            true
        } else {
            false
        }
    }

    pub fn activate(&mut self, session: NegotiatedSession) -> bool {
        if self.state != SessionLifecycleState::Negotiating {
            return false;
        }
        self.state = SessionLifecycleState::Active {
            session_id: session.session_id,
            protocol_version: session.protocol_version,
        };
        true
    }

    pub fn begin_resynchronization(&mut self, missing_from: u64, missing_through: u64) -> bool {
        if missing_from == 0 || missing_through < missing_from {
            return false;
        }
        let SessionLifecycleState::Active {
            session_id,
            protocol_version,
        } = self.state
        else {
            return false;
        };
        self.state = SessionLifecycleState::Resynchronizing {
            session_id,
            protocol_version,
            missing_from,
            missing_through,
        };
        true
    }

    pub fn complete_resynchronization(&mut self) -> bool {
        if let SessionLifecycleState::Resynchronizing {
            session_id,
            protocol_version,
            ..
        } = self.state
        {
            // The caller must only invoke this after every requested report has
            // been authenticated and applied in original sequence order.
            self.state = SessionLifecycleState::Active {
                session_id,
                protocol_version,
            };
            true
        } else {
            false
        }
    }

    pub fn require_restart(&mut self) -> bool {
        if matches!(
            self.state,
            SessionLifecycleState::Active { .. } | SessionLifecycleState::Resynchronizing { .. }
        ) {
            self.state = SessionLifecycleState::RestartRequired;
            true
        } else {
            false
        }
    }

    pub fn close(&mut self) {
        self.state = SessionLifecycleState::Closed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(health: &mut SessionHealth, direction: Direction, state: DirectionState) {
        health.direction_mut(direction).state = state;
    }

    #[test]
    fn session_hello_round_trips_and_rejects_invalid_reserved_bits() {
        let hello = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 3).unwrap(),
            REQUIRED_CAPABILITIES | CAP_RELIABLE_STREAMS,
            1000,
            [7; 32],
        )
        .unwrap();
        let encoded = hello.encode();
        assert_eq!(SessionHello::decode(&encoded).unwrap(), hello);

        let mut corrupt = encoded;
        corrupt[7] = 1;
        assert_eq!(
            SessionHello::decode(&corrupt),
            Err(NegotiationError::ReservedBitsSet(1))
        );
    }

    #[test]
    fn negotiation_is_role_order_independent_and_selects_highest_common_version() {
        let a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 4).unwrap(),
            REQUIRED_CAPABILITIES | CAP_RELIABLE_STREAMS,
            1200,
            [1; 32],
        )
        .unwrap();
        let b = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(2, 3).unwrap(),
            REQUIRED_CAPABILITIES | CAP_AUDIO_VIDEO,
            900,
            [2; 32],
        )
        .unwrap();

        let from_a = negotiate_session(&a, &b).unwrap();
        let from_b = negotiate_session(&b, &a).unwrap();
        assert_eq!(from_a, from_b);
        assert_eq!(from_a.protocol_version, 3);
        assert_eq!(from_a.maximum_datagram, 900);
        assert_eq!(from_a.capabilities, REQUIRED_CAPABILITIES);
    }

    #[test]
    fn negotiation_rejects_version_downgrade_and_missing_required_features() {
        let a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(3, 4).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [1; 32],
        )
        .unwrap();
        let incompatible = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(1, 2).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [2; 32],
        )
        .unwrap();
        assert_eq!(
            negotiate_session(&a, &incompatible),
            Err(NegotiationError::NoCommonProtocolVersion)
        );

        let missing = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(3, 3).unwrap(),
            CAP_DIRECTIONAL_PROBES,
            1200,
            [2; 32],
        )
        .unwrap();
        assert!(matches!(
            negotiate_session(&a, &missing),
            Err(NegotiationError::MissingRequiredCapabilities { .. })
        ));
    }

    #[test]
    fn negotiation_binds_both_nonces_and_the_complete_offer_to_session_id() {
        let a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 2).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [1; 32],
        )
        .unwrap();
        let b = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(1, 2).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [2; 32],
        )
        .unwrap();
        let first = negotiate_session(&a, &b).unwrap();
        let different_nonce = SessionHello {
            nonce: [3; 32],
            ..b
        };
        let second = negotiate_session(&a, &different_nonce).unwrap();
        assert_ne!(first.session_id, second.session_id);
    }

    #[test]
    fn report_history_replays_ordered_recent_reports_after_ack_state_is_gone() {
        let mut history = ReportHistory::new(4).unwrap();
        for (sequence, outcome) in [(1, 0), (2, 1), (3, 0)] {
            history.remember(sequence, outcome).unwrap();
        }
        assert_eq!(
            history.replay_range(1, 3),
            ResyncPlan::Replay(vec![
                ReportRecord {
                    sequence: 1,
                    outcome: 0
                },
                ReportRecord {
                    sequence: 2,
                    outcome: 1
                },
                ReportRecord {
                    sequence: 3,
                    outcome: 0
                },
            ])
        );
    }

    #[test]
    fn expired_or_unbounded_report_gap_requires_new_session_instead_of_skipping() {
        let mut history = ReportHistory::new(2).unwrap();
        for sequence in 1..=3 {
            history.remember(sequence, 0).unwrap();
        }
        assert_eq!(history.oldest_retained(), Some(2));
        assert_eq!(
            history.replay_range(1, 2),
            ResyncPlan::RestartSession {
                requested_from: 1,
                requested_through: 2,
                oldest_retained: Some(2),
                newest_retained: Some(3),
            }
        );
        assert!(matches!(
            history.replay_range(2, 100),
            ResyncPlan::RestartSession { .. }
        ));
    }

    #[test]
    fn report_history_rejects_conflicting_duplicate_and_non_increasing_new_entry() {
        let mut history = ReportHistory::new(4).unwrap();
        history.remember(5, 0).unwrap();
        assert_eq!(
            history.remember(5, 1),
            Err(ReportHistoryError::ConflictingDuplicate(5))
        );
        assert_eq!(
            history.remember(4, 0),
            Err(ReportHistoryError::SequenceNotIncreasing {
                previous: 5,
                next: 4
            })
        );
    }

    #[test]
    fn lifecycle_requires_negotiation_and_forces_restart_when_history_expires() {
        let hello_a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [1; 32],
        )
        .unwrap();
        let hello_b = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [2; 32],
        )
        .unwrap();
        let negotiated = negotiate_session(&hello_a, &hello_b).unwrap();
        let mut lifecycle = SessionLifecycle::default();

        assert!(!lifecycle.activate(negotiated));
        assert!(lifecycle.begin_negotiation());
        assert!(lifecycle.activate(negotiated));
        assert!(lifecycle.begin_resynchronization(8, 10));
        assert!(lifecycle.require_restart());
        assert_eq!(lifecycle.state(), SessionLifecycleState::RestartRequired);
        assert!(lifecycle.begin_negotiation());
    }

    #[test]
    fn hello_rejects_zero_nonce_and_malformed_version_range() {
        assert_eq!(
            SessionHello::new(
                PeerRole::A,
                ProtocolRange::new(1, 1).unwrap(),
                REQUIRED_CAPABILITIES,
                1200,
                [0; 32],
            ),
            Err(NegotiationError::ZeroNonce)
        );
        assert_eq!(
            ProtocolRange::new(0, 1),
            Err(NegotiationError::InvalidVersionRange {
                minimum: 0,
                maximum: 1
            })
        );
    }

    #[test]
    fn same_role_negotiation_is_rejected() {
        let a1 = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [1; 32],
        )
        .unwrap();
        let a2 = SessionHello {
            nonce: [2; 32],
            ..a1
        };
        assert_eq!(
            negotiate_session(&a1, &a2),
            Err(NegotiationError::SamePeerRole)
        );
    }

    #[test]
    fn unknown_capability_bits_are_never_negotiated() {
        let unknown = 1_u64 << 63;
        let a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES | unknown,
            65_507,
            [1; 32],
        )
        .unwrap();
        let b = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES | unknown,
            1200,
            [2; 32],
        )
        .unwrap();
        let negotiated = negotiate_session(&a, &b).unwrap();
        assert_eq!(negotiated.capabilities, REQUIRED_CAPABILITIES);
        assert_eq!(negotiated.maximum_datagram, 1200);
    }

    #[test]
    fn report_history_capacity_is_bounded_and_nonzero() {
        assert_eq!(
            ReportHistory::new(0).err(),
            Some(ReportHistoryError::ZeroCapacity)
        );
        assert_eq!(
            ReportHistory::new(MAX_REPORT_HISTORY + 1).err(),
            Some(ReportHistoryError::CapacityTooLarge {
                requested: MAX_REPORT_HISTORY + 1,
                maximum: MAX_REPORT_HISTORY,
            })
        );
    }

    #[test]
    fn successful_report_resynchronization_preserves_the_active_epoch() {
        let hello_a = SessionHello::new(
            PeerRole::A,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [1; 32],
        )
        .unwrap();
        let hello_b = SessionHello::new(
            PeerRole::B,
            ProtocolRange::new(1, 1).unwrap(),
            REQUIRED_CAPABILITIES,
            1200,
            [2; 32],
        )
        .unwrap();
        let negotiated = negotiate_session(&hello_a, &hello_b).unwrap();
        let mut lifecycle = SessionLifecycle::default();
        assert!(lifecycle.begin_negotiation());
        assert!(lifecycle.activate(negotiated));
        assert!(lifecycle.begin_resynchronization(4, 6));
        assert!(lifecycle.complete_resynchronization());
        assert_eq!(
            lifecycle.state(),
            SessionLifecycleState::Active {
                session_id: negotiated.session_id,
                protocol_version: negotiated.protocol_version,
            }
        );
    }

    #[test]
    fn both_directions_must_be_healthy() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Healthy);
        assert_eq!(health.state(), SessionState::Degraded);

        set(&mut health, Direction::BToA, DirectionState::Healthy);
        assert_eq!(health.state(), SessionState::BidirectionalHealthy);
    }

    #[test]
    fn one_way_failure_is_not_reported_as_connected() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Healthy);
        set(&mut health, Direction::BToA, DirectionState::Failed);
        assert_eq!(health.state(), SessionState::OneWay);
    }

    #[test]
    fn two_failed_directions_are_unavailable() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Failed);
        set(&mut health, Direction::BToA, DirectionState::Failed);
        assert_eq!(health.state(), SessionState::Unavailable);
    }

    #[test]
    fn both_closed_directions_close_the_session() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Closed);
        set(&mut health, Direction::BToA, DirectionState::Closed);
        assert_eq!(health.state(), SessionState::Closed);
    }

    #[test]
    fn healthy_and_starting_is_degraded_not_healthy_or_starting() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Healthy);
        set(&mut health, Direction::BToA, DirectionState::Starting);
        assert_eq!(health.state(), SessionState::Degraded);
    }

    #[test]
    fn healthy_and_unknown_is_degraded_until_the_other_direction_is_proven() {
        let mut health = SessionHealth::default();
        set(&mut health, Direction::AToB, DirectionState::Healthy);
        assert_eq!(health.state(), SessionState::Degraded);
    }

    #[test]
    fn direction_counters_remain_independent() {
        let mut health = SessionHealth::default();
        health.direction_mut(Direction::AToB).record_probe_sent();
        assert_eq!(health.a_to_b.probes_sent, 1);
        assert_eq!(health.b_to_a.probes_sent, 0);
    }
}
