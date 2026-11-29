//! ARES Core reliability primitives.

#![forbid(unsafe_code)]
//!
//! The crate provides direction-aware reliability state, bounded framing and
//! replay primitives, receiver-confirmed delivery ledgers, and a native
//! proof-of-concept runtime with mutual TLS and AEAD-protected UDP telemetry.
//! It is not yet a production pairing, discovery, media, or browser transport.

#[cfg(all(target_os = "android", feature = "android-jni"))]
mod android;

mod direction;
mod nonce;
mod probe;
mod protocol;
mod receipt;
mod replay;
mod runtime;
mod session;

pub use direction::{Direction, DirectionHealth, DirectionState, TransitionError};
pub use probe::{ProbeError, ProbePolicy, ProbePolicyError, ProbeTracker, MAX_OUTSTANDING_PROBES};
pub use protocol::{
    decode_frame, encode_frame, Frame, FrameError, MessageKind, FRAME_MAGIC, HEADER_LEN,
    MAX_PAYLOAD_LEN, PROTOCOL_VERSION,
};
pub use receipt::{
    BidirectionalDelivery, DeliveryLedger, ReceiptError, ReceiptPolicy, ReceiptPolicyError,
    MAX_PENDING_RECEIPTS,
};
pub use replay::{ReplayError, ReplayWindow, REPLAY_WINDOW_BITS};
pub use runtime::{
    run_peer, run_peer_with_shutdown, session_snapshot, PeerConfig, PeerRuntimeStatus,
  };
pub use session::{
    negotiate_session, NegotiatedSession, NegotiationError, PeerRole, ProtocolRange, ReportHistory,
    ReportHistoryError, ReportRecord, ResyncPlan, SessionHealth, SessionHello, SessionLifecycle,
    SessionLifecycleState, SessionState, CAP_AUDIO_VIDEO, CAP_DIRECTIONAL_PROBES,
    CAP_RELIABLE_STREAMS, CAP_REPORT_RESYNC, CAP_UNRELIABLE_DATAGRAMS, KNOWN_CAPABILITIES,
    MAX_NEGOTIATED_DATAGRAM, MAX_OFFERED_DATAGRAM, MAX_REPORT_HISTORY, MAX_RESYNC_BATCH,
    MIN_NEGOTIATED_DATAGRAM, REQUIRED_CAPABILITIES, SESSION_HELLO_LEN, SESSION_PROTOCOL_MAX,
    SESSION_PROTOCOL_MIN,
};
