# ARES

**ARES** is an open-development project for real-time audio, video, messaging, and data communication, designed around offline-capable networking and independently verified communication directions.

Its first target is **ARES Core 0.1**: a two-peer native foundation that will establish authenticated sessions over viable IP networks, including local networks without internet access, and detect/localize one-way communication failures.

> Reliability is an engineering objective, not a current performance claim. A target of 100× fewer failures than a named WebRTC baseline must be demonstrated by reproducible, statistically defensible tests before it is claimed.

## Current implementation

The Rust crate contains reliability primitives, an early native two-peer runtime, and the initial transport-independent session negotiation/resynchronization primitives:

- Independent A→B and B→A health records with a derived session state.
- A bounded, versioned application-frame encoder/decoder.
- A fixed-memory 128-sequence replay window.
- A monotonic probe/ack tracker with acknowledgement deadlines, bounded in-flight work, miss thresholds, and consecutive-success recovery.
- A receiver-reported delivery ledger that keeps A→B and B→A independent and bounds unconfirmed receipts.
- A bidirectional delivery supervisor with direct receiver observations and authenticated remote receipt evidence.
- A native peer process with mutual TLS identity validation, exact SHA-256 leaf pins, and independent AEAD-protected UDP heartbeat/report traffic.
- Bounded report retry/ACK-of-ACK and a 512-report retained history in the native report outbox.
- Transport-independent SessionHello encoding, role/version/capability negotiation, transcript-derived epoch identifiers, bounded report history replay planning, and lifecycle states. These primitives are not yet wired into the live TLS exporter handshake or UDP resync control messages.
- A Linux network-namespace fault-injection suite covering one-way loss, blackhole ambiguity, recovery, random loss, jitter/reordering/duplication, interface flap, and restart/reprovisioning.
- A physical-device offline-LAN provisioning helper, peer launcher, and step-by-step WAN-disconnection test guide.

The native runtime currently proves heartbeat delivery and directional health; it is not yet a general application-data, audio, or video transport. Its UDP heartbeat and out-of-band PSK are still proof-of-concept choices. SessionHello negotiation and report replay-history primitives have been added, but the TLS-exporter handshake and wire-level resynchronization messages are not integrated. The last fully verified code commit `d0862d6` passed 69 unit tests, Clippy, negative authentication tests, native/docs builds, and the expanded Linux network-layer experiment (run `46151201125`). The docs-only follow-up `12d5564` also passed both CI jobs (run `46151478572`). CI uses Linux namespaces and veth; this is not physical Wi-Fi/LAN validation. The real-device WAN-disconnection test remains **NOT RUN**; it requires two physical endpoints and their logs. The frame codec is not cryptographic protection; UDP frames are authenticated and encrypted with AEAD after mutual TLS peer authentication.

See [implementation status](docs/implementation-status.md) for the exact boundary between working code and planned work.

## Non-negotiable properties

- **Bidirectional correctness:** A→B and B→A are independently measured. “Connected” never implies both directions work.
- **Offline-first:** local sessions must work over a viable LAN without cloud or internet dependencies.
- **Secure by default:** authenticate peers, encrypt traffic, reject replay, bound resource use, and never silently downgrade.
- **Failure isolation:** control, media, and data subsystems have independent health and bounded recovery.
- **Evidence-led reliability:** every claim names its baseline, metric, environment, sample size, and uncertainty.
- **Graceful degradation:** preserve working capabilities when another path or subsystem fails.

## Roadmap

1. **M0 — Foundation:** requirements, threat model, architecture, protocol record, CI, and fault-injection plan. The documentation and initial crate foundations are present.
2. **M1a — Reliability primitives:** framing, replay-window bookkeeping, directional state, and probe lifecycle. Implemented in the Rust crate; CI verification is required for each commit.
3. **M1b — Native transport proof:** mutual TLS, pinned peer identity, two-process heartbeat runtime, and directional packet-drop experiment. QUIC remains a candidate for a later transport decision.
4. **M1c — Local connectivity:** manual/QR pairing, endpoint selection, offline-LAN tests, and direction-specific network impairment.
5. **M2 — Media:** audio/video pipeline, clocking, jitter handling, synchronization, and adaptive quality.
6. **M3 — Connectivity:** IPv4/IPv6, NAT traversal, relay policy, interface/path migration, and recovery.
7. **M4 — Runtimes:** browser-compatible transport/API with explicit capability negotiation.
8. **M5 — Multiparty:** group security, forwarding, congestion/load control, and scale testing.

## Native Android client

The optional Android client in `android/` embeds the existing Rust peer runtime through JNI. It imports a role-specific credential ZIP, hosts the runtime in a connected-device foreground service, and provides best-effort mDNS/DNS-SD discovery for already-active peer endpoints. The APK remains a reliability test client only; application messaging, audio/video, NAT traversal, production pairing, automatic key rotation, and full discovery-based first-contact pairing remain future work. Foreground lifecycle and LAN discovery still require physical-device acceptance testing. See [Android client setup](docs/android.md).

## Documentation

- [Android client setup](docs/android.md)
- [Implementation status](docs/implementation-status.md)
- [Native runtime and packet-drop test](docs/native-runtime.md)
- [Real-device offline-LAN test](docs/real-device-lan-test.md)
- [Architecture](docs/architecture.md)
- [Browser and optional-install decision](docs/adr/0002-browser-installation-and-transport.md)
- [Session epochs and report resynchronization design](docs/adr/0003-negotiated-sessions-and-report-resynchronization.md)
- [Core protocol and frame format](docs/core-protocol.md)
- [Security model](SECURITY.md)
- [Validation and fault-injection plan](docs/testing.md)
- [Contributing](CONTRIBUTING.md)

## License

No license has been selected or published yet. Until a license file is added, all rights are reserved by default; do not assume the repository is already licensed for reuse.
