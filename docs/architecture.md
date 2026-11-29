# ARES architecture

Status: Rust reliability core and native authenticated heartbeat proof of concept are implemented; negotiated session and browser transport integration remain in progress.

## Scope

The first deliverable is a native two-peer core that will prove authenticated communication over a viable IP network, including local-network operation without internet access, and independently detect/localize one-way failures.

The repository currently implements direction-aware state, bounded framing/replay, probe tracking, receiver-reported delivery, and a native mutual-TLS plus AEAD/UDP heartbeat proof of concept. The native runtime has bounded report retry/ACK-of-ACK and Linux namespace fault-injection coverage. Negotiated TLS-exporter sessions, network-level report resynchronization, first-contact pairing/dynamic peer-address updates, production identity/pairing, media, browser runtime, NAT traversal, physical-device LAN validation, and a 100× reliability improvement are not yet implemented. The Android shell has best-effort DNS-SD discovery for endpoints that are already running and authenticated.

## Current crate boundaries

1. **Directional state:** independent A→B and B→A state records and derived session state.
2. **Frame codec:** bounded version-1 frame parser/encoder with explicit message kind, session identifier, sequence number, and maximum payload length.
3. **Replay window:** fixed-memory 128-sequence window. It must be updated only after cryptographic authentication.
4. **Probe tracker:** bounded outstanding-probe ledger, monotonic acknowledgement deadlines, miss thresholds, and consecutive-success recovery.
5. **Delivery evidence ledger:** tracks sender submissions separately from authenticated receiver-reported receipt or non-receipt. Missing local ACKs are not treated as proof of a failed direction.
6. **Bidirectional delivery supervisor:** keeps A→B and B→A ledgers separate and derives session health from receiver-side evidence.
7. **Transport adapters:** native QUIC is the candidate for streams/datagrams; browser WebRTC is the direct P2P media/data path; WebTransport is for browser-to-server/gateway sessions. Each adapter feeds common ARES session and delivery semantics.
8. **Session lifecycle:** negotiate protocol version/capabilities over an authenticated control channel, derive epoch traffic keys from a TLS exporter, and resynchronize bounded report gaps. Transport-independent negotiation/history primitives and a ledger API that reports the exact earliest missing sequence range are now in the core; the live TLS/UDP adapter has not yet been switched over.
9. **Identity/security layer:** production pairing, mutual peer authentication, encrypted transport, authorization, replay enforcement, expiry and revocation.

## Non-negotiable invariants

### I1 — Directional health is independent

For peers A and B, track A_TO_B and B_TO_A separately. A session is bidirectionally healthy only when both required directions satisfy the health policy. A transport handshake or socket state is not proof of application delivery.

### I2 — Health evidence is stage-specific

Record source production, local send acceptance, remote receipt, authentication result, application delivery, and acknowledgement separately. A local send success is not end-to-end health. Probe/ack timeouts measure a request/response path; they do not by themselves prove which leg of that round trip dropped the packet.

### I3 — Control and data failure are separable

Failure of an optional data stream must not automatically destroy a healthy control channel. Internet loss must not terminate a session whose local path remains valid.

### I4 — Recovery and resource use are bounded

Every retry, queue, buffer, parser allocation, handshake, and timer has a documented limit. Recovery has a deadline and terminal failure reason. The current codec caps payloads at 64 KiB and the probe tracker bounds outstanding work.

### I5 — Security precedes trust

Discovery results are hints, not authenticated identities. No peer data is trusted before cryptographic authentication. No silent plaintext or weaker-suite fallback. Current protocol framing is not security protection.

### I6 — Delivery semantics are explicit

Each stream declares reliable/ordered or time-sensitive/deadline-bound behavior. Expired time-sensitive data is dropped rather than silently delivered late.

## Candidate transport strategy

Evaluate mature options before inventing a transport:
- Quinn/QUIC streams for reliable ordered native control/data.
- QUIC DATAGRAM for bounded unreliable native data, subject to RFC 9221 size/loss semantics.
- WebRTC data channels and SRTP media for browser direct peer connectivity.
- WebTransport for browser-to-server/gateway reliable streams and datagrams; do not present it as generic P2P raw UDP.
- A local authenticated native companion only for capabilities the browser sandbox cannot provide.

The browser and native transports must not be marketed as having identical semantics. QUIC does not provide discovery or NAT traversal; WebRTC ICE may require STUN/TURN. The current native proof of concept still uses mutual TLS plus PSK-derived AEAD-protected UDP for heartbeat/report telemetry. The ADRs record the browser distribution and session-epoch direction, but their transport handshakes are not integrated yet.

## Local-first connection flow

1. Discover or manually enter a peer endpoint on the local network.
2. Treat the endpoint as untrusted; authenticate using a separately specified trust bootstrap.
3. Negotiate protocol version and capabilities with downgrade protection.
4. Authenticate both peers with mutual TLS; provision a unique session PSK out of band and derive directional AEAD keys. Binding that PSK to a formal pairing/handshake transcript remains future work.
5. Run independent A_TO_B and B_TO_A application-level probes and collect endpoint-side receipt evidence.
6. Declare usability only according to requested directionality and stream policy.
7. Continue health probes and privacy-safe telemetry.
8. Validate an alternate path before switching; do not discard a working path prematurely.

Multicast, broadcast, mDNS, QR and manual pairing are candidates, not assumptions. Wi-Fi client isolation, VLANs, host firewalls, multicast filtering and OS permissions can prevent same-LAN reachability.

## Browser boundary

Ordinary web pages do not have general-purpose raw UDP socket access. ARES will be browser-accessible by default and optionally installable as a PWA; native desktop/mobile clients are optional for deeper system integration and background services where the OS allows them. Use WebRTC for browser P2P media/data, WebTransport for browser-to-server/gateway sessions, and a local companion only where necessary. Service workers can cache an app shell, but they are not an always-running daemon. Native/browser parity must be tested, not promised. See ADR 0002 for the distribution decision and expected UX objections.

## Reliability measurements

Let S_AB and S_BA denote successful end-to-end delivery in each direction over a defined interval.

- Bidirectional success: P(S_AB AND S_BA); measure jointly rather than assuming independence.
- One-way failure: P(S_AB XOR S_BA).
- Failure improvement: baseline_failure_rate / ARES_failure_rate, for identical metric definitions and conditions.
- Report absolute rates, median, p95, p99, confidence intervals, sample sizes and topology/device strata.

A 100× ratio is not meaningful if the baseline has zero observed failures or test conditions differ.

## ADR policy

Decisions about transport, crypto suite, wire compatibility, discovery or browser gateway require an ADR with context, constraints, options, evidence, security/performance implications, decision and reversal conditions.
