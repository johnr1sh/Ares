# ARES implementation status

Last updated: 2026-11-29.

## Implemented

| Area | Status | Boundary |
|---|---|---|
| Direction/session state | Implemented | Separate A→B and B→A state; conservative aggregate classification |
| Frame codec and replay window | Implemented | Bounded framing and fixed-memory replay bookkeeping |
| Receipt ledger | Implemented | Sender-side remote receipts plus direct receiver observations; bounded out-of-order report buffering applied in probe order |
| Native two-peer runtime | Implemented as a proof of concept | Mutual TLS, CA validation, pinned peer certificates, independent AEAD-protected UDP telemetry |
| Datagram security | Implemented for PoC | HKDF-SHA-256 directional/message-kind key separation, ChaCha20-Poly1305, durable per-peer nonce journal, and fail-closed single-use session lifecycle |
| Evidence freshness | Implemented | Three-observation-timeout expiry; stale evidence is Degraded; positive recovery has a separate confirmation latch |
| Authentication gate | Implemented | Waits for inbound and outbound mutual TLS authentication without a Notify lost-wakeup race |
| Packet-drop harness | Passed | Mirrored one-way impairments, total bidirectional blackhole ambiguity, and recovery using Linux namespaces/veth/tc netem |
| Android client | Implemented as a test client | Kotlin Activity and JNI wrapper around the Rust core; connected-device foreground service hosts the runtime beyond Activity visibility; DNS-SD/mDNS advertises and discovers LAN endpoints. Physical-device lifecycle/discovery acceptance tests remain outstanding. |
| CI | Previously passed on `d0862d6` | Format, shell syntax, LAN provisioning smoke, Clippy, 69 unit tests, native/docs builds, negative authentication tests, and expanded Linux namespace fault injection all passed (run `46151201125`). |

- The current development change adds transport-independent SessionHello negotiation, canonical transcript-derived epoch IDs, bounded report replay history, exact missing-report gap detection, and lifecycle transitions. Regression tests are added but are pending CI. The running peers still use the existing PSK/nonce-journal session; TLS-exporter key derivation, Finished confirmation, wire-level resync request/replay messages, and automatic epoch replacement are not integrated.

## Explicit limitations

- The runtime is a heartbeat/reliability proof of concept, not a general application-data, audio, or video transport.
- Report retransmission and ACK-of-ACK are CI-verified within a bounded profile: 256 outbox entries, 24 total transmissions with capped 100/200/400/800 ms backoff, and a 512-entry receiver deduplication history. Transport-independent report replay planning is now added, but the wire-level resync request/replay exchange and fresh-epoch replacement are not yet active. This is finite delivery, not a guarantee across outages longer than the retry budget or arbitrarily large report gaps. When retry or queue limits are exhausted, evidence degrades instead of becoming sender-inferred loss.
- A missed heartbeat is liveness evidence, not proof that a specific IP packet was dropped.
- No NAT traversal, relay, path migration, browser runtime, persistent identity store, certificate revocation, automated key rotation, or dynamic session rekey. Android foreground execution and mDNS discovery are implemented in code, but process-death recovery and physical-device background/Doze/discovery acceptance tests are not. Each provisioned session is single-use; after either process has emitted an AEAD datagram, both peers must be reprovisioned with a new PSK, session ID, and nonce journals before restart.
- Physical-device offline-LAN validation has **NOT RUN**. The namespace test does not establish compatibility with real Wi-Fi access points, client isolation, VLANs, device firewalls, or WAN-disconnected LANs.
- No WebRTC comparative reliability claim or production security audit.

## Evidence gates

1. Compile, lint, unit tests, and documentation build.
2. Two-process mutual TLS, exact peer pins, and AEAD-authenticated UDP.
3. Linux veth/tc netem mirrored directional packet-drop experiment.
4. Real device/LAN tests with internet disabled and realistic Wi-Fi/AP/firewall conditions.
5. Reproducible WebRTC baseline comparison with absolute rates, sample sizes, and confidence intervals.

## Verified CI snapshot

Date: 2026-11-27  
Commit: `c02e6d0d855fa7481537ac2096726bff7c510714`  
GitHub Actions run: [`46019191067`](https://github.com/johnr1sh/Ares/actions/runs/46019191067) — both jobs passed.

- Rust formatting: passed.
- Shell syntax checks: passed.
- LAN credential provisioning smoke test: passed; A/B bundles have matching 32-byte session keys, mode 0600, and no CA signing key.
- Clippy with warnings denied: passed.
- Unit tests: **56 passed, 0 failed**.
- Native peer build and documentation build: passed.
- Real Linux namespace/veth test: passed all phases. A→B-only egress loss made A report A→B Failed / B→A Healthy. Mirrored B→A-only loss made B report B→A Failed / A→B Healthy; A conservatively downgraded its unverified opposite-direction evidence to Degraded. A simultaneous bidirectional blackhole left both aggregate sessions Degraded rather than fabricating OneWay or Unavailable. Restoring each impairment returned both endpoints to BidirectionalHealthy.
- Freshness/recovery regression tests: passed. Old positive and negative evidence expires; a stale direction cannot return to Healthy after only one new positive observation. The mutual-auth gate notification regression test also passed.

This validates the tested Linux namespace topology and impairment profiles only. It does not validate physical devices, Wi-Fi/AP isolation, VLAN/firewall behavior, WAN-disconnected LAN operation, broad long-duration impairment profiles, or a comparative WebRTC reliability ratio. The physical-device test remains **NOT RUN**.


## Latest development change (2026-11-28)

The receipt ledger tolerates authenticated receiver reports arriving out of order. It retains them in a bounded map keyed by probe sequence and applies outcomes in sequence order. The new runtime adds bounded report retransmission (24 total transmissions with ~17 s retention) and ACK-of-ACK; duplicate reports trigger another ACK without double application.

The regression coverage verifies that a later missing report cannot overtake an earlier success, that outcomes apply in original probe order once the gap closes, and that duplicate buffered reports are rejected without double-counting. These tests passed in the 69-test CI run recorded below.


## 2026-11-28 reliability and lifecycle work

Implemented and validated on commit `d0862d60f163bee19124c89d3e7691673a70505e`:

- Bounded report retransmission (at most 24 transmissions with capped exponential backoff), report acknowledgement, and duplicate-safe acknowledgement-of-acknowledgement recovery.
- Report receiver deduplication with a bounded 512-entry history; identical replay causes an ACK-of-ACK resend without applying the outcome twice.
- Ordered report buffering in the ledger, plus a bounded unresolved-work expiry that degrades evidence without fabricating receiver-confirmed packet loss.
- Per-peer durable nonce journal, exclusive process lock, synced counter-before-use, and fail-closed behavior on missing/corrupt/previously used state. A used session is single-use; restart requires fresh credentials and nonce journals on both peers.
- Unit coverage for retry schedule/exhaustion, duplicate reports, tampered ciphertext and nonce header, exact certificate pin validation, authenticated replay rejection, and nonce journal lifecycle.
- CI negative authentication script covers a wrong peer fingerprint and mutually untrusted certificate chains. The Linux network harness adds mild random loss, latency/jitter, reordering, duplication, interface flap recovery, and coordinated restart/reprovision.


## Verified CI snapshot (2026-11-28)

Verified commit: `d0862d60f163bee19124c89d3e7691673a70505e`  
GitHub Actions run: [`46151201125`](https://github.com/johnr1sh/Ares/actions/runs/46151201125) — both jobs passed.

- Formatting, shell syntax, LAN credential provisioning smoke checks, and Clippy with warnings denied: passed.
- Unit tests: **69 passed, 0 failed**.
- Native binary and documentation builds: passed.
- Negative authentication integration: wrong peer certificate pin and mutually untrusted certificate authorities prevented UDP session activation.
- Datagram security unit tests: ciphertext tampering, nonce-header tampering, exact authenticated datagram replay, and per-direction/message-key separation: passed.
- Nonce lifecycle tests: concurrent journal use, missing/corrupt journal refusal, and refusal to restart a used session: passed.
- Linux namespace/veth fault injection: A→B-only drop localized at A; B→A-only drop localized at B while A conservatively downgraded stale reverse evidence; bidirectional blackhole remained Degraded at both peers; all three scenarios recovered after restoration.
- Expanded impairment profile: random loss, delay/jitter, reordering and duplication maintained bidirectional health and recovered; interface down/up recovered.
- Restart lifecycle: the used session was refused; fresh PSK, session ID, and per-peer nonce journals re-established a healthy session.

This is evidence for the tested Linux namespace/veth topology and configured impairment durations only. The physical-device Wi-Fi/LAN test remains **NOT RUN**; AP client isolation, VLANs, physical firewalls, and WAN-disconnected LAN operation have not been validated. No WebRTC comparative reliability ratio is established.


## 2026-11-28 browser and session groundwork

- ADR 0002 records browser-first, optional PWA installation, optional native clients, and the WebRTC/WebTransport transport boundaries.
- ADR 0003 defines negotiated TLS-exporter session epochs and bounded report resynchronization.
- The new core primitives implement fixed-size SessionHello parsing, canonical role-ordered version/capability negotiation, session transcript identifiers, a bounded retained report history, replay-range decisions, and a lifecycle transition guard.
- The report outbox now retains recent outcomes separately from retry state after ACK-of-ACK.
- These are protocol foundations only. No TLS exporter negotiation or live UDP resync message is enabled yet; the existing native PSK/nonce-journal runtime remains the active path.


## 2026-11-29 Android integration update

The Android shell now includes:
- A connected-device foreground service that owns the JNI-backed Rust runtime beyond Activity visibility.
- Runtime notification and status polling, with conservative handling of a stopped/failed single-use session.
- Best-effort DNS-SD/mDNS registration and discovery of already-active peer endpoints. Discovery results are untrusted endpoint hints; the Rust mutual-TLS certificate pin remains authoritative.
- Manual IP entry remains available.

This does **not** yet provide first-contact pairing or dynamic peer-address updates: the current Rust runtime requires a configured remote socket address at startup. Application-data, audio/video, NAT traversal, process-death recovery, and real-device acceptance tests remain outstanding.

The Android foreground-service and discovery changes were pushed directly to `main`. The available GitHub connector did not expose a completed Actions run or check-run result for the latest commits, so the new Android code is **not marked CI-verified** here. The existing workflow is configured to run on pushes; its result must be inspected before treating the APK build/lint as passed.
