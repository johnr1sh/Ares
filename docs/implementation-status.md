# ARES implementation status

Last updated: 2026-11-28.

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
| CI | Previous run passed on `f09735a` | Format, shell syntax, LAN provisioning smoke test, Clippy, 56 unit tests, binary/docs builds, and the original directional packet-drop experiment passed (run `46131040798`). The new retry/replay/lifecycle changes are awaiting CI. |

## Explicit limitations

- The runtime is a heartbeat/reliability proof of concept, not a general application-data, audio, or video transport.
- Report retransmission and ACK-of-ACK are implemented in the current development change but are not yet CI-verified. Reports use a bounded retry outbox and replay-safe receiver deduplication. When retries or queue capacity are exhausted, evidence degrades instead of becoming sender-inferred loss.
- A missed heartbeat is liveness evidence, not proof that a specific IP packet was dropped.
- No discovery, NAT traversal, relay, path migration, browser runtime, persistent identity store, certificate revocation, automated key rotation, or dynamic session rekey. Each provisioned session is single-use; after either process has emitted an AEAD datagram, both peers must be reprovisioned with a new PSK, session ID, and nonce journals before restart.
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

The new regression coverage verifies that a later missing report cannot overtake an earlier success, that both outcomes are applied in original probe order once the gap closes, and that a duplicate buffered report is rejected without double-counting. This change has been committed for CI validation; do not treat it as validated until its workflow run passes.


## 2026-11-28 reliability and lifecycle work

Implemented in the working tree for CI validation:

- Bounded report retransmission (at most 24 transmissions with capped exponential backoff), report acknowledgement, and duplicate-safe acknowledgement-of-acknowledgement recovery.
- Report receiver deduplication with a bounded 512-entry history; identical replay causes an ACK-of-ACK resend without applying the outcome twice.
- Ordered report buffering in the ledger, plus a bounded unresolved-work expiry that degrades evidence without fabricating receiver-confirmed packet loss.
- Per-peer durable nonce journal, exclusive process lock, synced counter-before-use, and fail-closed behavior on missing/corrupt/previously used state. A used session is single-use; restart requires fresh credentials and nonce journals on both peers.
- Unit coverage for retry schedule/exhaustion, duplicate reports, tampered nonce header, exact certificate pin validation, and nonce journal lifecycle.
- CI negative authentication script covers a wrong peer fingerprint and mutually untrusted certificate chains. The Linux network harness adds mild random loss, latency/jitter, reordering, duplication, interface flap recovery, and coordinated restart/reprovision.
