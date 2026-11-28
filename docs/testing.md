# ARES validation and fault-injection plan

Status: core tests and expanded Linux namespace fault-injection tests have passed. Physical-device offline-LAN validation and security certification remain NOT RUN.

## Test record

Every run records source commit/build configuration; OS/device/CPU/memory/interfaces/topology; transport/protocol settings; impairment profile and deterministic seed; test timestamps and observation window; expected/observed probe counts; per-direction outcomes and failure classification; latency distributions, loss, reordering, duplication, queue depth, CPU and memory; harness version and artifact checksums.

Never store payloads, credentials or private keys in test artifacts.

## Current automated unit coverage

The Rust tests cover:
- Direction transition guards and saturating counters.
- Aggregate session classification, including one-way, closed, and incomplete opposite-direction evidence.
- Frame round-trip, empty payload, invalid magic/version/kind, reserved flags, truncated header, oversized payload, and declared/actual length mismatches.
- Replay acceptance, duplicates, bounded reordering, stale values, large sequence jumps, and the u64 boundary.
- Probe policy validation, bounded in-flight work, strictly increasing sequences, timeout/miss transitions, expired acknowledgements, terminal close, and recovery hysteresis.
- Receiver-reported delivery evidence: send submission is not delivery, unsolicited reports are rejected, missing reports degrade/fail only their direction, recovery requires consecutive receipts, pending work is bounded, and out-of-order receiver reports are buffered and applied in sequence order; duplicate buffered reports are rejected.
- Bidirectional delivery classification: one direction can be explicitly failed while the opposite direction remains confirmed healthy; one healthy direction alone never marks the session healthy; a failed direction plus an unverified reverse direction is Degraded, not falsely called OneWay; two confirmed failed directions are Unavailable.
- Replay-window exact 127/128 sequence-distance boundaries and integer overflow edges.
- AEAD datagram round trips, ciphertext-tamper rejection, session binding, and per-direction/per-message-kind key separation.
- Runtime freshness expiry for positive/negative evidence, fresh missing-report handling, a separate recovery lock requiring multiple new positive confirmations, and the mutual-auth Notify lost-wakeup regression test.
- Crate-level prohibition of unsafe Rust.

The repository CI runs formatting, Clippy with warnings denied, and all-target/all-feature tests. A commit is not considered validated until the corresponding Actions run is green.

## Historical CI snapshot (2026-11-27)

Verified commit: `c02e6d0d855fa7481537ac2096726bff7c510714`  
GitHub Actions run: [`46019191067`](https://github.com/johnr1sh/Ares/actions/runs/46019191067) (both jobs passed)

- Rust formatting: passed.
- Shell script syntax checks: passed.
- LAN credential provisioning smoke test: passed (separate A/B bundles, matching 32-byte PSK, mode 0600, no CA signing key in peer bundles).
- Clippy with warnings denied: passed.
- Unit tests: **56 passed, 0 failed**.
- Native binary and documentation builds: passed.
- Real veth network experiment: passed all phases. A-only egress loss produced A→B Failed / B→A Healthy at A. Mirrored B-only egress loss produced B→A Failed / A→B Healthy at B, while A degraded its unverified opposite-direction evidence. A simultaneous bidirectional blackhole produced Degraded at both endpoints rather than a fabricated OneWay or Unavailable classification. Restoring each impairment returned both endpoints to BidirectionalHealthy.
- Freshness and recovery tests: passed. Both positive and negative evidence expire after the configured freshness interval; stale state is not promoted to Healthy on one packet; fresh negative reports do not bypass the positive recovery latch.
- Authentication gate regression: passed; waiter registration is enabled before checking the two-direction authentication flag, preventing a lost Notify wakeup.

This validates one controlled Linux namespace/veth topology and these specific impairment profiles. It does not validate physical devices, real Wi-Fi/AP isolation, VLAN/firewall behavior, WAN-disconnected LAN operation, broad long-duration loss/reordering, or a comparative WebRTC reliability ratio.

## Required two-peer acceptance tests

1. **Passed in CI:** two peers mutually authenticate with test CA certificates, exact SHA-256 peer pins, and a session PSK.
2. **Passed in CI:** exact peer pins are validated; wrong-pin and mutually untrusted-certificate negative tests reject the session.
3. **Passed in CI:** both directions reach a receiver-confirmed healthy baseline.
4. **Passed in CI:** blocking only A_TO_B yields ONE_WAY at A and identifies A_TO_B as failed.
5. **Passed in CI:** mirrored B_TO_A impairment; B reports B→A Failed/A→B Healthy while A conservatively reports Degraded because its reverse receipt path is blocked.
6. **Passed in CI:** simultaneous bidirectional packet blackhole; both endpoints report Degraded because outbound failure cannot be authenticated across a fully blocked return path.
7. **Partially covered:** a TLS-authenticated session does not become healthy until receiver-observed UDP heartbeats and receipts arrive.
8. **NOT RUN:** internet loss while LAN remains available on physical devices. Provisioning and run scripts are provided in `docs/real-device-lan-test.md`.
9. **NOT RUN:** Wi-Fi client isolation, VLAN, or firewall topology validation on physical devices.
10. **Partially passed:** used-session restart is refused and a fresh session successfully reconnects in CI; long-duration soak and retry/recovery budgets remain outstanding.
11. **Partially covered:** frame bounds, replay bookkeeping, authenticated datagram replay rejection, and AEAD tamper/session-binding checks are unit-tested; parser fuzzing remains.
12. **Partially covered:** runtime logs avoid payloads and key bytes; a broader diagnostics/privacy audit remains.

## Physical-device offline-LAN test

A credential provisioning script, per-peer launcher, and physical-device runbook are available: `scripts/provision-lan-pair.sh`, `scripts/run-lan-peer.sh`, and `docs/real-device-lan-test.md`. The physical-device WAN-disconnection test remains **NOT RUN** until two real endpoints' logs and environment details are reviewed. The namespace/veth experiment is not evidence of physical Wi-Fi compatibility. Namespace tests do not count as this acceptance test.

## Network impairment matrix

Direction-specific packet drop/firewall rules; random and burst loss; delay/jitter/reordering/duplication; bandwidth restriction and sudden collapse/recovery; MTU reduction; IPv4-only/IPv6-only/dual-stack; Wi-Fi client isolation, VLANs and multicast filtering; NAT/CGNAT/stateful firewall and later relay failure; interface switching; internet outage with LAN intact; full LAN outage; high/asymmetric RTT and asymmetric loss.

## Device and process matrix

Sleep/wake and background/foreground; process crash/restart; interface up/down; memory/CPU pressure and battery saver; later media permission denial/revocation; wall-clock jumps while monotonic timers remain correct.

## Test layers

Unit tests for state machines, framing, replay windows, timeouts and limits; property-based tests for invariants; fuzz tests for parsers and handshake/state transitions; two-process integration tests; network-namespace impairment tests; real-device LAN tests; soak/load/recovery tests; security negative tests; dependency audits.

Every bug fix includes a regression test that fails before the fix and passes afterward.

## Reliability statistics

For each direction and the joint bidirectional outcome, publish numerator, denominator and confidence interval. With zero failures in N independent trials, a rough 95% upper bound is 3/N; independence is often unrealistic, so stratify by device, network and impairment profile and use an appropriate statistical model.

A 100× improvement claim requires the same metric, baseline implementation/version, hardware, topology, impairment profile, duration and harness. Publish absolute rates and uncertainty, not only a ratio. If baseline failures are zero, a 100× reduction cannot be inferred.

## Core 0.1 release gate

Do not call Core 0.1 validated until mandatory acceptance tests pass on documented supported platforms; both one-way failure directions are detected/localized; offline LAN operation is demonstrated on a documented topology; resource/retry limits are exercised; security negative tests pass; and scripts/reproduction instructions are published.


## 2026-11-28 receipt-order regression

Added unit coverage for receiver reports arriving in reverse sequence order and for duplicate reports while buffered. The expected behavior is that later outcomes remain pending and do not affect health counters until every earlier sequence has a report; once the gap closes, outcomes are applied chronologically. This avoids arrival-order-dependent recovery/loss streaks without expanding memory beyond the existing pending receipt limit. CI validation for this change is pending.


## Report delivery, negative authentication, and restart tests

The current development change adds coverage for bounded report retransmission and retry exhaustion; ACK-of-ACK handling; repeat acknowledgement for an identical report without double-counting; exact datagram replay rejection after authentication; ciphertext and nonce-header tampering; exact peer-pin acceptance and wrong/missing pin rejection; nonce journal exclusivity, corruption/missing-state fail-closed behavior, and single-use session restart refusal.

The CI-only negative authentication script starts real native peers and verifies that an incorrect peer fingerprint and mutually untrusted certificate chains do not activate a UDP session. The expanded Linux namespace harness adds random loss, delay/jitter, packet reordering, duplication, interface down/up recovery, old-session restart refusal, and successful reconnection after reprovisioning both endpoints with a new PSK, session ID, and nonce journals.

These additions passed in CI run 46151201125 on commit d0862d60f163bee19124c89d3e7691673a70505e. A passing namespace test is not a substitute for physical-device LAN validation. The latter remains NOT RUN.


## Verified CI snapshot (2026-11-28)

Verified commit: `d0862d60f163bee19124c89d3e7691673a70505e`  
GitHub Actions run: [`46151201125`](https://github.com/johnr1sh/Ares/actions/runs/46151201125) (both jobs passed).

- Format, shell syntax, provisioning smoke checks, Clippy with warnings denied, native build, and documentation build: passed.
- Unit tests: **69 passed, 0 failed**.
- Negative TLS/pin integration: wrong peer fingerprint and mutually untrusted certificate chains blocked UDP session activation.
- Replay/integrity unit tests: ciphertext tamper, nonce-header tamper, exact replay rejection after AEAD authentication, and directional key separation passed.
- Nonce journal tests: process lock, missing/corrupt-state refusal, and used-session restart refusal passed.
- Packet-drop experiment: both mirrored one-way impairments localized at the detecting endpoint; stale reverse evidence was downgraded conservatively; simultaneous bidirectional blackhole stayed Degraded at both peers; each impairment recovered after restoration.
- Extended network experiment: 2% random loss, 30 ms delay with 10 ms variation, 5% reordering, 1% duplication, interface down/up, and restart/reprovision scenarios all passed. The test used Linux namespaces and a veth pair, not physical Wi-Fi devices.

Physical offline-LAN, AP isolation, VLAN/firewall, sleep/wake, multi-minute/hour soak, broad MTU/IPv6/NAT, and WebRTC baseline testing remain open.


## Negotiated session and resynchronization primitives

The current development change adds unit tests for:
- Fixed-length SessionHello encoding/decoding, role validation, reserved bits, and nonzero nonce constraints.
- Canonical A-then-B negotiation independent of which endpoint invokes it.
- Highest-common-version selection, capability intersection, required capabilities, and no-common-version rejection.
- Session identifier changes when either peer nonce/transcript offer changes.
- Bounded report history retained independently of retry/ACK state.
- Exact ordered replay batches when a requested range is retained; RestartSession when any element expired or the requested range exceeds the 64-record replay bound.
- Lifecycle transitions through Dormant, Negotiating, Active, Resynchronizing, RestartRequired, and Closed.

These new primitives are not yet connected to the TLS exporter or wire-level resync control messages. The running runtime continues using the existing PSK/nonce-journal setup until the integrated epoch-negotiation path passes CI and the full network fault matrix.


The newest unverified test additions also cover zero/reversed version ranges, zero session nonces, same-role negotiation rejection, unknown capability-bit masking, datagram ceiling intersection, bounded report-history capacity, active-epoch preservation after successful resync, and exact earliest-gap detection from the ordered receipt ledger. These tests are awaiting the workflow run for the current commit.
