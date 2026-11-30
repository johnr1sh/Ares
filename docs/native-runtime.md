# Native two-peer runtime

## Scope

The native runtime is an authenticated heartbeat and directional-health proof
of concept. It is not yet a general-purpose media or data transport.

The mutually authenticated TLS control sockets remain open and are monitored
for peer closure. An unexpected payload or a closed control channel terminates
the single-use session rather than leaving stale authentication state active.

Each process:
- opens an outbound TCP/TLS connection to its peer and accepts the peer's
  independent outbound connection;
- requires a CA-validated client certificate and checks the peer leaf
  certificate against a SHA-256 pin on both accepted and outbound connections;
- waits for both TLS directions to authenticate before starting UDP telemetry;
- sends sequenced heartbeats and receiver reports as AEAD-protected UDP datagrams;
- derives separate ChaCha20-Poly1305 keys for each direction and message kind
  from a unique, out-of-band 32-byte session PSK using HKDF-SHA-256;
- uses one durable per-peer monotonic nonce counter across outbound message
  kinds, persisted before use and protected by an exclusive process lock;
- rejects exact authenticated datagram replays using one inbound replay window
  across all message kinds, matching the peer's shared outbound nonce counter;
- observes inbound heartbeats at the receiver and emits received/missing
  reports over UDP in the reverse direction.

UDP is intentional: TCP acknowledgement traffic travels in the reverse
direction, so a one-way packet blackhole can stall both directions of a
full-duplex TCP stream, even when two TCP connections are used.

## Build and launch

    cargo build --bin ares-peer

The runtime expects DER-encoded CA, leaf certificate, and PKCS#8 private key
files. The leaf certificate must contain the peer's DNS name (a or b) as a
SAN and permit both clientAuth and serverAuth. Both peers must trust the same
CA and pin the other peer's exact leaf SHA-256 fingerprint. Both peers must
also receive the same unique 32-byte session key file and 16-byte session ID
through a secure provisioning channel. Each peer has a separate private
nonce-state journal. Keep the key file and journal private; do not pass key
bytes on the process command line.

    ares-peer a 192.0.2.10:41001 192.0.2.11:41001 b ca.der a.der a-key.der <b-cert-sha256> <session-id-hex> <session-key.bin> a-nonce.state
    ares-peer b 192.0.2.11:41001 192.0.2.10:41001 a ca.der b.der b-key.der <a-cert-sha256> <same-session-id> <same-session-key-file> b-nonce.state

### Process and session lifecycle

A provisioned session is single-use. The nonce journal is locked against
concurrent local processes and its counter is synced before each nonce is
returned. Missing, corrupt, already-used, or concurrently locked state fails
closed. After the first encrypted datagram, the same journal cannot be used
again. A coordinated process restart requires both peers to be reprovisioned
with a fresh PSK, fresh session ID, and new per-peer nonce journals. Never
delete, reset, or copy a used nonce journal while reusing its PSK/session ID.

This fail-closed policy prevents accidental nonce reuse and stale datagrams
from a previous process lifetime from being treated as part of a new session.
The runtime does not yet implement production pairing or negotiated rekey.

## Directional evidence semantics

- A locally accepted UDP send is pending evidence, not delivery.
- An inbound heartbeat directly observed by this endpoint proves that inbound
  direction was working at the observation time.
- A missing heartbeat is emitted by the receiver only after the configured
  observation deadline. The report is sent as an authenticated UDP datagram
  over the independent reverse IP direction.
- A one-way classification requires one direction to be receiver-confirmed
  healthy and the other to have crossed the configured explicit missing-report
  failure threshold.
- A missing heartbeat means the scheduled application heartbeat was not
  observed before its deadline. It does not identify whether the cause was
  packet loss, congestion, a paused process, or a failed path.
- Authenticated reports may arrive out of order. They are retained within the
  sender's pending bound and applied only in original probe-sequence order.
- The runtime keeps a bounded 256-entry report outbox. Each report is sent up
  to 24 times (including the initial transmission) with 100/200/400/800 ms
  capped exponential retry spacing. If the acknowledgement-of-acknowledgement
  (ACK-of-ACK) is lost, the sender retries the original report and the receiver
  repeats the ACK without applying the outcome twice. The receiver retains a
  bounded 512-entry recent-report deduplication history.
- Retry exhaustion is not proof of packet loss. Unconfirmed sender work is
  eventually retired as Degraded rather than recorded as receiver-confirmed
  missing. A prolonged outage can outlast the finite retry budget; a future
  negotiated resynchronization protocol is still needed for guaranteed recovery
  after arbitrarily long outages.
- Directional evidence expires after three observation timeouts. Stale positive
  or negative evidence is shown as Degraded rather than asserted as current
  health/failure. Expiry and recovery are separate: a stale direction keeps a
  recovery latch, and requires the configured number of new positive
  confirmations before returning to Healthy. A fresh missing report can
  refresh negative evidence but cannot release that positive-recovery latch.
- The two-way TLS authentication gate registers its notification waiter before
  checking the authentication flags, avoiding a lost-wakeup race.

The runtime currently carries heartbeats and receipts, not application data,
audio, or video. It does not yet provide discovery, NAT traversal, relay
selection, path migration, browser support, offline-LAN certification,
certificate revocation, durable identity storage, production pairing, or a
security audit.

## Automated validation

On Linux with root privileges, iproute2, OpenSSL, and a built binary:

    cargo build --bin ares-peer
    sudo bash scripts/test-directional-packet-drop.sh
    bash scripts/test-auth-negative.sh

The namespace harness uses two network namespaces connected by a veth pair and
starts two independent peers. It exercises mirrored one-way loss, a
bidirectional blackhole, recovery, random loss, delay/jitter, reordering,
duplication, interface down/up, old-session restart refusal, and new-session
reprovisioning. CI results for the expanded scenarios are tracked per commit;
they are not a substitute for physical-device acceptance.

The negative-authentication script checks wrong peer pins and mutually
untrusted certificate chains. Unit tests check AEAD tampering, nonce-header
tampering, and exact datagram replay rejection after authentication.

For two physical devices and WAN-disconnected LAN validation, follow
[the real-device LAN test](real-device-lan-test.md). That test remains NOT RUN
until real endpoint logs and environment details are collected.
