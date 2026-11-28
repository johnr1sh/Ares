# ADR 0003: Negotiated session epochs and bounded report resynchronization

- Status: Protocol design accepted; transport integration in progress
- Date: 2026-11-28
- Decision owners: ARES maintainers

## Problem

The current native proof of concept provisions a shared PSK, fixed session ID, and one-use nonce journal out of band. It fails closed safely on restart, but requires manually reprovisioning both peers. Report retransmission is finite; after the retry budget, a missing early report can continue blocking later ordered reports. ARES needs a fresh cryptographic epoch on reconnect and a bounded repair mechanism for report gaps.

## Decision

A session epoch is negotiated over a mutually authenticated, pinned TLS control channel. The TLS exporter, not a long-lived shared PSK, supplies key material for that epoch.

### 1. Negotiation transcript

The initiator and acceptor exchange fixed-size, bounded SessionHello messages containing:
- peer role (A or B);
- minimum and maximum supported ARES protocol versions;
- capability bitset;
- maximum supported datagram size;
- 32-byte cryptographically random nonce.

The acceptor selects the highest common protocol version, the intersection of capabilities, and the smaller datagram ceiling (capped by the ARES maximum). Required control capabilities must be present. Both messages are canonicalized in A-then-B order. The session identifier is derived from the complete transcript and both random nonces.

The transcript itself is public and is not a traffic key. Once TLS identity verification and the complete negotiation have succeeded, both endpoints call the same TLS exporter label with the transcript hash as context. HKDF derives independent A→B and B→A keys per message kind from the exporter result. A Finished/key-confirmation exchange derived from the exporter is required before UDP traffic is enabled.

The TLS control connection must be fresh for every epoch. Do not persist exporter keys. Do not accept application/UDP traffic before negotiation and key confirmation complete.

### 2. Restart and epoch replacement

A new TLS handshake and fresh exporter produce new traffic keys and a new epoch identifier. Sequence numbers, replay windows, receipt ledgers, report history, and health evidence are scoped to that epoch and reset together. A datagram from an older epoch fails authentication under the new key and cannot advance the new replay window.

A transport reconnect does not itself establish a healthy data path. Both directions must again produce receiver-confirmed evidence before the session is BidirectionalHealthy.

### 3. Report resynchronization

The report sender keeps two separate bounded structures:
- a retry outbox for reports not yet acknowledged by ACK-of-ACK;
- a replay history retained after ACK-of-ACK, so a later gap request can be answered.

When the receiver has buffered a later report but still lacks the earliest expected sequence, it sends an authenticated, rate-limited resynchronization request naming the exact missing range. The peer returns the retained reports in original sequence order, each protected with a fresh datagram nonce. The receiver applies each report once and acknowledges it normally.

The request and replay range are bounded. The current primitive uses a 512-report history and a maximum replay batch of 64 records. If any requested report has expired or the request exceeds the maximum batch, the response is SESSION_EPOCH_REQUIRED. The peers establish a new authenticated epoch and reset the ordered ledger; they must not skip the gap, infer delivery, or fabricate a missing report.

This fallback resets health evidence to Unknown/Starting. It is safer than carrying an unprovable old health state into a new epoch. Operators and applications must be told that an epoch reset occurred.

## Security requirements

- Use OS-provided cryptographically secure randomness for nonces. Fail closed on RNG failure; never substitute time, process IDs, counters, or a non-cryptographic PRNG.
- Authenticate peer certificates and pins before negotiation.
- Bind protocol version range, selected version, roles, capability intersection, datagram ceiling, peer identities, and both nonces into the transcript.
- Derive traffic keys from the TLS exporter only after the TLS handshake has completed.
- Use distinct HKDF labels for each direction, message type, and handshake Finished key.
- Verify both Finished values before activating the UDP session.
- Keep replay windows per direction/session/key-space and update them only after AEAD authentication.
- Bound hello size, capability bits, resync ranges, report history, and retry queues.
- Never log exporter material, derived keys, private keys, or peer secrets.

## Current implementation boundary

The current branch now contains transport-independent primitives:
- fixed-size SessionHello codec and role/version/capability negotiation;
- canonical A-then-B transcript-derived session identifier;
- bounded ReportHistory retained separately from the report retry outbox;
- an ordered-ledger report_gap accessor that identifies the earliest unresolved sequence and highest already-buffered later report;
- resynchronization planning that returns either an ordered replay batch or RestartSession;
- a lifecycle guard for Dormant, Negotiating, Active, Resynchronizing, RestartRequired, and Closed states.

The runtime does **not yet** exchange these hellos over TLS, call the TLS exporter, perform Finished confirmation, send resynchronization request/response message types, or automatically replace an epoch. Those are the next integration tasks; the existing PSK/nonce-journal runtime remains active until the integrated replacement passes CI and fault injection.

## Validation required

1. Golden hello encoding/decoding and malformed-input tests.
2. Version overlap, no-overlap, required-capability, role confusion, capability intersection, and downgrade/transcript-binding tests.
3. Verify both TLS peers derive identical exporter material and reject altered/omitted Finished messages.
4. Verify reconnect yields a different epoch/key set and rejects delayed old-epoch datagrams.
5. Drop one report permanently while later reports arrive; verify request/replay repairs the gap exactly once.
6. Drop reports beyond the retained history; verify both peers enter a fresh epoch without advancing old ledger state.
7. Test resync request loss, duplicate requests, reordered replay batches, queue saturation, peer restart during resync, and full control-path outage.
8. Repeat all cases under Linux network namespaces and on two physical devices.

## References

- rustls TLS exporter API: https://docs.rs/rustls/latest/rustls/struct.ConnectionCommon.html
- Quinn QUIC: https://github.com/quinn-rs/quinn
- RFC 5705, Keying Material Exporters for TLS: https://www.rfc-editor.org/rfc/rfc5705.html
