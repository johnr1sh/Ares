# ADR 0002: Browser access, optional installation, and runtime transports

- Status: Accepted as the product direction; transport adapters remain to be implemented
- Date: 2026-11-28
- Decision owners: ARES maintainers

## Decision

ARES will be **browser-accessible by default and optionally installable**. Installation must not be required for ordinary access, and the product must not imply that an installed PWA has native socket or always-running background privileges.

The product has three intentionally distinct entry points:

1. **Browser/PWA:** zero-install entry through HTTPS. Users may optionally install the PWA for a home-screen/app-window experience and cached application shell.
2. **Native desktop/mobile client:** optional installation for system integration, durable background service behavior where the OS permits it, LAN discovery, and direct access to platform networking/device APIs.
3. **Browser-to-native companion (optional):** a local, authenticated bridge only where browser sandbox boundaries prevent a required capability. It must be explicit, local-only by default, and never silently open a broad unauthenticated localhost service.

The protocol and reliability engine remain transport-independent. Every runtime advertises capabilities and selects only a mutually supported set. A capability is not advertised as available until it has passed its platform acceptance tests.

## Browser transport boundary

- **WebRTC** is the browser's direct peer-to-peer path for audio/video and bidirectional data channels. It uses ICE connectivity checks and may require STUN or TURN when peers cannot form a direct path. TURN relays must be disclosed to users and included in cost/privacy controls.
- **WebTransport** is a browser-to-server HTTP/3 session providing reliable streams and unreliable datagrams. It is suitable for an ARES edge/gateway, rendezvous, or relay connection; it is not a browser API for arbitrary raw UDP sockets or a generic browser-to-browser P2P listener.
- **WebSocket/HTTPS** may be used for signaling and compatibility control, but must not be described as a peer-to-peer media transport.
- **PWA service workers** may cache the app shell and handle event-driven work, but are not an always-on daemon. Browser background execution, push, and synchronization vary by browser and operating system.

The native transport decision remains open. Quinn/QUIC is still the native candidate for authenticated reliable streams and bounded datagrams, subject to a runnable transport prototype. Browser WebRTC and native QUIC must share ARES message semantics and session capability negotiation, but their transport-level guarantees and metrics must be reported separately.

## User experience requirements

- Do not show an install prompt before the user has experienced a useful workflow. Installation stays optional.
- Do not require account creation for a direct local peer-to-peer session unless a specific feature actually needs an account.
- Show connection path explicitly: direct LAN, direct internet, or relayed. Include relay operator/region when applicable.
- Make microphone, camera, screen capture, notifications, and local companion access just-in-time permissions. Explain why each permission is needed.
- Show a clear offline state. A cached shell does not mean that peer signaling, remote accounts, or relay service are available offline.
- Provide a capability matrix instead of a vague "supported" badge: browser version, OS, direct/relay mode, background behavior, media, and data semantics.
- Preserve the core experience at narrow/mobile widths and provide accessible controls, keyboard navigation, captions, and text alternatives.

## Anticipated negative reactions and mitigations

These are product risks to test with users, not claims that user research has already been conducted.

| Likely objection | Mitigation |
|---|---|
| "Why install another app?" | Browser use works first; install is optional and offers concrete benefits only |
| "It stopped working when I switched apps or locked my phone" | State browser background limitations honestly; offer native client for persistent sessions where supported |
| "It says peer-to-peer but routes through a server" | Display direct vs relayed path and never hide TURN relay use |
| "It needs camera/microphone/local-network permissions before I know why" | Request permissions at the point of use with an explanation |
| "Offline mode is advertised but sign-in/relay stopped working" | Define offline capability per feature and test with WAN disconnected |
| "The browser and installed app behave differently" | Publish runtime capability differences and avoid parity claims before testing |
| "The connection drops on corporate/school Wi-Fi" | Provide diagnostics and an explicit relay fallback; do not claim every firewall/NAT can be traversed |

## Non-goals

- No custom raw UDP browser API or browser-specific transport shim.
- No mandatory install, mandatory account, or hidden relay fallback.
- No promise that PWA background execution survives OS suspension or browser termination.
- No promise that browser and native clients have identical capabilities.

## Validation required

1. Browser-only access with no install, on desktop and mobile.
2. PWA install/uninstall and app update without losing session state.
3. Test current Chrome, Edge, Firefox, Safari, Android browsers, and iOS Safari/PWA separately.
4. Direct WebRTC LAN, direct internet, TURN relay, and relay failure scenarios.
5. Browser tab background, screen lock, app switch, battery saver, and browser termination.
6. Permission denial/revocation, private browsing, restrictive enterprise policy, and captive portal.
7. WAN-disconnected LAN tests on physical devices, not only simulated network namespaces.
8. Verify user-visible direct/relay disclosure and measure connection completion, setup time, reconnect rate, battery, data usage, and failure rates.

## References

- MDN WebRTC API: https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API
- MDN WebRTC ICE/STUN/TURN protocols: https://developer.mozilla.org/en-US/docs/Web/API/WebRTC_API/Protocols
- MDN WebTransport: https://developer.mozilla.org/en-US/docs/Web/API/WebTransport_API
- MDN PWA installability: https://developer.mozilla.org/en-US/docs/Web/Progressive_web_apps/Guides/Making_PWAs_installable
- MDN PWA offline/background operation: https://developer.mozilla.org/en-US/docs/Web/Progressive_web_apps/Guides/Offline_and_background_operation
- RFC 8827, WebRTC Security Architecture: https://www.rfc-editor.org/rfc/rfc8827.html
