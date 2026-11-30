# ARES native Android client

## Current scope

The Android app is a native Kotlin shell around the existing Rust `ares-peer`
runtime. A small Android JNI shared library links to the existing Rust core;
the communication engine stays in the core crate. The app imports one
role-specific credential bundle into app-private storage,
starts the mutual-TLS / AEAD-protected UDP heartbeat runtime, and displays the
independently measured A-to-B and B-to-A health states.

This is an Android client for the current reliability proof of concept. It is
not yet a general communications app: the runtime does not carry application
messages, audio, or video. mDNS endpoint discovery is implemented for an
already-active peer service, but it does not yet provide first-contact pairing
or dynamic peer-address updates. NAT traversal, relay, path migration, and
live TLS-exporter key rotation are not implemented.

The Rust runtime is hosted by an Android connected-device foreground service, so the peer session can continue when the Activity is backgrounded or the screen is locked. While a session is active, the service holds a partial CPU wake lock and (when Wi-Fi is the active network) a low-latency Wi-Fi lock so Android power management is less likely to suspend heartbeat processing during screen-off operation. This intentionally increases battery use; stopping or failing the session releases both locks. Android can still terminate the process under exceptional resource pressure or user force-stop; the service is not a substitute for process-death recovery or device-level acceptance testing.

## Build an APK with GitHub Actions

Push a commit to any branch, open a pull request against `main`, or run
**ARES Android** manually from the Actions tab. The workflow:

1. Runs Rust formatting, Clippy, and unit tests.
2. Cross-compiles the Rust library for Android ARM64, ARMv7, and x86_64.
3. Builds and lints the Android application, including the foreground service integration.
4. Publishes `ares-android-debug-apk` as a downloadable workflow artifact.

The APK is debug-signed for sideloading, not a Play Store release. A separate
release-signing workflow should be added with signing material stored only in
GitHub Actions secrets.

## Local build

Requirements: JDK 17+, Android SDK platform 37, Android NDK
`27.2.12479018`, Rust stable, and `cargo-ndk` 4.x. Install Gradle 9.3.1
(the minimum version for Android Gradle Plugin 9.1.1).

From the repository root:

    rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
    cargo install cargo-ndk --locked
    export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.2.12479018"
    export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
    cd android/native
    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 \
      -o ../app/src/main/jniLibs build --release
    cd ../..
    cd android
    gradle --no-daemon :app:assembleDebug

The APK is written to:

    android/app/build/outputs/apk/debug/app-debug.apk

## Create a private credential ZIP for each phone

On a trusted machine, provision a fresh pair of peer identities:

    bash scripts/provision-lan-pair.sh ares-lan-provisioning
    bash scripts/package-peer-bundle.sh a ares-lan-provisioning ares-a.peer.zip
    bash scripts/package-peer-bundle.sh b ares-lan-provisioning ares-b.peer.zip

Securely transfer `ares-a.peer.zip` to the phone configured as peer A and
`ares-b.peer.zip` to peer B. Each archive contains a private certificate key,
the expected peer fingerprint, and the shared session secret. Never send either
archive through a public channel, commit it to Git, upload it to a public file
host, or place it in shared storage.

Import the matching ZIP in ARES using Android's document picker. The app
validates the archive and copies its flat files into app-private internal
storage. It disables Android backup and does not export the imported material.
One bundle is accepted per app install so the nonce journal cannot be silently
replaced during a session.

A provisioned session is single-use after its first encrypted datagram. To
reconnect after using a bundle, generate a fresh pair on the trusted machine,
then clear ARES app data on both phones and import the corresponding new ZIPs.
Never reset or reuse an old nonce journal with the same session key and ID.

## Connect two devices on an offline LAN

1. Put both Android devices on the same Wi-Fi/LAN. Disable mobile data or the
   WAN uplink for the offline test if appropriate; the LAN must still route
   between the phones.
2. Import role A's ZIP on one phone and role B's ZIP on the other.
3. For initial connection, enter the other phone's LAN IP on both phones.
   The current Rust runtime requires a configured remote socket address before
   it can start; DNS-SD does not yet replace that first-contact configuration.
   Both peers use the same TCP and UDP port (default `41001`).
4. Start both peers. Once a peer has authenticated and entered monitoring,
   its foreground service advertises the active endpoint through DNS-SD/mDNS.
   **Find peers on this Wi-Fi** can then locate active peers; this is discovery
   support, not automatic pairing or a replacement for the initial IP setup. Wait for mutual TLS authentication and fresh
   receiver-confirmed heartbeat evidence.
6. Confirm both screens report `BidirectionalHealthy`, with A-to-B and B-to-A
   individually `Healthy`.

Android 17 (API 37) requires the `ACCESS_LOCAL_NETWORK` runtime permission for
apps targeting API 37 or higher. ARES requests it only when a LAN session is
started. The manifest declares the permission; older Android versions continue
to use the existing `INTERNET` permission behavior. If local-network access is
denied or revoked, the direct peer session cannot operate.

A successful APK build does not validate a real Wi-Fi access point, client
isolation, VLANs, device firewalls, or WAN-disconnected operation. Complete
the two-physical-device procedure in [the real-device LAN test](real-device-lan-test.md)
and retain both endpoint logs before claiming device-level LAN compatibility.

## Security and lifecycle notes

- The local private key, peer pin, session ID, nonce journal, and shared
  session key are stored in app-private internal storage.
- The app requests no contacts, location, microphone, or camera permission.
  Those features are not implemented. The foreground service uses Android's
  `connectedDevice` service type and a persistent low-importance notification.
- Local peer discovery uses Android DNS-SD/mDNS and advertises only the
  role and TCP endpoint. Discovery is an untrusted hint; the Rust mutual-TLS
  peer certificate pin remains the authentication authority. Manual IP entry
  remains available when multicast discovery is unavailable.
- The current core's out-of-band PSK and one-use nonce journal remain active.
  The transport-independent TLS-exporter session negotiation is not wired into
  the live runtime yet.
- Do not treat the APK as production-hardened. Platform-specific security
  audit, physical-device LAN validation, longer soak tests, audio/video
  transport, and background battery/lifecycle testing remain outstanding.
