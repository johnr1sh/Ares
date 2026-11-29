package dev.ares.app

/**
 * Thin JNI boundary to the Rust peer runtime. Session material is copied to
 * native memory for a running peer and is never passed to Android logs.
 */
object NativeAres {
    init {
        System.loadLibrary("ares_android_jni")
    }

    external fun startPeer(
        bundlePath: String,
        role: String,
        bindAddress: String,
        peerAddress: String,
        caDer: ByteArray,
        localCertificateDer: ByteArray,
        localPrivateKeyDer: ByteArray,
        peerSha256: String,
        sessionIdHex: String,
        sessionKey: ByteArray
    ): String

    external fun currentStatus(): String
    external fun stopPeer(): String
}
