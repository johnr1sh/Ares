package dev.ares.app

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager

/**
 * mDNS/DNS-SD discovery is deliberately only an endpoint hint. The Rust
 * mutual-TLS certificate pin remains the authority for peer identity.
 */
class AresDiscovery(
    context: Context,
    private val onPeerFound: (Peer) -> Unit
) {
    data class Peer(val name: String, val host: String, val port: Int, val role: String)

    private val appContext = context.applicationContext
    private val manager = appContext.getSystemService(NsdManager::class.java)
    private val wifi = appContext.getSystemService(WifiManager::class.java)
    private var multicastLock: WifiManager.MulticastLock? = null
    private var listener: NsdManager.DiscoveryListener? = null
    @Volatile private var running = false
    private val resolving = mutableSetOf<String>()
    private val resolved = mutableSetOf<String>()
    private val resolvedNames = mutableSetOf<String>()

    fun start() {
        if (listener != null) return
        running = true
        multicastLock = wifi?.createMulticastLock("ares-mdns-discovery")?.apply {
            setReferenceCounted(false)
            acquire()
        }
        val discovery = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) = Unit

            override fun onDiscoveryStopped(serviceType: String) = Unit

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!running || !serviceInfo.serviceType.contains(SERVICE_TYPE) ||
                    !serviceInfo.serviceName.startsWith("ARES-peer-", ignoreCase = true)
                ) return
                val key = serviceInfo.serviceName
                if (!resolving.add(key)) return
                runCatching {
                    manager.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                    override fun onResolveFailed(info: NsdServiceInfo, errorCode: Int) {
                        resolving.remove(key)
                    }

                    override fun onServiceResolved(info: NsdServiceInfo) {
                        resolving.remove(key)
                        if (!running) return
                        val address = info.host?.hostAddress ?: return
                        val role = info.attributes["ares-role"]?.toString(Charsets.UTF_8) ?: return
                        if (role !in setOf("a", "b") || info.port !in 1024..65535) return
                        val identity = address + ":" + info.port + ":" + role
                        if (resolved.add(identity) && resolvedNames.add(info.serviceName)) {
                            onPeerFound(Peer(info.serviceName, address, info.port, role))
                        }
                    }
                    })
                }.onFailure { resolving.remove(key) }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                resolving.remove(serviceInfo.serviceName)
                resolvedNames.remove(serviceInfo.serviceName)
                resolved.clear()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                stop()
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stop()
            }
        }
        listener = discovery
        manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, discovery)
    }

    fun stop() {
        running = false
        val active = listener
        listener = null
        if (active != null) runCatching { manager.stopServiceDiscovery(active) }
        resolving.clear()
        resolved.clear()
        resolvedNames.clear()
        multicastLock?.let { lock -> runCatching { if (lock.isHeld) lock.release() } }
        multicastLock = null
    }

    companion object {
        const val SERVICE_TYPE = "_ares._tcp."
    }
}
