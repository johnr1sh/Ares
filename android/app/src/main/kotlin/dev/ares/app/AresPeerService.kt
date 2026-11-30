package dev.ares.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.Manifest
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager

/**
 * Owns the Rust peer runtime independently of the Activity lifecycle.
 * Credential material is read from app-private storage and never placed in
 * an Intent, notification, log, or persistent preference.
 */
class AresPeerService : Service() {
    private val handler = Handler(Looper.getMainLooper())
    private var active = false
    private var lastPhase = ""
    private var advertisedPort = 0
    private var advertisedRole = ""
    private var registrationListener: NsdManager.RegistrationListener? = null
    private var registrationAttempted = false
    private var cpuWakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    private val monitor = object : Runnable {
        override fun run() {
            if (!active) return
            val status = runCatching { NativeAres.currentStatus() }.getOrDefault("phase=error\nerror=Native status unavailable")
            val phase = status.lineSequence()
                .firstOrNull { it.startsWith("phase=") }
                ?.substringAfter('=')
                .orEmpty()
            if (phase != lastPhase) {
                lastPhase = phase
                updateNotification(phase)
            }
            if (phase == "monitoring" && !registrationAttempted) {
                registerPeerService()
            }
            if (phase == "error" || phase == "stopped") {
                active = false
                unregisterPeerService()
                releaseSessionLocks()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }
            handler.postDelayed(this, 1500)
        }
    }

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                handler.removeCallbacks(monitor)
                active = false
                unregisterPeerService()
                runCatching { NativeAres.stopPeer() }
                releaseSessionLocks()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf(startId)
                return START_NOT_STICKY
            }
            ACTION_START -> startRuntime(intent)
            else -> {
                stopSelf(startId)
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startRuntime(intent: Intent) {
        if (active) return
        getSharedPreferences(PREFERENCES, MODE_PRIVATE).edit().remove(KEY_SERVICE_ERROR).apply()
        try {
            val initial = notification("Starting secure ARES peer…")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(
                    NOTIFICATION_ID,
                    initial,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
                )
            } else {
                startForeground(NOTIFICATION_ID, initial)
            }
            registrationAttempted = false
            val directory = intent.getStringExtra(EXTRA_DIRECTORY)
                ?: error("Missing private credential directory")
            val role = intent.getStringExtra(EXTRA_ROLE)
                ?: error("Missing peer role")
            val peerAddress = intent.getStringExtra(EXTRA_PEER_ADDRESS)
                ?: error("Missing peer address")
            val port = intent.getIntExtra(EXTRA_PORT, -1)
            require(port in 1024..65535) { "Invalid peer port" }
            require(role == "a" || role == "b") { "Invalid peer role" }

            val bundle = java.io.File(directory)
            require(bundle.isDirectory && bundle.canonicalFile.parentFile == filesDir.canonicalFile) {
                "Credential directory is not app-private storage"
            }
            val ca = java.io.File(bundle, "ca.der").readBytes()
            val certificate = java.io.File(bundle, "$role.der").readBytes()
            val privateKey = java.io.File(bundle, "$role-key.der").readBytes()
            val pin = java.io.File(bundle, "peer.pin").readText().trim()
            val sessionId = java.io.File(bundle, "session.id").readText().trim()
            val sessionKey = java.io.File(bundle, "session.key").readBytes()
            advertisedPort = port
            advertisedRole = role
            require(ca.isNotEmpty() && certificate.isNotEmpty() && privateKey.isNotEmpty())
            require(pin.matches(Regex("(?i)[0-9a-f]{64}")))
            require(sessionId.matches(Regex("(?i)[0-9a-f]{32}")))
            require(sessionKey.size == 32)
            require(java.io.File(bundle, "nonce.state").length() == 20L)

            acquireSessionLocks()
            val result = NativeAres.startPeer(
                bundle.absolutePath,
                role,
                "0.0.0.0:$port",
                peerAddress,
                ca,
                certificate,
                privateKey,
                pin,
                sessionId,
                sessionKey
            )
            check(result.startsWith("OK:")) { result.removePrefix("ERROR:").trim() }
            active = true
            lastPhase = "starting"
            updateNotification(lastPhase)
            handler.removeCallbacks(monitor)
            handler.post(monitor)
        } catch (error: Throwable) {
            active = false
            releaseSessionLocks()
            getSharedPreferences(PREFERENCES, MODE_PRIVATE).edit()
                .putString(KEY_SERVICE_ERROR, error.message ?: "Could not start the ARES foreground service")
                .apply()
            updateNotification("error")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /**
     * Keep the native heartbeat scheduler awake during an active foreground
     * session. A Wi-Fi lock is used only while Android reports Wi-Fi as the
     * active transport; the CPU lock is always paired with the session.
     */
    private fun acquireSessionLocks() {
        runCatching {
            val lock = getSystemService(PowerManager::class.java).newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK,
                "ARES:PeerSession"
            )
            lock.setReferenceCounted(false)
            lock.acquire()
            cpuWakeLock = lock
        }

        runCatching {
            val connectivity = getSystemService(ConnectivityManager::class.java)
            val network = connectivity.activeNetwork
            val onWifi = network?.let {
                connectivity.getNetworkCapabilities(it)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            } == true
            if (onWifi) {
                val manager = getSystemService(WifiManager::class.java)
                val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                val lock = manager.createWifiLock(mode, "ARES:PeerSession")
                lock.setReferenceCounted(false)
                lock.acquire()
                wifiLock = lock
            }
        }
    }

    private fun releaseSessionLocks() {
        wifiLock?.let { lock -> runCatching { if (lock.isHeld) lock.release() } }
        wifiLock = null
        cpuWakeLock?.let { lock -> runCatching { if (lock.isHeld) lock.release() } }
        cpuWakeLock = null
    }

    private fun registerPeerService() {
        registrationAttempted = true
        if (advertisedPort !in 1024..65535 || advertisedRole !in setOf("a", "b")) return
        val manager = getSystemService(NsdManager::class.java)
        val info = NsdServiceInfo().apply {
            serviceName = "ARES-peer-$advertisedRole"
            serviceType = AresDiscovery.SERVICE_TYPE
            port = advertisedPort
            setAttribute("ares-role", advertisedRole)
            setAttribute("ares-protocol", "0.1")
        }
        val registration = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(serviceInfo: NsdServiceInfo) = Unit
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                registrationListener = null
            }
            override fun onServiceUnregistered(serviceInfo: NsdServiceInfo) {
                registrationListener = null
            }
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                registrationListener = null
            }
        }
        registrationListener = registration
        runCatching { manager.registerService(info, NsdManager.PROTOCOL_DNS_SD, registration) }
            .onFailure { registrationListener = null }
    }

    private fun unregisterPeerService() {
        val manager = getSystemService(NsdManager::class.java)
        registrationListener?.let { listener ->
            runCatching { manager.unregisterService(listener) }
        }
        registrationListener = null
        registrationAttempted = false
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ARES peer connection",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps an active authenticated ARES peer session running."
                setShowBadge(false)
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun notification(message: String): Notification =
        Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("ARES peer session")
            .setContentText(message)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()

    private fun updateNotification(phase: String) {
        val message = when (phase) {
            "starting", "connecting" -> "Authenticating peer connection"
            "monitoring" -> "Secure peer session active"
            "stopping" -> "Stopping peer session"
            "error" -> "Peer session stopped; provision fresh credentials"
            "stopped" -> "Peer session stopped"
            else -> "ARES peer session"
        }
        if (
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        ) {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION_ID, notification(message))
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(monitor)
        unregisterPeerService()
        if (active) runCatching { NativeAres.stopPeer() }
        releaseSessionLocks()
        active = false
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val CHANNEL_ID = "ares_peer_session"
        private const val NOTIFICATION_ID = 41001
        private const val ACTION_START = "dev.ares.app.action.START"
        private const val ACTION_STOP = "dev.ares.app.action.STOP"
        private const val EXTRA_DIRECTORY = "bundle_directory"
        private const val EXTRA_ROLE = "peer_role"
        private const val EXTRA_PEER_ADDRESS = "peer_address"
        private const val EXTRA_PORT = "peer_port"
        const val PREFERENCES = "ares_runtime"
        const val KEY_SERVICE_ERROR = "service_error"

        fun start(context: android.content.Context, directory: String, role: String, peerAddress: String, port: Int) {
            val intent = Intent(context, AresPeerService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_DIRECTORY, directory)
                putExtra(EXTRA_ROLE, role)
                putExtra(EXTRA_PEER_ADDRESS, peerAddress)
                putExtra(EXTRA_PORT, port)
            }
            context.startForegroundService(intent)
        }

        fun stop(context: android.content.Context) {
            context.startService(Intent(context, AresPeerService::class.java).setAction(ACTION_STOP))
        }
    }
}
