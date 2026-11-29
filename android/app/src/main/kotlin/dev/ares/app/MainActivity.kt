package dev.ares.app

import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.Inet4Address
import java.util.zip.ZipInputStream

private const val REQUEST_BUNDLE = 410
private const val REQUEST_LOCAL_NETWORK = 411
private const val REQUEST_POST_NOTIFICATIONS = 412
private const val LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"
private const val POST_NOTIFICATIONS_PERMISSION = "android.permission.POST_NOTIFICATIONS"
private const val MAX_BUNDLE_ENTRY_BYTES = 96 * 1024

private data class PeerBundle(
    val directory: File,
    val role: String,
    val caDer: ByteArray,
    val certificateDer: ByteArray,
    val privateKeyDer: ByteArray,
    val peerPin: String,
    val sessionId: String,
    val sessionKey: ByteArray
)

class MainActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private lateinit var summaryState: TextView
    private lateinit var phaseState: TextView
    private lateinit var aToBState: TextView
    private lateinit var bToAState: TextView
    private lateinit var bundleState: TextView
    private lateinit var peerAddress: EditText
    private lateinit var localAddressState: TextView
    private lateinit var peerPort: EditText
    private lateinit var importButton: Button
    private lateinit var discoverButton: Button
    private lateinit var startButton: Button
    private lateinit var stopButton: Button
    private var bundle: PeerBundle? = null
    private var nativeAvailable = false
    private var waitingForPermission = false
    private var waitingForDiscoveryPermission = false
    private var discovery: AresDiscovery? = null
    private val discoveredPeers = linkedMapOf<String, AresDiscovery.Peer>()
    private val discoveryTimeout = Runnable { showDiscoveredPeers() }

    private val pollStatus = object : Runnable {
        override fun run() {
            if (nativeAvailable) {
                try {
                    renderNativeStatus(NativeAres.currentStatus())
                } catch (error: Throwable) {
                    showRuntimeError(error.message ?: "Native status unavailable")
                }
            }
            handler.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.rgb(8, 13, 19)
        window.navigationBarColor = Color.rgb(8, 13, 19)
        window.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        buildInterface()
        try {
            NativeAres.currentStatus()
            nativeAvailable = true
        } catch (error: Throwable) {
            showRuntimeError("Native engine unavailable: " + (error.message ?: error.javaClass.simpleName))
        }
        bundle = loadBundle()
        renderBundleState()
        handler.post(pollStatus)
    }

    override fun onResume() {
        super.onResume()
        refreshLocalAddress()
        handler.removeCallbacks(pollStatus)
        handler.post(pollStatus)
    }

    override fun onPause() {
        handler.removeCallbacks(pollStatus)
        stopDiscovery()
        super.onPause()
    }

    override fun onDestroy() {
        handler.removeCallbacks(pollStatus)
        super.onDestroy()
    }

    private fun buildInterface() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            setBackgroundColor(Color.rgb(8, 13, 19))
        }
        val page = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(22), dp(26), dp(22), dp(30))
        }
        scroll.addView(page)
        setContentView(scroll)

        val top = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        top.addView(label("ARES", 17f, mint, true), LinearLayout.LayoutParams(0, -2, 1f))
        top.addView(pill("NATIVE CLIENT", mint))
        page.addView(top)

        page.addView(label("The network,\nwithout assumptions.", 31f, white, true).apply {
            setPadding(0, dp(34), 0, dp(12))
        })
        page.addView(label(
            "A local-first peer runtime with independent proof for each direction.",
            15f, muted
        ).apply { setPadding(0, 0, 0, dp(24)) })

        val statusCard = card(page)
        statusCard.addView(label("LIVE SESSION", 11f, muted, true))
        summaryState = label("SETUP REQUIRED", 23f, white, true).apply {
            setPadding(0, dp(10), 0, dp(4))
        }
        statusCard.addView(summaryState)
        phaseState = label("Import a peer bundle to begin.", 13f, muted)
        statusCard.addView(phaseState)
        statusCard.addView(spacer(16))
        statusCard.addView(divider())
        statusCard.addView(spacer(12))
        val aRow = directionRow("A  →  B", "UNKNOWN")
        aToBState = aRow.second
        statusCard.addView(aRow.first)
        statusCard.addView(spacer(8))
        val bRow = directionRow("B  →  A", "UNKNOWN")
        bToAState = bRow.second
        statusCard.addView(bRow.first)

        sectionTitle(page, "PEER CONNECTION")
        val connectionCard = card(page)
        connectionCard.addView(label("Peer LAN address", 12f, muted, true))
        peerAddress = input("", "Enter the other device's LAN IP")
        connectionCard.addView(peerAddress, fieldParams())
        connectionCard.addView(spacer(12))
        connectionCard.addView(label("TCP + UDP port", 12f, muted, true))
        peerPort = input("41001", "41001")
        peerPort.inputType = android.text.InputType.TYPE_CLASS_NUMBER
        connectionCard.addView(peerPort, fieldParams())
        connectionCard.addView(label(
            "Both peers use the same port. Enter the other phone's Wi-Fi/LAN IP, or discover an active ARES peer on this network.",
            12f, muted
        ).apply { setPadding(0, dp(12), 0, 0) })
        localAddressState = label(
            "This phone's Wi-Fi IP: checking…",
            12f, mint, true
        ).apply {
            setPadding(dp(12), dp(12), dp(12), dp(12))
            background = rounded(surfaceAlt, 12, line)
            setOnClickListener { copyLocalAddress() }
        }
        connectionCard.addView(localAddressState, fullWidthParams().apply { topMargin = dp(12) })
        discoverButton = actionButton("Find peers on this Wi-Fi", false)
        connectionCard.addView(discoverButton, fullWidthParams().apply { topMargin = dp(12) })
        discoverButton.setOnClickListener { requestLanPermissionThenDiscover() }

        sectionTitle(page, "DEVICE IDENTITY")
        val identityCard = card(page)
        bundleState = label("No peer bundle imported", 14f, white, true)
        identityCard.addView(bundleState)
        identityCard.addView(spacer(8))
        identityCard.addView(label(
            "Import the role-specific ZIP created by scripts/package-peer-bundle.sh. Its private key and session secret stay inside this app's private storage.",
            12f, muted
        ))
        importButton = actionButton("Import peer bundle", false)
        identityCard.addView(importButton, fullWidthParams())
        importButton.setOnClickListener { openBundlePicker() }

        startButton = actionButton("Start secure peer session", true)
        page.addView(startButton, fullWidthParams().apply { topMargin = dp(20) })
        startButton.setOnClickListener { requestLanPermissionThenStart() }

        stopButton = actionButton("Stop session", false)
        page.addView(stopButton, fullWidthParams().apply { topMargin = dp(10) })
        stopButton.isEnabled = false
        stopButton.alpha = 0.45f
        stopButton.setOnClickListener {
            AresPeerService.stop(this)
            phaseState.text = "Stopping peer runtime…"
            stopButton.isEnabled = false
            stopButton.alpha = 0.45f
            startButton.isEnabled = false
            startButton.alpha = 0.45f
        }

        page.addView(label(
            "CORE 0.1  •  MUTUAL TLS  •  AEAD UDP  •  DIRECTIONAL HEALTH",
            10f, muted, true
        ).apply {
            gravity = Gravity.CENTER
            setPadding(0, dp(26), 0, 0)
        })
        page.addView(label(
            "Reliability test client only. Messaging, audio/video, NAT traversal, automatic first-contact pairing, and process-death recovery are not implemented.",
            11f, muted
        ).apply {
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(8), dp(8), 0)
        })
    }

    private fun card(parent: LinearLayout): LinearLayout {
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(17), dp(17), dp(17), dp(17))
            background = rounded(surface, 18, line)
        }
        parent.addView(container, LinearLayout.LayoutParams(-1, -2).apply {
            bottomMargin = dp(4)
        })
        return container
    }

    private fun sectionTitle(parent: LinearLayout, title: String) {
        parent.addView(label(title, 11f, mint, true).apply {
            setPadding(2, dp(25), 0, dp(10))
        })
    }

    private fun directionRow(direction: String, initial: String): Pair<View, TextView> {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        row.addView(label(direction, 13f, white, true), LinearLayout.LayoutParams(0, -2, 1f))
        val state = label(initial, 12f, muted, true)
        row.addView(state)
        return row to state
    }

    private fun label(value: String, size: Float, color: Int, bold: Boolean = false): TextView =
        TextView(this).apply {
            text = value
            textSize = size
            setTextColor(color)
            if (bold) typeface = Typeface.create("sans-serif", Typeface.BOLD)
            includeFontPadding = false
        }

    private fun pill(value: String, color: Int): TextView =
        label(value, 10f, color, true).apply {
            setPadding(dp(10), dp(7), dp(10), dp(7))
            background = rounded(surfaceAlt, 30, line)
        }

    private fun input(value: String, hint: String): EditText =
        EditText(this).apply {
            setText(value)
            this.hint = hint
            textSize = 15f
            setTextColor(white)
            setHintTextColor(muted)
            setSingleLine(true)
            setPadding(dp(13), dp(11), dp(13), dp(11))
            background = rounded(surfaceAlt, 12, line)
        }

    private fun actionButton(value: String, primary: Boolean): Button =
        Button(this).apply {
            text = value
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.create("sans-serif", Typeface.BOLD)
            setTextColor(if (primary) Color.rgb(8, 24, 22) else white)
            background = rounded(if (primary) mint else surfaceAlt, 14, if (primary) mint else line)
            stateListAnimator = null
            minimumHeight = dp(52)
            setPadding(dp(14), dp(8), dp(14), dp(8))
        }

    private fun rounded(fill: Int, radius: Int, stroke: Int): GradientDrawable =
        GradientDrawable().apply {
            setColor(fill)
            cornerRadius = dp(radius).toFloat()
            setStroke(dp(1), stroke)
        }

    private fun divider(): View = View(this).apply {
        setBackgroundColor(line)
        layoutParams = LinearLayout.LayoutParams(-1, dp(1))
    }

    private fun spacer(height: Int): View = View(this).apply {
        layoutParams = LinearLayout.LayoutParams(1, dp(height))
    }

    private fun fieldParams() = LinearLayout.LayoutParams(-1, dp(50))
    private fun fullWidthParams() = LinearLayout.LayoutParams(-1, dp(54))
    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    private fun refreshLocalAddress() {
        val connectivity = getSystemService(ConnectivityManager::class.java)
        val wifiNetwork = connectivity.allNetworks.firstOrNull { network ->
            connectivity.getNetworkCapabilities(network)?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        }
        val network = wifiNetwork ?: connectivity.activeNetwork
        val addresses = network?.let { connectivity.getLinkProperties(it)?.linkAddresses }
            ?.map { it.address }
            ?.filter { !it.isLoopbackAddress && !it.isLinkLocalAddress }
            .orEmpty()
        val address = addresses.filterIsInstance<Inet4Address>().firstOrNull()
            ?: addresses.firstOrNull()
        localAddressState.text = if (address == null || wifiNetwork == null) {
            "This phone's Wi-Fi IP: unavailable\nConnect to the same Wi-Fi as the other phone"
        } else {
            "THIS PHONE'S WI-FI IP\n" + address.hostAddress + "\nTap to copy"
        }
        localAddressState.tag = address?.hostAddress
        localAddressState.isEnabled = address != null
        localAddressState.alpha = if (address != null) 1f else 0.75f
    }

    private fun copyLocalAddress() {
        val address = localAddressState.tag as? String ?: return
        val clipboard = getSystemService(ClipboardManager::class.java)
        clipboard.setPrimaryClip(ClipData.newPlainText("ARES LAN address", address))
        toast("This phone's LAN address copied")
    }

    private fun openBundlePicker() {
        if (File(filesDir, "ares-bundle").exists()) {
            toast("This app install already has a bundle. Clear app data before provisioning a fresh session.")
            return
        }
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "application/zip"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/zip", "application/octet-stream"))
        }
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_BUNDLE)
    }

    @Deprecated("Uses the platform document picker for compatibility with older Android releases")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_BUNDLE || resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        try {
            importBundle(uri)
            bundle = loadBundle()
            renderBundleState()
            toast("Peer bundle imported into private app storage")
        } catch (error: Exception) {
            toast(error.message ?: "Could not import peer bundle")
        }
    }

    private fun importBundle(uri: Uri) {
        check(!File(filesDir, "ares-bundle").exists()) {
            "A peer bundle is already installed. Clear app data before importing a freshly provisioned session."
        }
        val entries = linkedMapOf<String, ByteArray>()
        val allowed = setOf(
            "ca.der", "a.der", "a-key.der", "b.der", "b-key.der",
            "peer.pin", "session.id", "session.key", "nonce.state", "peer.role"
        )
        contentResolver.openInputStream(uri)?.use { input ->
            ZipInputStream(input).use { zip ->
                while (true) {
                    val entry = zip.nextEntry ?: break
                    check(!entry.isDirectory) { "Credential ZIP must contain flat files only" }
                    val name = entry.name
                    check(!name.contains('/') && !name.contains('\\') && name !in setOf(".", "..")) {
                        "Credential ZIP contains an unsafe path"
                    }
                    check(name in allowed) { "Unexpected item in credential ZIP: $name" }
                    check(!entries.containsKey(name)) { "Credential ZIP contains a duplicate file" }
                    entries[name] = readBounded(zip, MAX_BUNDLE_ENTRY_BYTES)
                    zip.closeEntry()
                }
            }
        } ?: error("Could not open selected ZIP")

        val role = entries["peer.role"]?.toString(Charsets.UTF_8)?.trim()
            ?: error("Missing peer.role")
        check(role == "a" || role == "b") { "Invalid peer role" }
        val pin = entries["peer.pin"]?.toString(Charsets.UTF_8)?.trim()
            ?: error("Missing peer pin")
        val sessionId = entries["session.id"]?.toString(Charsets.UTF_8)?.trim()
            ?: error("Missing session ID")
        check(pin.matches(Regex("(?i)[0-9a-f]{64}"))) { "Peer pin must be 64 hexadecimal characters" }
        check(sessionId.matches(Regex("(?i)[0-9a-f]{32}"))) { "Session ID must be 32 hexadecimal characters" }
        check(entries["session.key"]?.size == 32) { "Session key must be exactly 32 bytes" }
        check(entries["nonce.state"]?.size == 20) { "Nonce journal has an invalid size" }
        check(entries["ca.der"]?.isNotEmpty() == true) { "Missing CA certificate" }
        check(entries["$role.der"]?.isNotEmpty() == true) { "Missing local certificate for role $role" }
        check(entries["$role-key.der"]?.isNotEmpty() == true) { "Missing local private key for role $role" }
        check(entries.size == 8) { "Credential ZIP contains an incomplete or extra file" }

        val destination = File(filesDir, "ares-bundle")
        val pending = File(filesDir, "ares-bundle.pending")
        pending.deleteRecursively()
        check(pending.mkdirs()) { "Could not create private credential storage" }
        try {
            entries.forEach { (name, bytes) -> File(pending, name).writeBytes(bytes) }
            check(pending.renameTo(destination)) { "Could not finalize private credential storage" }
        } catch (error: Exception) {
            pending.deleteRecursively()
            throw error
        }
    }

    private fun readBounded(zip: ZipInputStream, maximum: Int): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        var total = 0
        while (true) {
            val read = zip.read(buffer)
            if (read < 0) break
            total += read
            check(total <= maximum) { "Credential file exceeds the allowed size" }
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }

    private fun loadBundle(): PeerBundle? {
        return try {
            val directory = File(filesDir, "ares-bundle")
            if (!directory.isDirectory) return null
            val role = File(directory, "peer.role").readText().trim()
            if (role != "a" && role != "b") return null
            val pin = File(directory, "peer.pin").readText().trim()
            val sessionId = File(directory, "session.id").readText().trim()
            val key = File(directory, "session.key").readBytes()
            if (!pin.matches(Regex("(?i)[0-9a-f]{64}"))) return null
            if (!sessionId.matches(Regex("(?i)[0-9a-f]{32}")) || key.size != 32) return null
            val nonce = File(directory, "nonce.state")
            if (!nonce.isFile || nonce.length() != 20L) return null
            PeerBundle(
                directory, role,
                File(directory, "ca.der").readBytes(),
                File(directory, "$role.der").readBytes(),
                File(directory, "$role-key.der").readBytes(),
                pin, sessionId, key
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun renderBundleState() {
        val current = bundle
        if (current == null) {
            bundleState.text = "No peer bundle imported"
            importButton.isEnabled = !File(filesDir, "ares-bundle").exists()
            importButton.alpha = if (importButton.isEnabled) 1f else 0.45f
        } else {
            bundleState.text = "ROLE " + current.role.uppercase() + "  •  PRIVATE BUNDLE INSTALLED"
            importButton.text = "Identity imported"
            importButton.isEnabled = false
            importButton.alpha = 0.45f
        }
        startButton.isEnabled = current != null && nativeAvailable
        startButton.alpha = if (startButton.isEnabled) 1f else 0.45f
    }

    private fun requestLanPermissionThenDiscover() {
        if (Build.VERSION.SDK_INT >= 37 &&
            checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED
        ) {
            waitingForDiscoveryPermission = true
            AlertDialog.Builder(this)
                .setTitle("Allow local network discovery")
                .setMessage("ARES uses local DNS-SD discovery to find peers advertising an ARES TCP endpoint. Discovery results are untrusted hints; mutual TLS and the imported certificate pin still authenticate the peer.")
                .setNegativeButton("Not now", null)
                .setPositiveButton("Continue") { _, _ ->
                    requestPermissions(arrayOf(LOCAL_NETWORK_PERMISSION), REQUEST_LOCAL_NETWORK)
                }
                .show()
            return
        }
        findPeers()
    }

    private fun findPeers() {
        stopDiscovery()
        discoveredPeers.clear()
        try {
            discovery = AresDiscovery(this) { peer ->
                runOnUiThread {
                    if (bundle == null || peer.role != bundle?.role) {
                        discoveredPeers[peer.host + ":" + peer.port] = peer
                    }
                }
            }.also { it.start() }
            toast("Looking for ARES peers on this Wi-Fi…")
            handler.postDelayed(discoveryTimeout, 6000)
        } catch (error: Throwable) {
            stopDiscovery()
            showRuntimeError("Local peer discovery failed: " + (error.message ?: error.javaClass.simpleName))
        }
    }

    private fun showDiscoveredPeers() {
        val peers = discoveredPeers.values.toList()
        stopDiscovery()
        if (peers.isEmpty()) {
            toast("No active ARES peers found. Both devices must be on the same LAN and the other peer must be running.")
            return
        }
        val labels = peers.map { peer ->
            peer.name + " • role " + peer.role.uppercase() + " • " + peer.host + ":" + peer.port
        }.toTypedArray()
        AlertDialog.Builder(this)
            .setTitle("Choose an ARES peer")
            .setItems(labels) { _, which ->
                val peer = peers[which]
                peerAddress.setText(peer.host)
                peerPort.setText(peer.port.toString())
                toast("Peer address selected. TLS pin verification still applies.")
            }
            .setNegativeButton("Cancel", null)
            .show()
    }

    private fun stopDiscovery() {
        handler.removeCallbacks(discoveryTimeout)
        discovery?.stop()
        discovery = null
    }

    private fun requestLanPermissionThenStart() {
        if (bundle == null) {
            toast("Import the role-specific credential ZIP first")
            return
        }
        if (!nativeAvailable) {
            toast("The native engine could not be loaded")
            return
        }
        if (Build.VERSION.SDK_INT >= 37 &&
            checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED
        ) {
            waitingForPermission = true
            AlertDialog.Builder(this)
                .setTitle("Allow local network access")
                .setMessage("ARES needs direct LAN access to authenticate and exchange encrypted heartbeat packets with your selected peer. It does not scan the network.")
                .setNegativeButton("Not now", null)
                .setPositiveButton("Continue") { _, _ ->
                    requestPermissions(arrayOf(LOCAL_NETWORK_PERMISSION), REQUEST_LOCAL_NETWORK)
                }
                .show()
            return
        }
        requestNotificationPermissionThenStart()
    }

    private fun requestNotificationPermissionThenStart() {
        if (
            Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU ||
            checkSelfPermission(POST_NOTIFICATIONS_PERMISSION) == PackageManager.PERMISSION_GRANTED
        ) {
            startPeer()
            return
        }

        AlertDialog.Builder(this)
            .setTitle("Allow session notifications")
            .setMessage(
                "ARES uses an ongoing notification while a secure peer session is active. " +
                    "Android can still run the foreground service if you decline, but its notification " +
                    "may only appear in the system's active-apps view."
            )
            .setNegativeButton("Continue without notifications") { _, _ -> startPeer() }
            .setPositiveButton("Allow notifications") { _, _ ->
                requestPermissions(
                    arrayOf(POST_NOTIFICATIONS_PERMISSION),
                    REQUEST_POST_NOTIFICATIONS
                )
            }
            .show()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)

        if (requestCode == REQUEST_POST_NOTIFICATIONS) {
            if (grantResults.firstOrNull() != PackageManager.PERMISSION_GRANTED) {
                toast("Notification permission denied. The peer session will still run; its ongoing notification may be less visible.")
            }
            startPeer()
            return
        }

        if (requestCode == REQUEST_LOCAL_NETWORK &&
            (waitingForPermission || waitingForDiscoveryPermission)
        ) {
            val discoverAfterGrant = waitingForDiscoveryPermission
            waitingForPermission = false
            waitingForDiscoveryPermission = false
            if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
                if (discoverAfterGrant) findPeers() else requestNotificationPermissionThenStart()
            } else {
                showRuntimeError("Local network permission is required for direct peer sessions and discovery.")
            }
        }
    }

    private fun isIpLiteral(value: String): Boolean {
        if (value.contains(':')) {
            return runCatching {
                java.net.InetAddress.getByName(value) is java.net.Inet6Address
            }.getOrDefault(false)
        }
        val octets = value.split('.')
        return octets.size == 4 && octets.all { part ->
            part.isNotEmpty() && part.all(Char::isDigit) &&
                part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    private fun startPeer() {
        val current = bundle ?: return
        val host = peerAddress.text.toString().trim()
        val port = peerPort.text.toString().trim().toIntOrNull()
        if (host.isBlank() || host.any { it.isWhitespace() }) {
            toast("Enter the peer's LAN IP address")
            return
        }
        if (!isIpLiteral(host)) {
            toast("Enter a valid IPv4 or IPv6 address, not the router name or a website")
            return
        }
        val ownAddress = localAddressState.tag as? String
        if (ownAddress != null && host.trim('[', ']') == ownAddress) {
            toast("That is this phone's IP. Enter the other phone's Wi-Fi IP.")
            return
        }
        if (port == null || port !in 1024..65535) {
            toast("Enter a valid port between 1024 and 65535")
            return
        }
        val address = if (host.contains(':') && !host.startsWith('[')) "[$host]:$port" else "$host:$port"
        try {
            AresPeerService.start(
                this,
                current.directory.absolutePath,
                current.role,
                address,
                port
            )
            phaseState.text = "Starting foreground peer service…"
            stopButton.isEnabled = true
            stopButton.alpha = 1f
            startButton.isEnabled = false
            startButton.alpha = 0.45f
        } catch (error: Throwable) {
            showRuntimeError(error.message ?: "Could not start peer")
        }
    }

    private fun renderNativeStatus(wire: String) {
        val values = wire.lineSequence().mapNotNull { line ->
            val split = line.indexOf('=')
            if (split <= 0) null else line.substring(0, split) to line.substring(split + 1)
        }.toMap()
        val phase = values["phase"] ?: "idle"
        val serviceError = getSharedPreferences(AresPeerService.PREFERENCES, MODE_PRIVATE)
            .getString(AresPeerService.KEY_SERVICE_ERROR, null)
        val session = values["session"] ?: "Unknown"
        val a = values["a_to_b"] ?: "Unknown"
        val b = values["b_to_a"] ?: "Unknown"
        val error = values["error"].orEmpty()

        phaseState.text = when (phase) {
            "starting" -> "Starting native peer runtime…"
            "connecting" -> error.ifBlank { "Connecting to the peer and authenticating both TLS directions" }
            "monitoring" -> error.ifBlank { "Secure channel established • waiting for fresh delivery proof" }
            "stopping" -> "Stopping peer runtime…"
            "stopped" -> "Session stopped • provision a fresh session before reconnecting"
            "error" -> error.ifBlank { "Native runtime error" }
            else -> serviceError ?: if (bundle == null) "Import the matching A/B credential ZIP to continue." else "Enter the other phone's LAN IP, then start both peers."
        }
        summaryState.text = when (session) {
            "BidirectionalHealthy" -> "TWO-WAY HEALTHY"
            "OneWay" -> "ONE-WAY ONLY"
            "Unavailable" -> "UNAVAILABLE"
            "Degraded" -> "DEGRADED"
            "Closed" -> "CLOSED"
            "Starting" -> "STARTING"
            else -> "NOT YET PROVEN"
        }
        summaryState.setTextColor(if (session == "BidirectionalHealthy") mint else white)
        aToBState.text = a.uppercase()
        bToAState.text = b.uppercase()
        aToBState.setTextColor(stateColor(a))
        bToAState.setTextColor(stateColor(b))
        when (phase) {
            "starting", "connecting", "monitoring" -> {
                startButton.isEnabled = false
                startButton.alpha = 0.45f
                stopButton.isEnabled = true
                stopButton.alpha = 1f
            }
            "stopping", "stopped", "error" -> {
                stopButton.isEnabled = false
                stopButton.alpha = 0.45f
                // A session may have consumed its nonce journal before failing.
                // Never retry the same provisioned session after runtime startup.
                startButton.isEnabled = false
                startButton.alpha = 0.45f
            }
            else -> {
                val canStart = bundle != null && nativeAvailable && serviceError == null
                startButton.isEnabled = canStart
                startButton.alpha = if (canStart) 1f else 0.45f
                stopButton.isEnabled = false
                stopButton.alpha = 0.45f
            }
        }
    }

    private fun stateColor(state: String): Int = when (state) {
        "Healthy" -> mint
        "Failed", "Closed" -> Color.rgb(255, 112, 112)
        "Degraded", "Recovering" -> Color.rgb(255, 195, 94)
        else -> muted
    }

    private fun showRuntimeError(message: String) {
        phaseState.text = message
        summaryState.text = "NOT YET PROVEN"
        summaryState.setTextColor(white)
        toast(message)
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    companion object {
        private val white = Color.rgb(237, 244, 247)
        private val muted = Color.rgb(137, 154, 166)
        private val mint = Color.rgb(111, 231, 196)
        private val surface = Color.rgb(17, 26, 36)
        private val surfaceAlt = Color.rgb(25, 37, 50)
        private val line = Color.rgb(43, 59, 73)
    }
}
