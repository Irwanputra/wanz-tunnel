package id.wanz.tunnel

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/**
 * Satu konfigurasi server/tunnel.
 *
 * transport: ssh | tls | ws | wss
 * vpn: selalu true (mode tunggal, seperti HTTP Custom); false tidak lagi dipakai
 *
 * Opsi tambahan (gaya HTTP Custom):
 * - autoPing / pingInterval / pingTarget : ping berkala saat terhubung
 * - autoReconnect                        : sambung ulang otomatis saat putus
 * - onlyMobileData                       : tolak koneksi saat memakai Wi-Fi
 * - blockRoot                            : tolak koneksi bila perangkat ter-root
 * - mappedDns / dnsServer                : DNS lewat tunnel atau DNS kustom
 * - slowdns*                             : jalur SSH lewat terowongan DNS
 */
data class Profile(
    var id: Long = 0,
    var name: String = "Server 1",
    var host: String = "",
    var port: Int = 22,
    var user: String = "",
    var pass: String = "",
    var proxy: String = "",
    var payload: String = "",
    /** Kotak "Pakai payload" di layar utama; teks payload tetap disimpan. */
    var usePayload: Boolean = true,
    var socksPort: Int = 1080,
    // Mode tunggal: selalu VPN. Field disimpan hanya untuk kompatibilitas
    // config lama; nilai false dibaca ulang sebagai true.
    var vpn: Boolean = true,
    var transport: String = "ssh",
    var sni: String = "",
    var wsPath: String = "/",
    var wsHost: String = "",
    var strictTls: Boolean = true,
    var autoPing: Boolean = true,
    var pingInterval: Int = 10,
    var pingTarget: String = "1.1.1.1:443",
    var autoReconnect: Boolean = true,
    // Pengawas koneksi gaya HTTP Custom 8.x: ping gagal beruntun → koneksi
    // direset, lalu disambung ulang dengan jeda tetap sampai batas percobaan.
    /** Batas waktu tiap ping (detik). */
    var pingTimeoutSec: Int = 5,
    /** Ping gagal berturut sebanyak ini → koneksi direset. */
    var pingFailReset: Int = 3,
    /** URL uji internet lewat tunnel; kosong = ping TCP ke pingTarget. */
    var pingUrl: String = "",
    /** Jeda sebelum tiap percobaan sambung ulang (detik). */
    var reconnectDelaySec: Int = 5,
    /** Batas percobaan sambung ulang; 0 = tanpa batas. */
    var maxReconnect: Int = 0,
    /** Interval SSH keep-alive (detik); 0 = nonaktif. */
    var sshKeepAliveSec: Int = 30,
    var onlyMobileData: Boolean = false,
    var blockRoot: Boolean = false,
    var mappedDns: Boolean = true,
    var dnsServer: String = "1.1.1.1",
    // SlowDNS (gaya HTTP Custom): SSH disalurkan lewat terowongan DNS
    // (dnstt). resolver/domain/pubkey milik server SlowDNS; type memilih
    // tipe record query: AUTO, NULL, TXT, CNAME, MX, NS, atau SRV.
    var slowdns: Boolean = false,
    var slowdnsResolver: String = "8.8.8.8",
    var slowdnsDomain: String = "",
    var slowdnsPubkey: String = "",
    var slowdnsType: String = SlowDns.TYPE_AUTO,
    // Pengaturan lanjutan (gaya HTTP Custom); 0 = default pustaka.
    // QNAME/EDNS membatasi ukuran nama & jawaban agar lolos jaringan;
    // window mengatur jendela KCP.
    var slowdnsQname: Int = 0,
    var slowdnsEdns: Int = 0,
    var slowdnsWindow: Int = 0,
    // Gaya HTTP Custom: jumlah sesi paralel, login terpisah per sesi, dan
    // kalibrasi batas QNAME/EDNS0 sebelum menyambung.
    var slowdnsSessions: Int = 1,
    var slowdnsMultiLogin: Boolean = false,
    var slowdnsCalibrate: Boolean = true,
    // SlowDNS 8.1.15 — Pemeriksa Jalur DNS (Diagnostics). BUKAN toggle
    // HCR (string hcr_calibration_* itu transport SSH terpisah): nilai ini
    // diteruskan ke argumen diagnostics Go, yang mengaktifkan pemeriksaan
    // jalur DNS — uji ukuran Type, QNAME, dan respons DNS dengan data
    // dummy (2 sampel per ukuran; verifikasi dua arah). Verifikasi ukuran
    // penuh butuh flag -diagnostics aktif di server tujuan. Ini BUKAN tes
    // kecepatan dan BUKAN cek identitas server. Field + key JSON
    // "slowdnsDiagnostics" dipertahankan apa adanya agar profil lama yang
    // sudah menyimpan nilai ini tetap terbaca (default false).
    var slowdnsDiagnostics: Boolean = false
)

class ProfileStore(context: Context) {
    private val prefs = context.getSharedPreferences("cfg", Context.MODE_PRIVATE)

    fun load(): MutableList<Profile> {
        val raw = prefs.getString(KEY_PROFILES, null)
        if (!raw.isNullOrBlank()) {
            try {
                val arr = JSONArray(raw)
                val list = ArrayList<Profile>(arr.length())
                for (i in 0 until arr.length()) {
                    list.add(fromJson(arr.getJSONObject(i)))
                }
                if (list.isNotEmpty()) return list
            } catch (_: Exception) {
                // File lama/rusak: jatuh ke migrasi di bawah.
            }
        }
        return mutableListOf(migrateLegacy())
    }

    fun save(profiles: List<Profile>, activeId: Long) {
        val arr = JSONArray()
        profiles.forEach { arr.put(toJson(it)) }
        prefs.edit()
            .putString(KEY_PROFILES, arr.toString())
            .putLong(KEY_ACTIVE, activeId)
            .apply()
    }

    fun activeId(): Long = prefs.getLong(KEY_ACTIVE, 0L)

    fun get(id: Long): Profile {
        val list = load()
        return list.firstOrNull { it.id == id } ?: list.first()
    }

    private fun migrateLegacy(): Profile {
        fun str(k: String) = prefs.getString(k, "") ?: ""
        return Profile(
            id = 1,
            name = "Server 1",
            host = str("host"),
            port = str("port").toIntOrNull() ?: 22,
            user = str("user"),
            pass = str("pass"),
            proxy = str("proxy"),
            payload = str("payload"),
            socksPort = 1080,
            vpn = true,
            transport = "ssh"
        )
    }

    companion object {
        private const val KEY_PROFILES = "profiles"
        private const val KEY_ACTIVE = "activeProfile"

        /** Profil → JSON (internal agar bisa diuji tanpa Context). */
        internal fun toJson(p: Profile) = JSONObject().apply {
            put("id", p.id)
            put("name", p.name)
            put("host", p.host)
            put("port", p.port)
            put("user", p.user)
            put("pass", p.pass)
            put("proxy", p.proxy)
            put("payload", p.payload)
            put("usePayload", p.usePayload)
            put("socksPort", p.socksPort)
            put("vpn", p.vpn)
            put("transport", p.transport)
            put("sni", p.sni)
            put("wsPath", p.wsPath)
            put("wsHost", p.wsHost)
            put("strictTls", p.strictTls)
            put("autoPing", p.autoPing)
            put("pingInterval", p.pingInterval)
            put("pingTarget", p.pingTarget)
            put("autoReconnect", p.autoReconnect)
            put("pingTimeoutSec", p.pingTimeoutSec)
            put("pingFailReset", p.pingFailReset)
            put("pingUrl", p.pingUrl)
            put("reconnectDelaySec", p.reconnectDelaySec)
            put("maxReconnect", p.maxReconnect)
            put("sshKeepAliveSec", p.sshKeepAliveSec)
            put("onlyMobileData", p.onlyMobileData)
            put("blockRoot", p.blockRoot)
            put("mappedDns", p.mappedDns)
            put("dnsServer", p.dnsServer)
            put("slowdns", p.slowdns)
            put("slowdnsResolver", p.slowdnsResolver)
            put("slowdnsDomain", p.slowdnsDomain)
            put("slowdnsPubkey", p.slowdnsPubkey)
            put("slowdnsType", p.slowdnsType)
            put("slowdnsQname", p.slowdnsQname)
            put("slowdnsEdns", p.slowdnsEdns)
            put("slowdnsWindow", p.slowdnsWindow)
            put("slowdnsSessions", p.slowdnsSessions)
            put("slowdnsMultiLogin", p.slowdnsMultiLogin)
            put("slowdnsCalibrate", p.slowdnsCalibrate)
            put("slowdnsDiagnostics", p.slowdnsDiagnostics)
        }

        /** JSON → Profil (internal agar bisa diuji tanpa Context). */
        internal fun fromJson(o: JSONObject) = Profile(
            id = o.optLong("id", 0L),
            name = o.optString("name", "Server"),
            host = o.optString("host", ""),
            port = o.optInt("port", 22),
            user = o.optString("user", ""),
            pass = o.optString("pass", ""),
            proxy = o.optString("proxy", ""),
            payload = o.optString("payload", ""),
            usePayload = o.optBoolean("usePayload", true),
            socksPort = o.optInt("socksPort", 1080),
            // Config lama bisa menyimpan vpn=false (mode SOCKS5). Mode itu sudah
            // dihapus; semua profil dipaksa VPN seperti HTTP Custom.
            vpn = true,
            transport = o.optString("transport", "ssh"),
            sni = o.optString("sni", ""),
            wsPath = o.optString("wsPath", "/"),
            wsHost = o.optString("wsHost", ""),
            strictTls = o.optBoolean("strictTls", true),
            autoPing = o.optBoolean("autoPing", true),
            pingInterval = o.optInt("pingInterval", 10),
            pingTarget = o.optString("pingTarget", "1.1.1.1:443"),
            autoReconnect = o.optBoolean("autoReconnect", true),
            pingTimeoutSec = o.optInt("pingTimeoutSec", 5).coerceIn(1, 60),
            pingFailReset = o.optInt("pingFailReset", 3).coerceIn(1, 20),
            pingUrl = o.optString("pingUrl", ""),
            reconnectDelaySec = o.optInt("reconnectDelaySec", 5).coerceIn(1, 300),
            maxReconnect = o.optInt("maxReconnect", 0).coerceAtLeast(0),
            sshKeepAliveSec = o.optInt("sshKeepAliveSec", 30).coerceIn(0, 600),
            onlyMobileData = o.optBoolean("onlyMobileData", false),
            blockRoot = o.optBoolean("blockRoot", false),
            mappedDns = o.optBoolean("mappedDns", true),
            dnsServer = o.optString("dnsServer", "1.1.1.1"),
            slowdns = o.optBoolean("slowdns", false),
            slowdnsResolver = o.optString("slowdnsResolver", "8.8.8.8"),
            slowdnsDomain = o.optString("slowdnsDomain", ""),
            slowdnsPubkey = o.optString("slowdnsPubkey", ""),
            slowdnsType = SlowDns.normalizeType(o.optString("slowdnsType", SlowDns.TYPE_AUTO)),
            slowdnsQname = o.optInt("slowdnsQname", 0).coerceIn(0, 255),
            slowdnsEdns = o.optInt("slowdnsEdns", 0).coerceIn(0, 4096),
            slowdnsWindow = o.optInt("slowdnsWindow", 0).coerceIn(0, 128),
            slowdnsSessions = o.optInt("slowdnsSessions", 1).coerceIn(1, 8),
            slowdnsMultiLogin = o.optBoolean("slowdnsMultiLogin", false),
            slowdnsCalibrate = o.optBoolean("slowdnsCalibrate", true),
            slowdnsDiagnostics = o.optBoolean("slowdnsDiagnostics", false)
        )
    }
}
