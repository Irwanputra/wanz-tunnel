package id.wanz.tunnel

import com.jcraft.jsch.SocketFactory
import id.wanz.slowdns.Logger
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/** Alias singkat kelas binding native (gomobile, paket id.wanz.slowdns). */
private typealias NativeSlowDns = id.wanz.slowdns.Slowdns

/**
 * Konfigurasi & validasi SlowDNS, mengikuti pilihan pada HTTP Custom.
 *
 * Tipe record query yang didukung pustaka native (slowdns-go, protokol
 * dnstt + varian ePro 8.1.15, format wire terbukti di
 * SLOWDNS-DEEP-DIVE.md §1–§2):
 * - AUTO  : kalibrasi otomatis, urutan kandidat HC → TU → NULL → LC →
 *   TXT → RX → VX → FT → BX → ST (urutan recordOrder HTTP Custom)
 * - NULL  : tipe "licin", jarang disentuh resolver (favorit HTTP Custom)
 * - TXT   : cara klasik dnstt
 * - ST    : Short TXT — query pendek + varian EDNS (EKSPERIMENTAL: byte
 *   layout query ePro belum terbukti penuh, lihat deep dive §9.3)
 * - SVCB / HTTPS : label UI VX / RX — pembawa data RFC 9460, decoder
 *   service-binding (header 8 byte ketat, payload RDATA[8:]); didukung,
 *   tapi tetap butuh uji runtime melawan server ePro baru
 * - FT    : DNSKEY 48 + magic 24 byte, payload RDATA[24:]; didukung,
 *   tetap butuh uji runtime melawan server ePro baru
 * - BX    : RR 40 + magic 44 byte ("Content-Type: application/octet-stream"),
 *   payload RDATA[44:]; didukung, tetap butuh uji runtime
 * - HC / LC / TU : MODE, bukan sekadar pembawa data — HC = mode
 *   autentikasi server, LC = mode klien terbatas, TU = terkait compact
 *   upload; arti harfiah singkatannya belum terbukti, jadi jangan
 *   ditulis sebagai fakta. HC-auth TIDAK wajib bagi klien: server yang
 *   meng-echo "dnstt-hc-only/1:" cukup dijawab konfirmasi 19 byte, lalu
 *   sesi polos jalan (deep dive §3). Jangan salin seed/sertifikat ePro.
 * - CNAME / MX / NS / SRV : tipe lama, tetap didukung sebagai fallback
 *   untuk server lama; mode Automatic melawan server baru TIDAK memakai
 *   ketiganya (tidak ada di recordOrder; server baru kemungkinan besar
 *   tidak lagi melayaninya, deep dive §4).
 */
object SlowDns {
    const val TYPE_AUTO = "AUTO"
    const val TYPE_NULL = "NULL"
    const val TYPE_TXT = "TXT"
    const val TYPE_ST = "ST"
    const val TYPE_SVCB = "SVCB"
    const val TYPE_HTTPS = "HTTPS"
    const val TYPE_CNAME = "CNAME"
    const val TYPE_MX = "MX"
    const val TYPE_NS = "NS"
    const val TYPE_SRV = "SRV"
    // Tipe baru HTTP Custom 8.1.15; format wire terbukti (deep dive §1–§2):
    // FT = DNSKEY 48, RX = HTTPS 65, VX = SVCB 64, BX = RR 40;
    // HC/LC/TU adalah mode (lihat komentar di atas), bukan tipe biasa.
    const val TYPE_FT = "FT"
    const val TYPE_RX = "RX"
    const val TYPE_VX = "VX"
    const val TYPE_BX = "BX"
    const val TYPE_HC = "HC"
    const val TYPE_LC = "LC"
    const val TYPE_TU = "TU"

    val TYPES = listOf(
        TYPE_AUTO, TYPE_NULL, TYPE_TXT, TYPE_ST, TYPE_SVCB, TYPE_HTTPS,
        TYPE_CNAME, TYPE_MX, TYPE_NS, TYPE_SRV,
        TYPE_FT, TYPE_RX, TYPE_VX, TYPE_BX, TYPE_HC, TYPE_LC, TYPE_TU
    )

    /** Tag log khusus SlowDNS. */
    const val TAG = "SLOWDNS"

    /** Terima nama tipe apa pun (huruf besar/kecil); default AUTO. */
    fun normalizeType(value: String?): String =
        TYPES.firstOrNull { it.equals(value?.trim(), ignoreCase = true) } ?: TYPE_AUTO

    /**
     * Periksa konfigurasi sebelum dipakai menyambung.
     * @return null bila valid, atau pesan galat siap tampilkan.
     */
    fun validate(p: Profile): String? {
        if (!p.slowdns) return null
        val domain = p.slowdnsDomain.trim()
        if (domain.length < 4 || !domain.contains('.')) {
            return "Isi domain tunnel SlowDNS, contoh: tunnel.domain.com"
        }
        validatePubkey(p.slowdnsPubkey)?.let { return it }
        validateResolver(p.slowdnsResolver)?.let { return it }
        if (p.slowdnsQname != 0 && p.slowdnsQname !in 64..255) {
            return "Batas QNAME harus 0 (default) atau 64–255 byte"
        }
        if (p.slowdnsEdns != 0 && p.slowdnsEdns !in 512..4096) {
            return "Batas EDNS0 harus 0 (default) atau 512–4096 byte"
        }
        if (p.slowdnsWindow != 0 && p.slowdnsWindow !in 8..128) {
            return "KCP Window harus 0 (default) atau 8–128"
        }
        if (p.slowdnsSessions !in 1..8) {
            return "Jumlah sesi SlowDNS harus 1–8"
        }
        return null
    }

    /** Public key server Noise_NK: tepat 64 karakter heksadesimal (32 byte). */
    fun validatePubkey(hex: String): String? {
        val key = hex.trim()
        if (key.length != 64) return "Public key SlowDNS harus 64 karakter heksadesimal"
        if (key.any { Character.digit(it, 16) < 0 }) {
            return "Public key SlowDNS hanya boleh berisi 0-9 dan a-f"
        }
        return null
    }

    /**
     * Resolver boleh:
     * - "host" atau "host:port" / "udp://host[:port]" — DNS biasa
     * - "https://…" — DNS over HTTPS (DoH)
     * - "tls://host[:port]" atau "dot://host[:port]" — DNS over TLS (DoT)
     */
    fun validateResolver(resolver: String): String? {
        val r = resolver.trim()
        if (r.isEmpty()) return "Isi alamat DNS resolver untuk SlowDNS"
        val lower = r.lowercase()
        if (lower.startsWith("https://")) {
            if (r.length <= "https://".length || !r.substringAfter("://").contains('.')) {
                return "Alamat DoH tidak valid (contoh: https://dns.google/dns-query)"
            }
            return null
        }
        val raw = when {
            lower.startsWith("tls://") -> r.substring(6)
            lower.startsWith("dot://") -> r.substring(6)
            lower.startsWith("udp://") -> r.substring(6)
            else -> r
        }.trim().removeSuffix("/")
        if (raw.isEmpty()) return "Alamat DNS resolver SlowDNS tidak valid"
        val host = raw.substringBefore(':').trim()
        if (host.isEmpty()) return "Alamat DNS resolver SlowDNS tidak valid"
        val port = raw.substringAfter(':', "").trim()
        if (port.isNotEmpty() && port.toIntOrNull() !in 1..65535) {
            return "Port DNS resolver SlowDNS tidak valid"
        }
        return null
    }

    /** Resolver siap pakai untuk pustaka native (skema dipertahankan). */
    fun normalizeResolver(resolver: String): String {
        val r = resolver.trim()
        if (r.isEmpty()) return "8.8.8.8:53"
        val lower = r.lowercase()
        if (lower.startsWith("https://")) return r
        if (lower.startsWith("tls://") || lower.startsWith("dot://")) {
            return "tls://" + r.substring(6).trim().removeSuffix("/")
        }
        val raw = if (lower.startsWith("udp://")) r.substring(6).trim() else r
        return if (raw.contains(':')) raw else "$raw:53"
    }
}

/**
 * Jembatan ke pustaka native slowdns.aar (Go via gomobile). Semua panggilan
 * native dikumpulkan di sini supaya mudah dimatikan/dinyalakan dan log-nya
 * masuk tab LOG aplikasi.
 */
object SlowDnsTunnel {

    /** Hasil probe pustaka native; null = belum dicek. */
    @Volatile private var nativeProbe: Boolean? = null

    /**
     * true bila pustaka native SlowDNS (libgojni.so, gomobile) tersedia untuk
     * ABI perangkat. Dicek dengan memuat pustakanya langsung supaya perangkat
     * atau emulator tanpa ABI tersebut tidak crash saat menyentuh kelas
     * binding.
     */
    fun nativeAvailable(): Boolean {
        nativeProbe?.let { return it }
        val ok = try {
            System.loadLibrary("gojni")
            true
        } catch (t: Throwable) {
            TunnelLog.add(
                TunnelLog.WARN,
                "SlowDNS tidak tersedia: pustaka native tidak ada untuk ABI ini"
            )
            false
        }
        nativeProbe = ok
        return ok
    }

    /** Penerima log dari pustaka native → TunnelLog. */
    private val logger = object : Logger {
        override fun log(msg: String?) {
            val line = msg?.trim().orEmpty()
            if (line.isEmpty()) return
            val level = when {
                line.contains("siap", ignoreCase = true) -> TunnelLog.OK
                line.contains("kalibrasi", ignoreCase = true) -> SlowDns.TAG
                line.startsWith("SlowDNS send:", ignoreCase = true) ||
                    line.contains("gagal", ignoreCase = true) ||
                    line.contains("berhenti", ignoreCase = true) -> TunnelLog.WARN
                else -> SlowDns.TAG
            }
            TunnelLog.add(level, line)
        }
    }

    /**
     * Nyalakan terowongan SlowDNS dan tunggu sesi terbentuk.
     * @param protect dipanggil dengan fd socket resolver agar tidak masuk
     *   kembali ke VPN (VpnService.protect) — tanpa ini query DNS akan
     *   berputar lewat TUN dan terowongan diam setelah VPN menyala.
     * @return port TCP lokal (127.0.0.1:port) tempat SSH harus menyambung.
     * @throws IOException bila konfigurasi/sesi gagal.
     */
    fun startAndWait(p: Profile, timeoutMs: Int, protect: ((Int) -> Boolean)? = null): Int {
        if (!nativeAvailable()) {
            throw IOException(
                "SlowDNS tidak tersedia: pustaka native tidak ada untuk ABI perangkat ini"
            )
        }
        TunnelLog.add(
            SlowDns.TAG,
            "Menyalakan SlowDNS • ${SlowDns.normalizeResolver(p.slowdnsResolver)} • " +
                "${p.slowdnsDomain.trim()} • tipe ${SlowDns.normalizeType(p.slowdnsType)}"
        )
        try {
            NativeSlowDns.setSocketProtector(
                protect?.let { fn ->
                    object : id.wanz.slowdns.SocketProtector {
                        override fun protect(fd: Long): Boolean = fn(fd.toInt())
                    }
                }
            )
        } catch (e: Exception) {
            TunnelLog.add(TunnelLog.WARN, "SlowDNS: proteksi socket tidak tersedia: ${e.message}")
        }
        try {
            // Port 0 = pilih otomatis; 0 pada batas lain = default dnstt.
            NativeSlowDns.start(
                SlowDns.normalizeResolver(p.slowdnsResolver),
                p.slowdnsDomain.trim(),
                p.slowdnsPubkey.trim(),
                SlowDns.normalizeType(p.slowdnsType),
                0L,
                p.slowdnsWindow.toLong(),
                p.slowdnsQname.toLong(),
                p.slowdnsEdns.toLong(),
                p.slowdnsSessions.toLong(),
                p.slowdnsMultiLogin,
                p.slowdnsCalibrate,
                logger,
                // Argumen ke-13 (diagnostics) TIDAK BERUBAH: nilai
                // slowdnsDiagnostics diteruskan apa adanya ke Go Start().
                // Artinya = Pemeriksa Jalur DNS (uji ukuran Type/QNAME/
                // respons dengan data dummy), BUKAN HCR; verifikasi ukuran
                // penuh butuh flag -diagnostics aktif di server tujuan.
                p.slowdnsDiagnostics
            )
        } catch (e: Exception) {
            throw IOException(
                "SlowDNS gagal dimulai: ${e.message ?: e.javaClass.simpleName}", e
            )
        }
        val port = NativeSlowDns.listenPort().toInt()
        try {
            NativeSlowDns.waitReady(timeoutMs.toLong())
        } catch (e: Exception) {
            stop()
            throw IOException(
                "Sesi SlowDNS tidak siap: ${e.message ?: e.javaClass.simpleName}", e
            )
        }
        return port
    }

    /** Matikan terowongan bila berjalan; aman dipanggil berkali-kali. */
    fun stop() {
        if (!nativeAvailable()) return
        try {
            NativeSlowDns.stop()
        } catch (_: Throwable) {
            // Pustaka native bisa saja tidak ada (ABI lain); biarkan senyap.
        }
        try {
            NativeSlowDns.setSocketProtector(null)
        } catch (_: Throwable) {
        }
    }
}

/**
 * SocketFactory untuk JSch saat SlowDNS aktif: koneksi SSH masuk ke listener
 * lokal 127.0.0.1:<port> milik pustaka native, lalu diteruskan lewat
 * terowongan DNS ke server. Endpoint asli tidak dipakai — server SlowDNS-lah
 * yang menentukan tujuan upstream.
 */
class SlowDnsSocketFactory(private val listenPort: Int) : SocketFactory {

    private fun open(): Socket = Socket().apply {
        tcpNoDelay = true
        connect(
            InetSocketAddress(InetAddress.getByName("127.0.0.1"), listenPort),
            20_000
        )
    }

    override fun createSocket(host: String, port: Int): Socket = open()

    override fun getInputStream(socket: Socket): InputStream = socket.getInputStream()

    override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
}
