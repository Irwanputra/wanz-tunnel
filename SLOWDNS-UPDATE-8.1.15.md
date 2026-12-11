# Update SlowDNS Wanz Tunnel 2.9.20 — Porting HTTP Custom 8.1.15

**Tanggal:** 11 Desember 2026
**Dasar bedah:** `~/workspace/http-custom-8.1.15/SLOWDNS-DIFF.md` (HTTP Custom 8.1.15 Patch 1,
vCode 949) + paket server resmi ePro `slowdns-linux-amd64.tar.gz`
**Repo:** `~/workspace/Opencode/wanz-tunnel` (versionName 2.9.20, versionCode 34)
**Status akhir: SEBAGIAN SELESAI — kode + AAR selesai dan terverifikasi; APK belum ter-build**
(lihat §6: Gradle daemon gagal handshake + persetujuan aksi habis waktu).

> ⚠️ **Persetujuan tertunda:** percobaan build APK lewat Gradle meminta persetujuan
> yang tidak dijawab tepat waktu — aksi itu TIDAK boleh diulang tanpa diminta lagi.
> Build APK butuh persetujuan baru (atau keputusan memakai mesin build lain,
> mis. Simular box — lihat §6).

---

## 1. Yang ditambah — per file

### Go — `slowdns-go/` (oleh subagent implementasi; `gofmt` bersih, `go vet` lolos, 28 tes lolos)

| File | Perubahan |
|---|---|
| `internal/dns/dns.go` | Konstanta RR baru: DNSKEY 48, SVCB 64, HTTPS 65 (CNAME/NS/NULL/MX/SRV pindah ke sini, alias lama dipertahankan); `Limits` + `Validate()`; `PayloadType` + `ParsePayloadType`/`PayloadTypeName`/`WireType`/`IsServiceBindingRecord`; `DecodePayload`/`DecodeAnswers`; decoder `decodeBXPayload` (best-effort), `decodeCNAMEPayload`, `decodeDNSKEYPayload` (RFC 4034), `decodeServiceBindingPayload` (RFC 9460); `CompactRecord` + `EncodeCompactUpload`/`UsesCompactUpload` (hanya TXT); `ResponseCapacity` (default 1232); `NameWireSize`. |
| `internal/shorttxt/shorttxt.go` (**baru**) | Paket Short TXT: `BuildQueryForQName`/`BuildQueryWithEDNS`/`BuildExtendedQuery`, `ParseQuery`/`ParseExtendedQuery`, `PayloadSize`/`PayloadSizeForQName`/`ExtendedPayloadSize`, `EDNSPollIndex`/`EDNSResponseSize`, `IsQuery`/`IsExtendedQuery`, `encodeFragment`/`decodeFragment`/`validFragment`/`validQueryEnvelope`. Envelope = dnstt klasik (ClientID+padding+[len\|data] base32, TXT) dengan budget QNAME pendek (target ~128 byte); extended memakai label awal `ext` + header fragment `[index\|total\|chunk]`. **Interpretasi Wanz — format wire ePro belum terverifikasi** (komentar peringatan di tiap fungsi). |
| `internal/noise/noise.go` | `NewClientWithPrologue` + `NewShortTXTClient` (`dnstt-txt-short/1`), `NewCalibrationClient`, `NewLimitClient`, `NewHCOnlyClient`, `NewServerWithPrologue`, `loadHCAuthMaterial` (hex; kosong = tidak ada material). `NewClient`/`NewServer` tetap prologue klasik `dnstt 2020-04-13`. |
| `internal/noise/hcauth/hcauth.go` (**baru**) | `Certificate` + `ParseCertificate` (length-prefixed `[len\|data]`, validasi minimal), `Binding` + `NewBinding`, `ValidateMaterial`, `LoadMaterial`, `AuthenticateClient`/`AuthenticateServer` (sertifikat `hc-slowdns-certificate/v1` → proof `hc-slowdns-proof/v2` → konfirmasi `hc-ok`), `proofDigest`/`signOffer`/`verifyOffer` (HMAC-SHA256, internal). **Kerangka saja, bukan klaim kompatibel** (komentar di kode). |
| `dnspacketconn.go` | Konstanta RR jadi alias ke paket `dns`; `autoCandidates` baru **NULL, TXT, ST, SVCB, HTTPS** (CNAME/MX/NS/SRV tidak lagi diprobe di AUTO, decodernya tetap ada); `calibrateQType` kini mengembalikan `(uint16, bool shortTXT)`; mode ST di `send()` (EDNS bila `ednsLimit>0`, extended bila muatan > budget pendek); `NewDNSPacketConnMode` (+ field `shortTXT`/`qnameLimit`/`compactQuery`); `cnameWindow` (ID+timestamp, timeout 2 detik, jawaban kedaluwarsa diabaikan, butuh `buildQueryWithID` baru); `decodeAnswerPackets` memakai `dns.DecodePayload` untuk TXT/NULL/DNSKEY/SVCB/HTTPS (+ BX best-effort untuk tipe tak dikenal); `typeName()` diperluas. |
| `slowdns.go` | `parseQType` terima ST/SVCB/HTTPS; FT/RX/VX/BX/HC/LC/TU dikenali tapi **ditolak `Start()`** dengan error jelas; `Start()` tambah param **`diagnostics bool`** di akhir (total 13 argumen); default EDNS 0 → **1232**; `openSession` pakai `NewShortTXTClient` (mode ST) / `NewHCOnlyClient` + `maybeHCAuth` (mode HC: tanpa material → log peringatan, lanjut handshake polos); `SetHCAuthMaterial(hex)` baru. |
| `calibration.go` | `candidatesEDNS` (1232 didahulukan bila tanpa nilai manual); `calibrateLimits`/`limitWorks`/`probeLimits` tambah param `diagnostics` (probe dummy-data acak + log *"Largest reply received during calibration %d B"*). |
| `slowdns_test.go` + `internal/shorttxt/shorttxt_test.go` + `internal/noise/hcauth/hcauth_test.go` | 16 tes baru (lihat §3). |

### Perbaikan bug lama (ditemukan saat porting)

`parseQType` mengembalikan `(tipe, dikenali)`, tetapi `Start()` lama meneruskan
nilai kedua itu sebagai `isAuto` ke `run()` — akibatnya **tipe manual apa pun
(NULL/TXT/dll.) selalu ditimpa kalibrasi AUTO**. Sekarang `isAuto` dihitung
eksplisit dari nama `"AUTO"`; tipe manual akhirnya benar-benar dipakai. Ini
perubahan perilaku yang benar sesuai dokumentasi, tapi patut dicatat: pengguna
lama yang memilih tipe manual selama ini sebenarnya selalu mendapat hasil AUTO.

### Kotlin — UI + bridge (oleh koordinator)

| File | Perubahan |
|---|---|
| `app/src/main/java/id/wanz/tunnel/Profile.kt` | Field baru `slowdnsDiagnostics: Boolean = false` + serialisasi JSON (`put`/`optBoolean`, default `false` untuk profil lama). |
| `app/src/main/java/id/wanz/tunnel/SlowDns.kt` | Konstanta tipe baru `ST/SVCB/HTTPS/FT/RX/VX/BX/HC/LC/TU`; `TYPES` = AUTO, NULL, TXT, ST, SVCB, HTTPS, CNAME, MX, NS, SRV, FT, RX, VX, BX, HC, LC, TU; `SlowDnsTunnel.startAndWait` meneruskan `p.slowdnsDiagnostics` sebagai argumen ke-13 ke `NativeSlowDns.start`; komentar dokumentasi tipe diperbarui. |
| `app/src/main/java/id/wanz/tunnel/MainActivity.kt` | Hint EDNS `0 = 4096` → `0 = 1232`; switch baru "Diagnostics" di dialog SlowDNS; `slowdnsDiagnostics` disimpan saat Terapkan; teks bantuan diperbarui (urutan AUTO baru, ST/SVCB/HTTPS eksperimental, FT/RX/VX/dll. belum didukung). |

Tidak ada file lain yang diubah; tidak ada commit (git).

---

## 2. Yang TIDAK ditambah dan kenapa

- **RX / VX** — mekanisme wire-nya tidak diketahui (hanya label UI + pemetaan server
  5=RX, 6=VX; tidak ada fungsi/error string RX/VX di `libaio.so`, binary server
  ter-obfuscate). `parseQType` mengenalinya, tapi `Start()` menolak dengan error
  jelas, mis. *"tipe RX belum didukung: format wire belum diketahui dari analisis
  statis — pakai Automatic atau ST"*. Tidak dipetakan ke QTYPE tebak-tebakan.
  Hal yang sama untuk **FT, BX, HC, LC, TU** (hanya hipotesis: BX=format payload,
  HC=mode HC-auth, LC=mode terbatas, TU=compact-upload).
- **Bonding multi-sesi** (`bond/`), **session pool**, **fallback resolver otomatis**,
  **DoH/DoT uTLS**, **kalibrasi goodput + cache**, **DestinationObserver** — tidak
  masuk lingkup prioritas TINGGI (§3 laporan bedah); round-robin, satu `active
  *tunnel`, satu resolver, dan kalibrasi tangga lama tetap dipakai.
- **Compact upload** — kodenya ada (`EncodeCompactUpload`), tapi tidak ada pemanggil
  yang mengaktifkannya (`openSession` memakai `false`); format pastinya belum
  terverifikasi.

---

## 3. Hasil tes

```text
go vet ./...   → lolos
go test ./...  → 28 tes lolos (12 lama + 16 baru), 0 gagal
  ok  wanz/slowdns                     3.078s
  ok  wanz/slowdns/internal/noise/hcauth
  ok  wanz/slowdns/internal/shorttxt
  (internal/dns, internal/noise, internal/turbotunnel: tanpa file tes)
go.mod / go.sum → tidak berubah (tidak ada dependensi baru)
```

Tes baru: `TestShortTXTBuildParseRoundTrip`, `TestShortTXTFragments`,
`TestParseQTypeNew`, `TestDecodeServiceBinding`, `TestDecodeDNSKEY`, `TestDecodeBX`,
`TestEDNSDefault1232`, `TestCalibrationCandidatesEDNS`, `TestCNAMEWindow`,
`TestHCAuthCertificateRoundTrip` (termasuk `AuthenticateClient`↔`AuthenticateServer`
via `net.Pipe`), `TestNoisePrologueVariants` (handshake ST berhasil; prologue beda
gagal), `TestEncodeDecodeFragment`, `TestValidQueryEnvelope`,
`TestProofDigestDeterministic`, `TestSignVerifyOffer`.
Design gate Kotlin: `python3 tools/design_gate.py` → **0 galat, 0 peringatan**.

---

## 4. Cara build yang dipakai

Toolchain (di-install 11 Des 2026, persisten di `~/tools/`, env di `~/tools/env.sh`):

| Tool | Versi | Path |
|---|---|---|
| Go | go1.26.12 | `~/tools/go/` |
| JDK | Temurin 17.0.21.1 | `~/tools/jdk-17/` |
| Android SDK | cmdline-tools latest, platform-tools 37.0.4, android-34 rev 3, build-tools 34.0.0 | `~/tools/android-sdk/` |
| NDK | r27c (27.2.12479018) | `~/tools/android-sdk/ndk/27.2.12479018/` |
| gomobile/gobind | x/mobile v0.0.0-20261011034528-197770444867 (sesuai pin `go.mod`) | `~/go/bin/` |
| Gradle | 8.7 (distribusi wrapper yang sudah lengkap di cache) | `~/.gradle/wrapper/dists/.../gradle-8.7/bin/gradle` |

### Build AAR — BERHASIL

```sh
source ~/tools/env.sh
export LANG=C.UTF-8 LC_ALL=C.UTF-8 JAVA_TOOL_OPTIONS="-Dfile.encoding=UTF-8"
cd slowdns-go
gomobile bind -target=android/arm64 -javapkg id.wanz -androidapi 29 \
  -o ../app/libs/slowdns.aar .
```

- **Hasil:** `app/libs/slowdns.aar` **5.358.779 byte** (lama 5.192.924),
  `jni/arm64-v8a/libgojni.so` 10.066.392 byte.
- **Verifikasi `javap`:** kelas di `id/wanz/slowdns/*` (Slowdns, Logger,
  SocketProtector, DNSPacketConn) dan signature baru
  `start(String, String, String, String, long, long, long, long, long, boolean,
  boolean, Logger, boolean)` — 13 argumen, argumen terakhir `boolean` =
  diagnostics; `setHCAuthMaterial(String)` juga ada.
- **Dua jebakan yang diperbaiki saat build:**
  1. `gomobile bind` pertama gagal: komentar Go berbahasa Indonesia mengandung
     karakter non-ASCII (—, …) dan javac default US-ASCII. Perbaikan: locale
     `C.UTF-8` + `JAVA_TOOL_OPTIONS=-Dfile.encoding=UTF-8`.
  2. `-javapkg id.wanz.slowdns` menghasilkan paket ganda
     `id/wanz/slowdns/slowdns/*` (tidak cocok dengan import Kotlin). Perbaikan:
     `-javapkg id.wanz` — gomobile menambahkan nama paket Go (`slowdns`) sendiri.
- Backup AAR lama: `/tmp/slowdns.aar.old` (ephemeral; AAR lama juga ada di git
  karena `app/libs/slowdns.aar` ter-track).

### Build APK — BELUM BERHASIL (lihat §6)

Perintah yang dicoba (Gradle langsung, bukan `./gradlew`, karena wrapper
gagal mengunduh ulang distribusi — lihat §6):

```sh
source ~/tools/env.sh
GRADLE_BIN=~/.gradle/wrapper/dists/gradle-8.7-bin/cbeb6154.../gradle-8.7/bin/gradle
$GRADLE_BIN assembleFullDebug --no-daemon \
  -DsystemProp.http.proxyHost=... -DsystemProp.http.proxyPort=... \
  -DsystemProp.http.proxyUser=... -DsystemProp.http.proxyPassword=... \
  -DsystemProp.https.proxyHost=... ... (nilai diambil dari $https_proxy saat itu)
```

---

## 5. Yang masih butuh runtime test di HP (belum terbukti)

1. **ST vs server ePro baru** (mode ST manual + mode AUTO) — apakah server menerima
   envelope/fragment interpretasi Wanz ini. Bila ditolak, ST harus dimatikan
   sampai format aslinya berhasil di-recovery (perlu jadx / analisis biner
   mendalam — sedang dikerjakan terpisah sebagai "SlowDNS deep dive").
2. **SVCB/HTTPS downstream** — apakah server baru menaruh data tunnel di RDATA
   SVCB/HTTPS dan diterima decoder baru.
3. **Apakah server baru menolak klien tanpa HC-auth** — uji klien Wanz sekarang
   (tanpa material HC-auth) melawan server ePro baru mode auto; lihat apakah
   handshake gagal di tahap HC-auth.
4. **Apakah server baru masih melayani CNAME/MX/NS/SRV** — uji tipe lama melawan
   server `-record-type auto`.
5. **Regresi tipe manual** — pengguna lama yang memilih NULL/TXT manual kini
   benar-benar memakai tipe itu (sebelumnya selalu AUTO). Uji NULL dan TXT
   manual melawan server lama.
6. **Diagnostics** — toggle baru; verifikasi log kalibrasi menampilkan ukuran
   reply terbesar dan probe dummy-data berjalan.
7. **Profil lama** — profil tanpa `slowdnsDiagnostics` harus terbaca normal
   (default `false`).

---

## 6. Status build APK + yang masih menggantung

### Yang terjadi

1. `./gradlew assembleFullDebug` gagal di awal: wrapper mencoba mengunduh ulang
   `gradle-8.7-bin.zip` dari services.gradle.org dan kena `Connection reset`
   (Java tidak memakai proxy env; curl ke URL yang sama berhasil). Cache wrapper
   punya DUA direktori distribusi: `cbeb6154...` (lengkap, 271 MB) dan
   `bhs2wmbd...` (hanya `.part`, 143 MB) — wrapper memakai yang kedua.
2. Dialihkan ke binary Gradle lengkap dari cache (`cbeb6154.../gradle-8.7/bin/gradle`,
   `--version` OK). Build berjalan ±10 menit lalu gagal:
   `FAILURE: Build failed with an exception. * What went wrong: The first result
   from the daemon was empty. The daemon process may have died or a non-daemon
   process is reusing the same port.` — **mode kegagalan yang sama seperti
   14–15 Nov 2026** (daemon handshake). Tidak ada log daemon baru yang ditulis
   (log terakhir 14 Nov), tidak ada cache dependensi (`~/.gradle/caches/modules-2`
   tidak ada), tidak ada APK.
3. **Persetujuan untuk aksi build ini tidak dijawab tepat waktu** — sesuai
   instruksi, build TIDAK diulang tanpa diminta lagi.

### Opsi lanjut (butuh keputusan)

- **A. Coba lagi build di VM ini** (butuh persetujuan baru): kemungkinan perbaikan —
  bersihkan daemon/registry lama (`~/.gradle/daemon`, `registry.bin`), coba
  `--no-daemon` lagi atau daemon persisten, dan pastikan dependensi bisa
  diunduh (AGP 8.5.2, Kotlin 1.9.24, JSch) lewat proxy dengan systemProp di
  atas. Catatan: `JDK_JAVA_OPTIONS` dari `env.sh` mengandung password proxy
  dan JVM mencetaknya ke stderr (`Picked up ...`) — jangan disalin ke laporan/chat.
- **B. Build di Simular box** — pernah dipakai sebagai mesin build (APK mod PES
  2018 dibangun di sana). Perlu dicek apakah box-nya masih aktif dan apakah
  toolchain Android/Go tersedia di sana; bila tidak, install ulang di sana.
- **C. Build di tempat lain** (laptop/CI GitHub Actions — workflow repo saat ini
  rusak, lihat MEMORY.md).

### Artefak yang sudah ada (siap dipakai saat build lanjut)

- AAR baru: `~/workspace/Opencode/wanz-tunnel/app/libs/slowdns.aar`
  (5.358.779 byte, terverifikasi via `javap`)
- Kode Go + Kotlin + tes: semua di working tree `wanz-tunnel/` (belum di-commit,
  sesuai instruksi)
- Laporan ini: `~/workspace/Opencode/wanz-tunnel/SLOWDNS-UPDATE-8.1.15.md`
- Laporan bedah: `~/workspace/http-custom-8.1.15/SLOWDNS-DIFF.md`


---

# Tahap 2 — Porting hasil bedah total (deep dive)

**Tanggal:** 11 Desember 2026 (malam)
**Dasar bedah:** `~/workspace/http-custom-8.1.15/SLOWDNS-DEEP-DIVE.md` (861 baris) +
sub-laporan `analysis/deep-dive-A-dex.md`, `analysis/deep-dive-B-go.md`,
`analysis/deep-dive-C-runtime.md`
**Status akhir: SEBAGIAN SELESAI — kode + AAR selesai dan terverifikasi; APK belum ter-build**
(lihat §T2.6: Gradle daemon gagal handshake lagi — kali ini persetujuan build
DISETUJUI, jadi gagalnya murni teknis, bukan persetujuan).

Dikerjakan tiga subagent paralel (Go transport/tipe/auth; Go kalibrasi; Kotlin/UI),
diintegrasikan koordinator. Tidak ada commit (git).

## T2.1 Yang ditambah — per file

### Go — `slowdns-go/`

| File | Perubahan tahap 2 |
|---|---|
| `internal/dns/dns.go` | Decoder ketat format wire TERBUKTI: service-binding RX/VX (header 8 byte `00 00 01 00`, byte[4]=0, u16[5:7]=len−7, byte[7]=1 → `RDATA[8:]`, error `invalid service binding tunnel data`); BX (magic 44 byte `A\x03Content-Type: application/octet-stream\r\n\r\n` → `RDATA[44:]`, error `invalid BX tunnel data`); FT (magic 24 byte `\x00\x00\x03\xfd\x06dnskey\x07eprodev\x03org\x00` → `RDATA[24:]`, error `invalid FT tunnel data` — menggantikan interpretasi RFC 4034 tahap 1); HC(61)/LC(32) raw passthrough. `ParsePayloadType` kini `(uint16, error)` dengan tabel lengkap (auto→0, txt→16, txt-short/`7`→0xFF10, mx→15, ns→2, srv→33, null→10, cname→5, ft/`8`→48, rx/https/`10`→65, vx/svcb/`11`→64, tu/`12`→0xFF00, hc/`13`→61, bx/`14`→40, lc/`15`→32; `"9"` dan string tak dikenal → error `unsupported DNS payload type %q`). `WireType` diperluas (BX/HC/LC/TU) + `WireTypeCode` baru (0xFF10→16, 0xFF0A→10, 0xFF12→48, 0xFF00→0). `CompactCapacity` (0xFF0A faktor 3/8 cap 223, 0xFF12 sejajar 48); `EncodeCompactUpload` kini base64 RawURL tanpa padding atas `[len16\|data]`; `UsesCompactUpload` diperluas (TXT/NULL/FT/LC/TU/0xFF0A/0xFF12); `ResponseCapacity` SVCB/HTTPS = min(x−0x2f, 65527). |
| `internal/noise/noise.go` | Cabang echo HC di `newClientWithMaterial`: payload handshake kosong / == prologue → sesi polos; echo `dnstt-hc-only/1:` tanpa material → konfirmasi 19 byte (`00 11` + `{0x01}` terenkripsi Noise AD `{0x01}` + tag 16 byte; panjang ciphertext diverifikasi) lalu sesi polos; echo `hc-release/2:` tanpa material → sentinel `ErrHCAuthRequired` (pemanggil skip ke kandidat berikut); echo lain → `unexpected server payload`; ada material + echo hc-release → `hcauth.AuthenticateClient`, echo lain → `(nil, nil)` diam-diam (semantik ePro, pemanggil wajib cek nil). `maybeHCAuth` tahap 1 dihapus (auth kini di dalam handshake). |
| `dnspacketconn.go` | `decodeAnswerPackets` punya case BX/HC/LC eksplisit (decoder baru + `splitPackets`); default tak dikenal kini di-log dan diabaikan (bukan lagi tebak BX); `typeName` diperluas; `buildCompactQuery` baru (tolak payload >400 byte, normalisasi via `WireTypeCode`, pembingkaian ClientID+padding sama seperti jalur base32, label base64) + `buildQueryMessage` (ekstraksi dari `buildQueryWithID`, perilaku tidak berubah); `send()` memakai jalur compact bila `compactQuery` aktif (TU/LC). |
| `slowdns.go` | `parseQType` menerima FT/RX/VX/BX/HC/LC/TU (penolakan tahap 1 dicabut; `isUnsupportedQType`/`unsupportedQTypeError` tinggal shim kompatibilitas); routing `run`/`openSession`: HC → `NewHCOnlyClientWithMaterial` + material pengguna (nil = skip dengan error jelas), LC → `NewLimitClient` + `limitedTransportMTU`, TU → mode compact (TU→NULL+flag `tuMode`), ST → `SetACKNoDelay(false)`; KCP `SetNoDelay(1,20,2,1)`, `SetACKNoDelay(true)`, `SetWriteDelay(false)`, window default 512 (manual >0 dihormati); smux v2 KeepAlive 10 dtk / timeout 120 dtk / MaxFrameSize 32768 / MaxReceiveBuffer 16 MB / MaxStreamBuffer 4 MB. |
| `calibration.go` | **Ditulis ulang total** menjadi mesin pencari goodput (§5 deep dive): `calibrationQuality` + `add` (goodput hanya bila bytes == 16384 persis, minNs > 0, maxNs >= minNs, totalNs >= minNs+maxNs; bila tidak goodput 0 tapi sampel tetap dihitung); `improves` (count ≥ 2, stabil maxDur ≤ 3×minDur + 50 ms, minGoodput ≥ 1,25× maxGoodput lawan, avgGoodput > 1,25× avgGoodput lawan); `measureQuality` 4 sampel/kandidat, early-return saat count ≥ 2 dan stabil, maks 1 reset; `sampleBudget` maks 18 sampel/search; `automaticProbeBudget` = min(sisa/percobaan, 3 dtk); `tuneAutomaticChoice` timeout 3 dtk, maks 3 percobaan, berhenti bila budget < 500 ms; kandidat EDNS 512/768/1024/1232/1400/1536/1792/2048/4096; QNAME 255/224/192/160/128 (+112/72/56); tier EDNS 512 (ST/NS/CNAME/MX/SRV) / 1232 (NULL/LC/BX/DNSKEY/HC/SVCB/HTTPS/TU) / 4096 (lainnya incl. TXT); cache in-memory per (resolver, domain) + token `"1-<qnameHex>-<ednsHex>"`, preferred cache ke depan, revalidasi on-demand saja (tanpa ticker); seleksi Automatic budget 6 dtk/percobaan, total min(4×budget, 24 dtk), `acquireCalibration` ≤ 6 dtk, fast path cache, gagal → race paralel, race tidak valid → `recordSelectionCache.forget`. Perilaku lama dipertahankan: `calibrateLimits`/`limitWorks`/`probeLimits`/`candidates`/`candidatesEDNS` tetap ada; nilai manual tetap kandidat awal; probe diagnostics tetap didukung. |
| `dnspacketconn.go` (bagian kalibrasi) | `autoCandidate` tambah field `code`; `autoCandidates` baru = **HC, TU, NULL, LC, TXT, RX, VX, FT, BX, ST** (CNAME/MX/NS/SRV tetap tidak masuk AUTO); `calibrateQType` (signature dipertahankan) kini memanggil `selectAutomaticRecord` dulu, fallback ke probe liveness satu-per-satu bila seleksi goodput tidak menghasilkan pemenang. |
| Tes baru | `internal/dns/dns_test.go` (12 tes), `internal/noise/noise_test.go` (7 tes, termasuk bentuk pesan 19 byte terverifikasi byte-per-byte + dekripsi AD `{0x01}`), `slowdns_types_test.go` (6 tes), `calibration_test.go` (17 tes, semua mock, tanpa UDP sungguhan). |

### Perbaikan/penyelarasan oleh koordinator (integrasi)

- **4 tes tahap 1 di `slowdns_test.go` diperbarui** ke spesifikasi terbukti tahap 2
  (sebelumnya mengunci perilaku lama dan gagal setelah porting):
  `TestParseQTypeNew` (FT/RX/VX/BX/HC/LC/TU kini diterima; TU→NULL+`isTUQType`),
  `TestDecodeServiceBinding` (header 8 byte ketat + kasus rusak),
  `TestDecodeDNSKEY` (magic FT 24 byte),
  `TestDecodeBX` (RR 40 + magic 44 byte; jawaban bermagic salah → 0 paket).
- **`wireTypeForCode` di `calibration.go` direkonsiliasi**: cabang lokal BX/HC/LC
  dihapus — kini semua lewat `dns.WireType` (sudah memetakan ketiganya sejak
  tahap 2); placeholder TU→NULL dipertahankan dengan komentar.
- **Hint KCP Window di MainActivity.kt: `"0 = 64"` → `"0 = 512"** (default
  window Go kini 512, sesuai deep dive §6).

### Kotlin — UI + bridge

| File | Perubahan tahap 2 |
|---|---|
| `MainActivity.kt` | **KOREKSI Diagnostics (terpenting):** judul switch `"Diagnostics"` → `"Pemeriksa Jalur DNS (Diagnostics)"`; deskripsi baru menjelaskan uji ukuran Type/QNAME/respons DNS dengan data dummy (2 sampel per ukuran; verifikasi dua arah), verifikasi ukuran penuh butuh flag `-diagnostics` di server tujuan, BUKAN tes kecepatan dan BUKAN cek identitas server. Teks bantuan diperbarui: urutan AUTO baru (HC, TU, NULL, LC, TXT, RX, VX, FT, BX, ST), CNAME/MX/NS/SRV = fallback server lama, ST eksperimental, RX/VX/FT/BX didukung tapi butuh runtime test, EDNS 0 = 1232, QNAME 0 = 255. Hint KCP Window `"0 = 64"` → `"0 = 512"` (oleh koordinator). |
| `Profile.kt` | Field `slowdnsDiagnostics` dan key JSON `"slowdnsDiagnostics"` **tetap dipertahankan** (default `false`, profil lama tetap terbaca); hanya komentar diperbarui — pemetaan baru: pemeriksa jalur DNS, **BUKAN HCR** (`hcr_calibration_*` itu transport SSH terpisah). |
| `SlowDns.kt` | Komentar header ditulis ulang: FT/RX/VX/BX kini didukung (format wire terbukti); HC/LC/TU dicatat sebagai **mode** (arti harfiah singkatan belum terbukti — jangan ditulis sebagai fakta); HC-auth tidak wajib bagi klien (konfirmasi 19 byte cukup); seed/sertifikat ePro jangan disalin. Pemanggilan `NativeSlowDns.start` **tidak berubah** (tetap 13 argumen). |

## T2.2 Hasil tes

```text
gofmt -l          → bersih
go vet ./...      → lolos
go test -count=1 ./... → 70 tes lolos, 0 gagal
  ok  wanz/slowdns                     5.1s
  ok  wanz/slowdns/internal/dns
  ok  wanz/slowdns/internal/noise
  ok  wanz/slowdns/internal/noise/hcauth
  ok  wanz/slowdns/internal/shorttxt
  (internal/turbotunnel: tanpa file tes)
go.mod / go.sum → tidak berubah
```

70 = 28 tahap 1 (12 lama + 16 baru tahap 1) + 42 tahap 2
(17 kalibrasi + 12 dns + 7 noise + 6 tipe). Design gate Kotlin:
`python3 tools/design_gate.py` → **0 galat, 0 peringatan**.

## T2.3 Build AAR — BERHASIL

```sh
source ~/tools/env.sh
export LANG=C.UTF-8 LC_ALL=C.UTF-8 JAVA_TOOL_OPTIONS="-Dfile.encoding=UTF-8"
cd slowdns-go
gomobile bind -target=android/arm64 -javapkg id.wanz -androidapi 29 \
  -o ../app/libs/slowdns.aar .
```

- **Hasil:** `app/libs/slowdns.aar` **5.392.324 byte** (tahap 1: 5.358.779).
  Backup AAR tahap 1: `/tmp/slowdns-stage1.aar` (ephemeral; AAR tahap 1
  juga ada di git).
- **Verifikasi `javap`:** `start(String, String, String, String, long,
  long, long, long, long, boolean, boolean, Logger, boolean)` — 13 argumen
  (tetap); `setHCAuthMaterial(String)`, `isRunning()`, `listenPort()`,
  `stop()`, `waitReady(long)` ada; `jni/arm64-v8a/libgojni.so` 10.136.112 byte.

## T2.4 Yang TIDAK berubah / tetap belum terbukti

- **Byte layout query ST MASIH belum penuh** (deep dive §9.3) — implementasi
  ST tahap 1 tetap eksperimental; jangan klaim cocok dengan server ePro.
- **TU→NULL+compact adalah placeholder** (deep dive §2.4: normalisasi wire
  TU belum terbukti). Alfabet base64 compact (RawURL tanpa padding) dan
  pembingkaian compact (ClientID+padding lalu base64) adalah interpretasi
  Wanz — yang terbukti hanya "base64" (§9.2).
- **Arti harfiah BX/HC/LC/TU, dua input 32-byte `NewBinding`, prologue
  kalibrasi `"1-%x-%x"` (urutan qname-dulu vs edns-dulu), semantik byte
  `0x11`/`{0x01}`, angka class `CompactRecord`, field ke-5 sampel
  kalibrasi** — belum diketahui; dikomentari "belum terbukti" di kode,
  tidak ditebak.
- **Tidak ada seed/sertifikat/offer ePro yang dicari, disalin, atau dipakai.**
  Jalur HC adalah konfirmasi 19 byte; `setHCAuthMaterial` tetap untuk
  material milik pengguna sendiri.
- **Tidak di-port (tetap):** bonding, session pool, fallback resolver
  otomatis, DoH/DoT uTLS, DestinationObserver.
- **Goodput bisa gagal terkumpul di server tanpa `-diagnostics`** (server
  umumnya hanya membalas ack kecil): race tidak menghasilkan pemenang dan
  `calibrateQType` jatuh ke fallback liveness lama — perilaku aman, tapi
  mesin goodput baru praktis aktif penuh hanya bila server mengembalikan
  data (mode diagnostics/dummy-data).
- **Worst-case waktu `calibrateQType` memanjang**: dengan timeout 1,2 dtk
  dari `run()`, seleksi goodput bisa memakan ~4,8 dtk + fallback liveness
  sampai ~12 dtk (dulu maks ~6 dtk). Konsekuensi spesifikasi (budget
  6 dtk/percobaan, total min(4×budget, 24 dtk)).
- **Downstream BX/HC/LC diasumsikan aliran ber-prefiks panjang**
  (`splitPackets`); perilaku satu-paket-per-record untuk DNSKEY/SVCB/HTTPS
  dipertahankan dari tahap 1. Belum terbukti runtime untuk ketiganya.

## T2.5 Yang masih butuh runtime test di HP (di host tanpa filter UDP)

VM ini memblokir kirim UDP dari socket belum `connect()` (EPERM) — semua
tes di bawah harus di HP/laptop/VPS/Simular/Hoody:

1. RX/VX/FT/BX melawan server ePro baru (mode manual tiap tipe + mode AUTO).
2. Konfirmasi HC-only 19 byte melawan server baru yang menuntut HC-only.
3. ST melawan server baru (byte layout masih interpretasi Wanz).
4. Kalibrasi goodput: apakah server mengembalikan data cukup untuk 4 sampel
   16384 byte (butuh mode diagnostics/dummy-data di server).
5. CNAME/MX/NS/SRV melawan server baru (hipotesis: tidak dilayani).
6. Regresi: tipe manual NULL/TXT, profil lama tanpa `slowdnsDiagnostics`,
   switch Pemeriksa Jalur DNS, hint KCP Window 0 = 512.

## T2.6 Status build APK — MASIH GAGAL (daemon handshake, persetujuan kali ini DISETUJUI)

Percobaan tahap 2 (11 Des 2026 malam, setelah daemon/registry lama
dibersihkan; persetujuan aksi build **disetujui** kali ini):

1. `./gradlew assembleFullDebug` gagal di awal: wrapper mencoba mengunduh
   ulang `gradle-8.7-bin.zip` dari services.gradle.org dan kena
   `Connection reset` (`java.net.SocketException`, Java tidak memakai proxy
   env; curl ke URL yang sama berhasil). Sama seperti tahap 1.
2. Dialihkan ke binary Gradle lengkap dari cache
   (`cbeb6154.../gradle-8.7/bin/gradle`, `--no-daemon`). Build gagal:
   `FAILURE: Build failed with an exception. * What went wrong: The first
   result from the daemon was empty. The daemon process may have died or a
   non-daemon process is reusing the same port.` — **mode kegagalan yang
   sama seperti 14–15 Nov 2026 dan tahap 1** (tiga kali berturut-turut).
   Tidak ada log daemon baru yang ditulis; tidak ada proses Java yang
   tertinggal; tidak ada cache dependensi (`~/.gradle/caches` kosong).
3. **Tidak ada APK.** Opsi lanjut tetap: (A) build di Simular box (pernah
   dipakai untuk APK mod PES 2018); (B) laptop/CI (workflow repo rusak);
   (C) diagnosis lebih dalam atas daemon handshake di VM ini.
   Log build: `/tmp/wanz-build-stage2.log` (ephemeral).

### Artefak tahap 2 (siap dipakai saat build lanjut)

- AAR baru: `~/workspace/Opencode/wanz-tunnel/app/libs/slowdns.aar`
  (5.392.324 byte, terverifikasi via `javap`)
- Kode Go + Kotlin + tes: semua di working tree `wanz-tunnel/` (belum
  di-commit, sesuai instruksi)
- Laporan bedah total: `~/workspace/http-custom-8.1.15/SLOWDNS-DEEP-DIVE.md`
- Laporan ini: `~/workspace/Opencode/wanz-tunnel/SLOWDNS-UPDATE-8.1.15.md`

## Fix1 — handshake HC-auth dilunakkan + echo masuk LOG (2026-12-12)

Tes HP myport 2.9.20 (02:47–02:48 WIB, tipe manual RX, domain
hc-id3-1forcr.zivpn.site) gagal dengan pola yang sama seperti AUTO:
kalibrasi QNAME/EDNS0 gagal → MTU 127 → begin session → sesi mati
tanpa "SlowDNS siap". Jadi kalibrasi AUTO bukan penyebab utama;
tersangka utama adalah handshake Noise: server ePro baru menuntut
HC-auth yang tidak terpenuhi (diagnosis:
`SLOWDNS-DIAGNOSIS-2026-12-12.md` #1).

Perubahan (`slowdns-go/internal/noise/noise.go`, `slowdns.go`):
- Echo `dnstt-hc-only/1:` diterima DENGAN atau TANPA sufiks prologue
  (prologue server bisa kosong) → konfirmasi 19 byte, lanjut sesi polos.
- Echo `hc-release/2:` (dengan atau tanpa sufiks) TIDAK LAGI
  mengembalikan `ErrHCAuthRequired` → konfirmasi 19 byte yang sama,
  lanjut sesi polos. Sentinel dipertahankan untuk kompatibilitas.
  TIDAK ADA seed/sertifikat/offer ePro yang disalin/dipakai.
- Echo handshake yang diterima dicatat ke tab LOG (panjang + hex
  64 byte pertama) lewat hook `noise.SetHandshakeLogFunc`, dan alasan
  gagal membuka sesi dicatat juga (`SlowDNS: gagal membuka sesi: ...`
  di `run()`), karena sebelumnya error hanya muncul di baris status
  `Gagal: ...`.
- Yang lain tidak berubah: jalur manual RX, fallback kalibrasi,
  parameter KCP/smux.

Tes: `go vet` + `go test ./...` lolos (73 tes; baru:
`TestHCReleaseWithoutMaterialContinuesPlain`,
`TestHCOnlyBareEchoAccepted`, `TestHCReleaseBareEchoAccepted`,
`TestHandshakeEchoLogged`). Design gate 0. Versi tetap 2.9.20/34;
APK fix1: `WanzTunnel-2.9.20-myport-fix1.apk`.
