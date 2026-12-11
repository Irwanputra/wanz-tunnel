// Kalibrasi SlowDNS ala "Automatic calibration" HTTP Custom 8.1.15.
//
// Mesin pencari berbasis goodput (SLOWDNS-DEEP-DIVE.md section 5), bukan
// sekadar "lolos/tidak lolos": tiap kandidat tipe record diukur dengan
// probe 16 KiB, kualitasnya diakumulasi, lalu kandidat dibandingkan
// berpasangan sampai yang tercepat secara signifikan (1,25x) menang.
// Hasilnya di-cache per (resolver, domain) dan dipakai lagi lewat fast
// path; revalidasi hanya on-demand saat pemilihan record baru dibutuhkan
// (tidak ada goroutine ticker/interval periodik).
//
// HTTP Custom menguji batas QNAME dan EDNS0 sebelum menyambung: jaringan
// yang memotong DNS besar akan menolak/menjatuhkan query, sehingga batas
// terbesar yang benar-benar lolos harus dicari lebih dulu. Nilai manual
// di profil tidak diubah (hanya dipakai untuk sesi ini).
package slowdns

import (
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"wanz/slowdns/internal/dns"
	"wanz/slowdns/internal/noise"
	"wanz/slowdns/internal/shorttxt"
	"wanz/slowdns/internal/turbotunnel"
)

const (
	// Batas waktu satu query uji. Kalibrasi hanya berjalan saat diminta.
	calibrateTimeout = 1200 * time.Millisecond
	// Anggaran total kalibrasi; sisanya memakai nilai default supaya
	// koneksi tidak tertunda terlalu lama di jaringan yang sangat ketat.
	calibrateBudget = 5 * time.Second
	// Jumlah percobaan per kandidat; satu jawaban valid sudah cukup.
	calibrateSamples = 2

	// Ukuran probe tetap: tiap sampel kalibrasi mengunduh tepat 16 KiB.
	probeBytes = 16384
	// Sampel per kandidat di measureQuality.
	calibrationSamplesPerCandidate = 4
	// Maks sampel dalam satu pencarian (search) di semua kandidat.
	calibrationMaxSamplesPerSearch = 18
	// Maks reset akumulator di measureQuality bila sampel tidak stabil.
	calibrationMaxResets = 1
	// Ambang goodput: kandidat baru harus 1,25x lebih baik dari lawannya.
	calibrationGoodputFactor = 1.25
	// Stabilitas: maxDur <= 3*minDur + 50 ms.
	calibrationStabilityFactor = 3
	calibrationStabilitySlack  = 50 * time.Millisecond
	// Budget probe otomatis: min(sisa waktu / sisa percobaan, 3 detik).
	automaticProbeBudgetMax = 3 * time.Second
	// Tuning pilihan otomatis: timeout keseluruhan 3 detik, maks 3 percobaan.
	tuneAutomaticTimeout     = 3 * time.Second
	tuneAutomaticMaxAttempts = 3
	// Berhenti tuning bila budget per percobaan di bawah nilai ini.
	tuneAutomaticMinBudget = 500 * time.Millisecond
	// Seleksi Automatic: budget per percobaan default 6 detik.
	selectAutomaticBudgetPerAttempt = 6 * time.Second
	// Timeout total seleksi: min(4*budget, 24 detik).
	selectAutomaticTotalBudgetMax = 24 * time.Second
	// Deadline akuisisi kalibrasi maks 6 detik.
	acquireCalibrationDeadlineMax = 6 * time.Second
	// Maks query probe dalam satu sampel goodput (16 KiB / balasan kecil).
	goodputMaxQueriesPerSample = 64
	// Budget QNAME untuk probe Short TXT (target ST ~128 byte).
	goodputShortTXTQName = 128
	// Budget satu probe kalibrasi terautentikasi (handshake Noise +
	// ukur aliran): 6 detik per kandidat, paralel (fix3).
	authCalibProbeBudget = 6 * time.Second
	// Jendela ukur aliran setelah handshake selesai (fix3): maks 2
	// detik menunggu byte terowongan pertama lewat satu stream smux.
	authCalibFlowWindow = 2 * time.Second
)

const (
	// Kode internal jenis muatan (SLOWDNS-DEEP-DIVE.md section 1):
	// HC=61, TU=0xFF00, LC=32, BX=40, ST=0xFF10. Kode 0xFF00 dan 0xFF10
	// adalah kode internal kustom, bukan nomor RR DNS.
	payloadTypeHC uint16 = 61
	payloadTypeTU uint16 = 0xFF00
	payloadTypeLC uint16 = 32
	payloadTypeBX uint16 = 40
	payloadTypeST uint16 = 0xFF10

	// Nomor RR di kawat untuk tipe yang belum punya konstanta di paket dns.
	rrTypeBX uint16 = 40
	rrTypeLC uint16 = 32
	rrTypeHC uint16 = 61
)

var (
	// automaticTuningLimits: batas QNAME yang dicoba saat tuning otomatis.
	automaticTuningLimits = []int{255, 224, 192, 160, 128, 112, 72, 56}
	// qnameSteps: tangga QNAME kalibrasi batas (sama dengan tuning limits).
	qnameSteps = automaticTuningLimits
	// qnameImproveSteps: langkah improveQName (224, 192, 160, 128); 255
	// adalah nilai awal, bukan langkah turun.
	qnameImproveSteps = []int{224, 192, 160, 128}
	// ednsSteps: kandidat EDNS0 (512..4096), dari besar ke kecil.
	ednsSteps = []int{4096, 2048, 1792, 1536, 1400, 1232, 1024, 768, 512}
)

// wireTypeForCode mengembalikan nomor tipe RR di kawat untuk satu kode
// internal, lewat dns.WireType (paket internal/dns).
//
// TU adalah kode internal kustom yang normalisasi wire-nya belum terbukti
// dari statis (SLOWDNS-DEEP-DIVE.md section 2.4) - sementara diprobe
// sebagai NULL (jalur compact-upload terkait NULL, 0xFF0A -> 10). Jangan
// jadikan pemetaan ini fakta; ini placeholder sampai terbukti.
func wireTypeForCode(code uint16) uint16 {
	var pt dns.PayloadType
	switch code {
	case dns.RRTypeNULL:
		pt = dns.PayloadTypeNULL
	case dns.RRTypeTXT:
		pt = dns.PayloadTypeTXT
	case payloadTypeST:
		pt = dns.PayloadTypeST
	case dns.RRTypeDNSKEY:
		pt = dns.PayloadTypeDNSKEY
	case dns.RRTypeSVCB:
		pt = dns.PayloadTypeSVCB
	case dns.RRTypeHTTPS:
		pt = dns.PayloadTypeHTTPS
	case payloadTypeHC:
		pt = dns.PayloadTypeHC
	case payloadTypeLC:
		pt = dns.PayloadTypeLC
	case payloadTypeBX:
		pt = dns.PayloadTypeBX
	}
	if pt != "" {
		if w := dns.WireType(pt); w != 0 {
			return w
		}
	}
	if code == payloadTypeTU {
		// Belum terbukti (lihat komentar di atas): sementara NULL.
		return dns.RRTypeNULL
	}
	return code
}

// calibrationResponseTier mengembalikan tier EDNS per tipe
// (SLOWDNS-DEEP-DIVE.md section 5.3): 512 untuk ST/NS/CNAME/MX/SRV;
// 1232 untuk NULL/LC/BX/DNSKEY/HC/SVCB/HTTPS/TU; 4096 untuk lainnya
// (termasuk TXT 16). code adalah kode internal (ST=0xFF10, TU=0xFF00);
// untuk tipe legacy (CNAME/MX/NS/SRV) code berupa nomor wire-nya.
func calibrationResponseTier(code uint16, shortTXT bool) int {
	if shortTXT || code == payloadTypeST {
		return 512
	}
	switch code {
	case rrTypeNS, rrTypeCNAME, rrTypeMX, rrTypeSRV:
		return 512
	case dns.RRTypeNULL, payloadTypeLC, payloadTypeBX, dns.RRTypeDNSKEY,
		payloadTypeHC, dns.RRTypeSVCB, dns.RRTypeHTTPS, payloadTypeTU:
		return 1232
	default:
		return 4096
	}
}

// candidateName mengembalikan label log untuk satu kandidat AUTO
// (HC/TU/LC/FT/RX/VX/BX/ST atau nama wire-nya).
func candidateName(cand autoCandidate) string {
	if cand.shortTXT {
		return "ST"
	}
	switch cand.code {
	case payloadTypeHC:
		return "HC"
	case payloadTypeTU:
		return "TU"
	case payloadTypeLC:
		return "LC"
	case payloadTypeBX:
		return "BX"
	case dns.RRTypeDNSKEY:
		return "FT"
	case dns.RRTypeSVCB:
		return "VX"
	case dns.RRTypeHTTPS:
		return "RX"
	}
	return typeName(cand.qtype)
}

// calibrationToken membuat token cache kalibrasi "1-<qnameHex>-<ednsHex>"
// (format "1-%x-%x"). Urutan qname dulu lalu edns mengikuti spesifikasi
// tugas; SLOWDNS-DEEP-DIVE.md section 9.5 sempat berhipotesis urutan
// sebaliknya ("1-<EDNS>-<QNAME>") - arti kedua angka itu belum terbukti,
// jadi urutan di sini adalah pilihan spesifikasi, bukan fakta terukur.
func calibrationToken(qnameLimit, ednsLimit int) string {
	return fmt.Sprintf("1-%x-%x", qnameLimit, ednsLimit)
}

// ---------------------------------------------------------------------------
// Kualitas kalibrasi (calibrationQuality)
// ---------------------------------------------------------------------------

// calibrationQuality mengakumulasi hasil sampel probe satu kandidat.
// Goodput dihitung sebagai bytes / (totalNs / 1e9) hanya bila bytes ==
// 16384 persis, minNs > 0, maxNs >= minNs, dan totalNs >= minNs + maxNs;
// bila tidak, goodput sampel itu 0 (sampel tetap dihitung tapi tidak
// berkontribusi). minDur/maxDur adalah durasi total tercepat/terlambat
// antar sampel. avgGoodput = totalBytes / (totalDur / 1e9).
//
// Field kelima sampel kalibrasi HC (maxArg5 di struct+0x38) artinya belum
// terbukti (SLOWDNS-DEEP-DIVE.md section 5.5) - tidak dimodelkan di sini.
type calibrationQuality struct {
	count      int
	minDur     int64 // ns, durasi total tercepat antar sampel
	maxDur     int64 // ns, durasi total terlambat antar sampel
	totalBytes int64
	totalDur   int64 // ns
	minGoodput float64
	maxGoodput float64
	avgGoodput float64
}

// add mengakumulasi satu sampel probe.
func (q *calibrationQuality) add(bytes int, totalNs, minNs, maxNs int64) {
	q.count++
	if q.count == 1 || totalNs < q.minDur {
		q.minDur = totalNs
	}
	if totalNs > q.maxDur {
		q.maxDur = totalNs
	}
	q.totalBytes += int64(bytes)
	q.totalDur += totalNs
	goodput := 0.0
	if bytes == probeBytes && minNs > 0 && maxNs >= minNs && totalNs >= minNs+maxNs {
		goodput = float64(bytes) / (float64(totalNs) / 1e9)
	}
	if q.count == 1 || goodput < q.minGoodput {
		q.minGoodput = goodput
	}
	if goodput > q.maxGoodput {
		q.maxGoodput = goodput
	}
	if q.totalDur > 0 {
		q.avgGoodput = float64(q.totalBytes) / (float64(q.totalDur) / 1e9)
	}
}

// addSample mengakumulasi satu calibrationSample.
func (q *calibrationQuality) addSample(s calibrationSample) {
	q.add(s.bytes, s.totalNs, s.minNs, s.maxNs)
}

// reset mengosongkan akumulator (dipakai measureQuality saat retry).
func (q *calibrationQuality) reset() {
	*q = calibrationQuality{}
}

// stable melaporkan apakah kualitas ini stabil: butuh >= 2 sampel,
// minDur > 0, dan maxDur <= 3*minDur + 50 ms.
func (q *calibrationQuality) stable() bool {
	return q.count >= 2 && q.minDur > 0 &&
		q.maxDur <= calibrationStabilityFactor*q.minDur+int64(calibrationStabilitySlack)
}

// improves mengembalikan true hanya bila SEMUA kondisi terpenuhi:
// count >= 2; stabil (minDur > 0 dan maxDur <= 3*minDur + 50 ms);
// minGoodput >= 1,25x other.maxGoodput; avgGoodput > 1,25x
// other.avgGoodput. other nil dianggap kualitas kosong.
func (q *calibrationQuality) improves(other *calibrationQuality) bool {
	if other == nil {
		other = &calibrationQuality{}
	}
	if !q.stable() {
		return false
	}
	if q.minGoodput < calibrationGoodputFactor*other.maxGoodput {
		return false
	}
	if !(q.avgGoodput > calibrationGoodputFactor*other.avgGoodput) {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// Sampel, prober, dan measure
// ---------------------------------------------------------------------------

// calibrationSample adalah satu hasil probe berwaktu: jumlah byte yang
// diunduh, durasi total, dan durasi balasan tercepat/terlambat di dalam
// sampel itu.
type calibrationSample struct {
	bytes   int
	totalNs int64
	minNs   int64
	maxNs   int64
}

// calibrationProber menghasilkan satu sampel; false = probe gagal
// (sampel tidak dihitung).
type calibrationProber func(ctx context.Context) (calibrationSample, bool)

// sampleBudget membatasi jumlah total sampel dalam satu pencarian
// (maks 18). Dipakai bersama oleh semua kandidat yang diukur paralel.
type sampleBudget struct {
	mu   sync.Mutex
	used int
	max  int
}

func newSampleBudget(max int) *sampleBudget {
	return &sampleBudget{max: max}
}

// take mengambil satu jatah sampel; false bila jatah habis.
func (b *sampleBudget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used >= b.max {
		return false
	}
	b.used++
	return true
}

func (b *sampleBudget) usedCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// measureQuality mengukur satu kandidat: sampai 4 sampel, akumulasi via
// add, early-return saat count >= 2 dan stabil. Bila 4 sampel tidak
// stabil, reset akumulator dan tambah ulang sampel terakhir saja, lalu
// ukur lagi sampai 4; maks 1 reset/retry. Berhenti lebih awal bila ctx
// batal atau budget sampel habis, dan bila satu probe gagal.
func measureQuality(ctx context.Context, probe calibrationProber, budget *sampleBudget) *calibrationQuality {
	q := &calibrationQuality{}
	resets := 0
	var last calibrationSample
	haveLast := false
	for {
		for q.count < calibrationSamplesPerCandidate {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return q
				}
			}
			if budget != nil && !budget.take() {
				return q
			}
			s, ok := probe(ctx)
			if !ok {
				return q
			}
			last, haveLast = s, true
			q.addSample(s)
			if q.count >= 2 && q.stable() {
				return q
			}
		}
		if resets >= calibrationMaxResets || !haveLast {
			return q
		}
		resets++
		q.reset()
		q.addSample(last)
	}
}

// automaticProbeBudget menghitung budget satu percobaan probe:
// min(sisa waktu / sisa percobaan, 3 detik); tanpa deadline -> 3 detik.
func automaticProbeBudget(deadline time.Time, attemptsLeft int) time.Duration {
	if attemptsLeft <= 0 {
		attemptsLeft = 1
	}
	if deadline.IsZero() {
		return automaticProbeBudgetMax
	}
	per := time.Until(deadline) / time.Duration(attemptsLeft)
	if per > automaticProbeBudgetMax {
		per = automaticProbeBudgetMax
	}
	if per < 0 {
		per = 0
	}
	return per
}

// improveQName mengembalikan langkah QNAME berikutnya yang lebih kecil
// setelah limit (224, 192, 160, 128); 0 bila sudah di langkah terakhir.
// 255 adalah nilai awal, bukan langkah turun.
func improveQName(limit int) int {
	for _, v := range qnameImproveSteps {
		if v < limit {
			return v
		}
	}
	return 0
}

// tuneAutomaticChoice mencari batas QNAME terbaik untuk satu kandidat:
// timeout keseluruhan 3 detik, loop maks 3 percobaan, berhenti bila
// budget per percobaan di bawah 500 ms. Nilai manual qnameLimit dipakai
// sebagai kandidat awal; ednsLimit diteruskan apa adanya.
func tuneAutomaticChoice(spec resolverSpec, domain dns.Name, qtype uint16, qnameLimit, ednsLimit int, diagnostics bool, logf func(string, ...interface{})) (int, int) {
	return tuneAutomaticChoiceWithCandidates(spec, domain, qtype, candidates(qnameLimit, automaticTuningLimits), ednsLimit, diagnostics, logf)
}

// tuneAutomaticChoiceWithCandidates sama dengan tuneAutomaticChoice tetapi
// dengan daftar kandidat QNAME yang diberikan pemanggil.
func tuneAutomaticChoiceWithCandidates(spec resolverSpec, domain dns.Name, qtype uint16, qnameCandidates []int, ednsLimit int, diagnostics bool, logf func(string, ...interface{})) (int, int) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	deadline := time.Now().Add(tuneAutomaticTimeout)
	attempts := 0
	for _, q := range qnameCandidates {
		if attempts >= tuneAutomaticMaxAttempts {
			break
		}
		budget := automaticProbeBudget(deadline, tuneAutomaticMaxAttempts-attempts)
		if budget < tuneAutomaticMinBudget {
			logf("SlowDNS: tuning berhenti: budget per percobaan %v di bawah 500 ms", budget)
			break
		}
		attempts++
		if limitWorks(spec, domain, qtype, q, ednsLimit, diagnostics, time.Now().Add(budget), nil) {
			return q, ednsLimit
		}
	}
	return 0, ednsLimit
}

// ---------------------------------------------------------------------------
// Cache hasil kalibrasi per (resolver, domain) - in-memory saja.
// ---------------------------------------------------------------------------

// calibrationCacheKey mengikat satu hasil kalibrasi ke satu pasangan
// (resolver, domain).
type calibrationCacheKey struct {
	resolver string
	domain   string
}

func calibrationCacheKeyFor(spec resolverSpec, domain dns.Name) calibrationCacheKey {
	return calibrationCacheKey{resolver: spec.kind + "://" + spec.addr, domain: domain.String()}
}

// calibrationCacheEntry adalah satu hasil kalibrasi yang tersimpan:
// pilihan terbaik + token cache "1-<qnameHex>-<ednsHex>".
type calibrationCacheEntry struct {
	qtype      uint16
	shortTXT   bool
	qnameLimit int
	ednsLimit  int
	token      string
	avgGoodput float64
	updated    time.Time
}

// calibrationCacheStore menyimpan entri kalibrasi per (resolver, domain).
type calibrationCacheStore struct {
	mu      sync.Mutex
	entries map[calibrationCacheKey]calibrationCacheEntry
}

func newCalibrationCacheStore() *calibrationCacheStore {
	return &calibrationCacheStore{entries: make(map[calibrationCacheKey]calibrationCacheEntry)}
}

func (s *calibrationCacheStore) get(key calibrationCacheKey) (calibrationCacheEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	return e, ok
}

func (s *calibrationCacheStore) put(key calibrationCacheKey, entry calibrationCacheEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = entry
}

func (s *calibrationCacheStore) forget(key calibrationCacheKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
}

// calibrationCache adalah cache hasil kalibrasi global (in-memory).
var calibrationCache = newCalibrationCacheStore()

// recordSelection adalah pilihan record hasil seleksi Automatic yang
// tersimpan untuk satu (resolver, domain).
type recordSelection struct {
	code       uint16 // kode internal (HC=61, TU=0xFF00, ST=0xFF10, ...)
	qtype      uint16 // nomor wire yang dipakai untuk query
	shortTXT   bool
	qnameLimit int
	ednsLimit  int
	token      string // "1-<qnameHex>-<ednsHex>"
}

// recordSelectionCacheStore menyimpan pilihan record per (resolver, domain).
type recordSelectionCacheStore struct {
	mu      sync.Mutex
	entries map[calibrationCacheKey]recordSelection
}

func newRecordSelectionCacheStore() *recordSelectionCacheStore {
	return &recordSelectionCacheStore{entries: make(map[calibrationCacheKey]recordSelection)}
}

func (s *recordSelectionCacheStore) get(key calibrationCacheKey) (recordSelection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[key]
	return e, ok
}

func (s *recordSelectionCacheStore) put(key calibrationCacheKey, sel recordSelection) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries[key] = sel
}

// forget melupakan pilihan record yang tersimpan (dipakai bila hasil race
// seleksi tidak valid).
func (s *recordSelectionCacheStore) forget(key calibrationCacheKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, key)
}

// recordSelectionCache adalah cache pilihan record global (in-memory).
var recordSelectionCache = newRecordSelectionCacheStore()

// orderCandidatesWithCache memindah kandidat preferred dari cache ke
// depan urutan; kandidat lain mempertahankan urutan relatifnya.
func orderCandidatesWithCache(cands []autoCandidate, sel *recordSelection) []autoCandidate {
	out := append([]autoCandidate(nil), cands...)
	if sel == nil {
		return out
	}
	for i, c := range out {
		if c.code == sel.code && c.shortTXT == sel.shortTXT {
			if i == 0 {
				return out
			}
			ordered := []autoCandidate{out[i]}
			ordered = append(ordered, out[:i]...)
			ordered = append(ordered, out[i+1:]...)
			return ordered
		}
	}
	return out
}

// acquireCalibrationDeadline membatasi deadline satu langkah akuisisi
// kalibrasi sampai maks 6 detik.
func acquireCalibrationDeadline(d time.Duration) time.Duration {
	if d <= 0 || d > acquireCalibrationDeadlineMax {
		return acquireCalibrationDeadlineMax
	}
	return d
}

// revalidateCalibration memeriksa ulang satu entri cache dengan satu
// probe liveness. Hanya dipanggil on-demand saat pemilihan record baru
// dibutuhkan (dari findUsableAutomaticSession); tidak ada ticker.
func revalidateCalibration(spec resolverSpec, domain dns.Name, entry calibrationCacheEntry, timeout time.Duration) bool {
	return probeQTypeSpec(spec, domain, entry.qtype, acquireCalibrationDeadline(timeout))
}

// findUsableAutomaticSession adalah fast path seleksi Automatic: coba
// kandidat dari cache dulu (revalidasi on-demand dengan satu probe).
// Mengembalikan (wire, shortTXT, ok).
func findUsableAutomaticSession(spec resolverSpec, domain dns.Name, timeout time.Duration, logf func(string, ...interface{})) (uint16, bool, bool) {
	key := calibrationCacheKeyFor(spec, domain)
	if entry, ok := calibrationCache.get(key); ok {
		if revalidateCalibration(spec, domain, entry, timeout) {
			return entry.qtype, entry.shortTXT, true
		}
		return 0, false, false
	}
	sel, ok := recordSelectionCache.get(key)
	if !ok {
		return 0, false, false
	}
	if probeQTypeSpec(spec, domain, sel.qtype, acquireCalibrationDeadline(timeout)) {
		return sel.qtype, sel.shortTXT, true
	}
	return 0, false, false
}

// ---------------------------------------------------------------------------
// Prober goodput produksi + race + seleksi Automatic
// ---------------------------------------------------------------------------

// goodputProber membuat prober yang mengunduh tepat 16384 byte lewat
// query probe berulang dan mencatat waktu tiap balasan. Satu sampel =
// satu unduhan 16 KiB; gagal bila ctx batal, query gagal, balasan tidak
// valid, atau 16384 byte tidak terkumpul sebelum batas query.
// Kandidat ST memakai query Short TXT (budget QNAME 128); kandidat lain
// memakai envelope dnstt klasik dengan EDNS tier per tipenya.
// Catatan: server tanpa -diagnostics umumnya hanya membalas ack kecil,
// sehingga sampel bisa gagal terkumpul - dalam hal itu seleksi jatuh ke
// fallback probe liveness di calibrateQType.
func goodputProber(spec resolverSpec, domain dns.Name, cand autoCandidate, diagnostics bool, noteReply func(int)) calibrationProber {
	wire := cand.qtype
	ednsLimit := calibrationResponseTier(cand.code, cand.shortTXT)
	return func(ctx context.Context) (calibrationSample, bool) {
		tr, err := openTransport(spec)
		if err != nil {
			return calibrationSample{}, false
		}
		defer tr.Close()

		clientID := turbotunnel.NewClientID()
		var dataLen int
		if cand.shortTXT {
			dataLen = shorttxt.PayloadSizeForQName(goodputShortTXTQName, domain)
		} else {
			capacity := dnsNameCapacity(domain, 0)
			dataLen = capacity - 8 - 1 - numPadding - 1
			if dataLen > 200 {
				dataLen = 200 // buildQuery menolak paket >= 224
			}
		}
		if dataLen < 1 {
			return calibrationSample{}, false
		}
		payload := make([]byte, dataLen)
		if diagnostics {
			// Probe dummy-data: isi acak, bukan nol.
			rand.Read(payload)
		}
		build := func() ([]byte, error) {
			if cand.shortTXT {
				if ednsLimit > 0 {
					return shorttxt.BuildQueryWithEDNS([8]byte(clientID), domain, payload, ednsLimit)
				}
				return shorttxt.BuildQueryForQName([8]byte(clientID), domain, payload, goodputShortTXTQName)
			}
			return buildQuery(clientID, domain, wire, payload, ednsLimit)
		}

		var total int
		var minNs, maxNs int64
		queries := 0
		start := time.Now()
		for total < probeBytes {
			if ctx != nil {
				if err := ctx.Err(); err != nil {
					return calibrationSample{}, false
				}
			}
			if queries >= goodputMaxQueriesPerSample {
				return calibrationSample{}, false
			}
			buf, err := build()
			if err != nil {
				return calibrationSample{}, false
			}
			timeout := calibrateTimeout
			if ctx != nil {
				if deadline, ok := ctx.Deadline(); ok {
					if remaining := time.Until(deadline); remaining < timeout {
						timeout = remaining
					}
				}
			}
			if timeout <= 0 {
				return calibrationSample{}, false
			}
			if err := tr.SetDeadline(time.Now().Add(timeout)); err != nil {
				return calibrationSample{}, false
			}
			t0 := time.Now()
			if _, err := tr.WriteTo(buf, tr.addr); err != nil {
				return calibrationSample{}, false
			}
			queries++
			var rsp [4096]byte
			n, _, err := tr.ReadFrom(rsp[:])
			if err != nil {
				return calibrationSample{}, false
			}
			ns := time.Since(t0).Nanoseconds()
			msg, err := dns.MessageFromWireFormat(rsp[:n])
			if err != nil {
				continue
			}
			if msg.Flags&0x8000 != 0x8000 || msg.Rcode() != dns.RcodeNoError {
				continue
			}
			valid := false
			for _, q := range msg.Question {
				if _, ok := q.Name.TrimSuffix(domain); ok {
					valid = true
					break
				}
			}
			if !valid {
				continue
			}
			if queries == 1 || ns < minNs {
				minNs = ns
			}
			if ns > maxNs {
				maxNs = ns
			}
			total += n
			if noteReply != nil {
				noteReply(n)
			}
		}
		totalNs := time.Since(start).Nanoseconds()
		return calibrationSample{bytes: probeBytes, totalNs: totalNs, minNs: minNs, maxNs: maxNs}, true
	}
}

// raceAutomaticCandidates mengukur semua kandidat secara paralel (satu
// goroutine per kandidat, budget sampel bersama maks 18), lalu memilih
// pemenang lewat turnamen improves() sesuai urutan kandidat: penantang
// menang hanya bila kualitasnya improves() atas pemenang bertahan.
// Mengembalikan (pemenang, kualitas, ok); ok=false bila tidak ada
// kandidat yang stabil dengan goodput > 0.
func raceAutomaticCandidates(ctx context.Context, cands []autoCandidate, proberFor func(autoCandidate) calibrationProber, logf func(string, ...interface{})) (autoCandidate, *calibrationQuality, bool) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	if len(cands) == 0 {
		return autoCandidate{}, nil, false
	}
	type raceResult struct {
		cand autoCandidate
		q    *calibrationQuality
	}
	results := make([]raceResult, len(cands))
	budget := newSampleBudget(calibrationMaxSamplesPerSearch)
	var wg sync.WaitGroup
	for i, cand := range cands {
		wg.Add(1)
		go func(i int, cand autoCandidate) {
			defer wg.Done()
			results[i] = raceResult{cand: cand, q: measureQuality(ctx, proberFor(cand), budget)}
		}(i, cand)
	}
	wg.Wait()

	best := results[0]
	for _, r := range results[1:] {
		if r.q.improves(best.q) {
			best = r
		}
	}
	if best.q == nil || !best.q.stable() || best.q.avgGoodput <= 0 {
		return autoCandidate{}, best.q, false
	}
	logf("SlowDNS: race kalibrasi memilih %s (goodput rata-rata %.0f B/s)", candidateName(best.cand), best.q.avgGoodput)
	return best.cand, best.q, true
}

// ---------------------------------------------------------------------------
// Kalibrasi terautentikasi (fix3): race lewat sesi Noise sungguhan
// ---------------------------------------------------------------------------

// authenticatedProbeResult adalah hasil satu kandidat kalibrasi
// terautentikasi: apakah handshake Noise (prologue
// "dnstt-calibration/1") selesai, berapa lama, dan berapa byte data
// terowongan TERDEKRIPSI yang mengalir lewat sesi itu. Byte wire
// respons mentah TIDAK dihitung — ack kosong server (mis. jawaban
// HTTPS 8 byte `00 01 00 ff 00 00 01 01` yang membanjir di tes fix2)
// membawa nol byte terowongan dan tidak boleh memalsukan skor.
type authenticatedProbeResult struct {
	cand         autoCandidate
	handshakeOK  bool
	handshakeDur time.Duration
	bytesRead    int
	err          error
}

// authenticatedProber mengukur satu kandidat lewat sesi Noise sungguhan.
type authenticatedProber func(ctx context.Context, cand autoCandidate) authenticatedProbeResult

// selectAuthenticatedWinner memilih pemenang dari hasil race
// terautentikasi: hanya kandidat yang handshake-nya selesai yang bisa
// menang; di antara mereka, byte terbaca terbanyak menang, seri
// diputus handshake tercepat. Kandidat tanpa handshake yang selesai
// (err != nil) tidak pernah menang — ST tidak bisa menang secara acak
// bila RX melayani.
func selectAuthenticatedWinner(results []authenticatedProbeResult) (autoCandidate, bool) {
	var best *authenticatedProbeResult
	for i := range results {
		r := &results[i]
		if !r.handshakeOK {
			continue
		}
		if best == nil || r.bytesRead > best.bytesRead ||
			(r.bytesRead == best.bytesRead && r.handshakeDur < best.handshakeDur) {
			best = r
		}
	}
	if best == nil {
		return autoCandidate{}, false
	}
	return best.cand, true
}

// probeAuthenticatedCandidate mengukur satu kandidat: bangun transport
// + DNSPacketConn untuk qtype kandidat itu, KCP, lalu handshake Noise
// lewat noise.NewCalibrationClient (prologue "dnstt-calibration/1")
// memakai pubkey server dari profil. Bila handshake selesai, ukur
// aliran lewat satu stream smux (server SSH di ujung terowongan
// mengirim banner begitu stream dibuka). Kegagalan di tahap mana pun
// dicatat di err; sumber daya selalu ditutup.
func probeAuthenticatedCandidate(ctx context.Context, spec resolverSpec, domain dns.Name, pubkey []byte, cand autoCandidate, logf func(string, ...interface{})) authenticatedProbeResult {
	res := authenticatedProbeResult{cand: cand}
	if len(pubkey) == 0 {
		res.err = fmt.Errorf("pubkey kosong")
		return res
	}
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	tr, err := openTransport(spec)
	if err != nil {
		res.err = err
		return res
	}
	defer tr.Close()

	wire := cand.qtype
	ednsLimit := calibrationResponseTier(cand.code, cand.shortTXT)
	compactQuery := cand.code == payloadTypeTU || cand.code == payloadTypeLC
	// MTU seperti openSession (qnameLimit 0 = default 255).
	var mtu int
	if cand.code == payloadTypeLC {
		mtu = limitedTransportMTU(domain, 0)
	} else {
		mtu = dnsNameCapacity(domain, 0) - 8 - 1 - numPadding - 1
	}
	if mtu < 80 {
		res.err = fmt.Errorf("MTU %d terlalu kecil", mtu)
		return res
	}
	pconn := NewDNSPacketConnMode(tr.PacketConn, tr.addr, domain, wire, ednsLimit, 0, cand.shortTXT, compactQuery, logf)
	defer pconn.Close()

	conn, err := kcp.NewConn2(tr.addr, nil, 0, 0, pconn)
	if err != nil {
		res.err = err
		return res
	}
	defer conn.Close()
	conn.SetStreamMode(true)
	conn.SetNoDelay(1, 20, 2, 1)
	conn.SetACKNoDelay(!cand.shortTXT)
	conn.SetWriteDelay(false)
	conn.SetWindowSize(512, 512)
	if !conn.SetMtu(mtu) {
		res.err = fmt.Errorf("SetMtu gagal")
		return res
	}
	// Deadline probe: maks 6 detik per kandidat (dibatasi deadline ctx).
	deadline := time.Now().Add(authCalibProbeBudget)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := conn.SetDeadline(deadline); err != nil {
		res.err = err
		return res
	}
	t0 := time.Now()
	rw, err := noise.NewCalibrationClient(conn, pubkey)
	res.handshakeDur = time.Since(t0)
	if err != nil {
		res.err = err
		return res
	}
	if rw == nil {
		res.err = fmt.Errorf("server tidak meng-echo kalibrasi")
		return res
	}
	defer rw.Close()
	res.handshakeOK = true
	res.bytesRead = measureAuthenticatedFlow(rw, deadline)
	return res
}

// measureAuthenticatedFlow membuka satu stream smux di atas sesi Noise
// yang sudah handshake lalu menghitung byte terowongan yang terbaca
// sampai jendela habis (maks authCalibFlowWindow, dibatasi deadline).
// 0 byte bukan error — handshake yang selesai tetap tercatat; skor
// pemenang memakai byte ini sebagai pembeda. Tanpa menulis apa pun:
// server SSH di ujung terowongan mengirim banner begitu stream dibuka.
func measureAuthenticatedFlow(rw io.ReadWriteCloser, deadline time.Time) int {
	window := time.Until(deadline)
	if window > authCalibFlowWindow {
		window = authCalibFlowWindow
	}
	if window <= 0 {
		return 0
	}
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.KeepAliveTimeout = idleTimeout
	cfg.MaxFrameSize = 32768
	cfg.MaxReceiveBuffer = 16 * 1024 * 1024
	cfg.MaxStreamBuffer = 4 * 1024 * 1024
	sess, err := smux.Client(rw, cfg)
	if err != nil {
		return 0
	}
	defer sess.Close()
	stream, err := sess.OpenStream()
	if err != nil {
		return 0
	}
	defer stream.Close()
	if err := stream.SetReadDeadline(time.Now().Add(window)); err != nil {
		return 0
	}
	buf := make([]byte, 4096)
	total := 0
	for {
		n, err := stream.Read(buf)
		total += n
		if err != nil {
			break
		}
	}
	return total
}

// raceAuthenticatedCandidates mengukur semua kandidat secara paralel
// lewat probe terautentikasi, mencatat hasil per kandidat ke LOG, lalu
// memilih pemenang lewat selectAuthenticatedWinner. Mengembalikan
// (pemenang, true) bila ada kandidat yang handshake-nya selesai.
func raceAuthenticatedCandidates(ctx context.Context, cands []autoCandidate, probe authenticatedProber, logf func(string, ...interface{})) (autoCandidate, bool) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	if len(cands) == 0 {
		return autoCandidate{}, false
	}
	results := make([]authenticatedProbeResult, len(cands))
	var wg sync.WaitGroup
	for i, cand := range cands {
		wg.Add(1)
		go func(i int, cand autoCandidate) {
			defer wg.Done()
			results[i] = probe(ctx, cand)
		}(i, cand)
	}
	wg.Wait()

	for _, r := range results {
		if r.handshakeOK {
			logf("SlowDNS: kalibrasi terautentikasi • %s: handshake OK, %d byte dalam %v", candidateName(r.cand), r.bytesRead, r.handshakeDur.Round(time.Millisecond))
		} else {
			logf("SlowDNS: kalibrasi terautentikasi • %s: handshake gagal (%v)", candidateName(r.cand), r.err)
		}
	}
	winner, ok := selectAuthenticatedWinner(results)
	if ok {
		logf("SlowDNS: kalibrasi AUTO memilih %s (terautentikasi)", candidateName(winner))
	}
	return winner, ok
}

// selectAutomaticRecord memilih tipe Automatic ala HC: budget per
// percobaan default 6 detik, timeout total min(4*budget, 24 detik),
// fast path findUsableAutomaticSession (kandidat cache dulu), gagal ->
// race paralel antar kandidat; hasil race tidak valid -> lupakan cache
// (recordSelectionCache.forget). Mengembalikan (wire, shortTXT, ok).
func selectAutomaticRecord(spec resolverSpec, domain dns.Name, pubkey []byte, perAttemptBudget time.Duration, diagnostics bool, logf func(string, ...interface{})) (uint16, bool, bool) {
	if logf == nil {
		logf = func(string, ...interface{}) {}
	}
	if perAttemptBudget <= 0 {
		perAttemptBudget = selectAutomaticBudgetPerAttempt
	}
	total := 4 * perAttemptBudget
	if total > selectAutomaticTotalBudgetMax {
		total = selectAutomaticTotalBudgetMax
	}
	ctx, cancel := context.WithTimeout(context.Background(), total)
	defer cancel()
	key := calibrationCacheKeyFor(spec, domain)

	// Fast path: kandidat dari cache (revalidasi on-demand).
	if wire, st, ok := findUsableAutomaticSession(spec, domain, acquireCalibrationDeadline(perAttemptBudget), logf); ok {
		logf("SlowDNS: kalibrasi AUTO memakai cache: tipe %s", typeName(wire))
		return wire, st, true
	}

	// Race paralel; preferred cache dipindah ke depan.
	var sel *recordSelection
	if s, ok := recordSelectionCache.get(key); ok {
		sel = &s
	}
	cands := orderCandidatesWithCache(autoCandidates, sel)

	// fix3: race terautentikasi dulu (bila pubkey tersedia) — tiap
	// kandidat diukur lewat SESI NOISE SUNGGUHAN (NewCalibrationClient,
	// prologue "dnstt-calibration/1"); hanya byte terowongan
	// terdekripsi yang dihitung. Server tanpa -diagnostics hanya
	// membalas ack kecil sehingga race mentah tidak pernah bisa
	// memilih RX; race ini yang membedakan tipe yang benar-benar
	// dilayani server (RX/VX) dari tipe yang query-nya tidak dijawab
	// (ST). Gagal di sini -> jatuh ke race mentah di bawah (server
	// lama tanpa prologue kalibrasi), bukan langsung gagal.
	if len(pubkey) > 0 {
		authCtx, authCancel := context.WithTimeout(context.Background(), selectAutomaticTotalBudgetMax)
		winner, ok := raceAuthenticatedCandidates(authCtx, cands, func(actx context.Context, cand autoCandidate) authenticatedProbeResult {
			return probeAuthenticatedCandidate(actx, spec, domain, pubkey, cand, logf)
		}, logf)
		authCancel()
		if ok {
			ednsLimit := calibrationResponseTier(winner.code, winner.shortTXT)
			token := calibrationToken(255, ednsLimit)
			calibrationCache.put(key, calibrationCacheEntry{
				qtype: winner.qtype, shortTXT: winner.shortTXT,
				qnameLimit: 255, ednsLimit: ednsLimit,
				token: token, updated: time.Now(),
			})
			recordSelectionCache.put(key, recordSelection{
				code: winner.code, qtype: winner.qtype, shortTXT: winner.shortTXT,
				qnameLimit: 255, ednsLimit: ednsLimit, token: token,
			})
			return winner.qtype, winner.shortTXT, true
		}
		logf("SlowDNS: kalibrasi terautentikasi: tidak ada tipe yang handshake-nya selesai, coba race mentah")
	}

	winner, quality, ok := raceAutomaticCandidates(ctx, cands, func(cand autoCandidate) calibrationProber {
		return goodputProber(spec, domain, cand, diagnostics, nil)
	}, logf)
	if !ok {
		// Hasil race tidak valid: lupakan cache.
		recordSelectionCache.forget(key)
		return 0, false, false
	}

	ednsLimit := calibrationResponseTier(winner.code, winner.shortTXT)
	token := calibrationToken(255, ednsLimit)
	calibrationCache.put(key, calibrationCacheEntry{
		qtype: winner.qtype, shortTXT: winner.shortTXT,
		qnameLimit: 255, ednsLimit: ednsLimit,
		token: token, avgGoodput: quality.avgGoodput, updated: time.Now(),
	})
	recordSelectionCache.put(key, recordSelection{
		code: winner.code, qtype: winner.qtype, shortTXT: winner.shortTXT,
		qnameLimit: 255, ednsLimit: ednsLimit, token: token,
	})
	logf("SlowDNS: kalibrasi AUTO memilih %s (goodput rata-rata %.0f B/s, token %s)", candidateName(winner), quality.avgGoodput, token)
	return winner.qtype, winner.shortTXT, true
}

// ---------------------------------------------------------------------------
// Kalibrasi batas QNAME/EDNS0 (entry point lama, dipertahankan)
// ---------------------------------------------------------------------------

// calibrateLimits mencari batas QNAME lalu EDNS0 terbesar yang lolos
// resolver. Mengembalikan 0 untuk batas yang tidak lolos (0 = default).
// Bila diagnostics aktif, probe memakai data dummy acak (bukan nol) dan
// ukuran reply terbesar yang diterima dicatat ke log - meniru diagnostics
// HTTP Custom 8.1.15 (D8); verifikasi ukuran penuh butuh -diagnostics
// aktif di server tujuan.
func calibrateLimits(
	spec resolverSpec,
	domain dns.Name,
	qtype uint16,
	qnameLimit, ednsLimit int,
	diagnostics bool,
	logf func(string, ...interface{}),
) (int, int) {
	if spec.kind != "udp" {
		logf("SlowDNS: kalibrasi batas dilewati untuk resolver %s (berbasis TCP)", strings.ToUpper(spec.kind))
		return qnameLimit, ednsLimit
	}
	qc := candidates(qnameLimit, qnameSteps)
	ec := candidatesEDNS(ednsLimit)
	logf("SlowDNS: kalibrasi batas • QNAME %v • EDNS0 %v", qc, ec)
	deadline := time.Now().Add(calibrateBudget)

	largestReply := 0
	noteReply := func(n int) {
		if n > largestReply {
			largestReply = n
		}
	}

	// QNAME: tuning otomatis HC (maks 3 percobaan, timeout 3 detik,
	// berhenti bila budget per percobaan di bawah 500 ms).
	chosenQ, _ := tuneAutomaticChoiceWithCandidates(spec, domain, qtype, qc, ednsLimit, diagnostics, logf)
	if chosenQ == 0 {
		logf("SlowDNS: kalibrasi QNAME gagal; memakai nilai default")
	} else {
		logf("SlowDNS: kalibrasi QNAME lolos %d byte", chosenQ)
	}

	chosenE := 0
	for _, e := range ec {
		if time.Now().After(deadline) {
			break
		}
		if limitWorks(spec, domain, qtype, chosenQ, e, diagnostics, deadline, noteReply) {
			chosenE = e
			logf("SlowDNS: kalibrasi EDNS0 lolos %d byte", e)
			break
		}
	}
	if chosenE == 0 {
		logf("SlowDNS: kalibrasi EDNS0 gagal; memakai nilai default")
	}
	if diagnostics && largestReply > 0 {
		logf("SlowDNS: Largest reply received during calibration %d B", largestReply)
	}
	return chosenQ, chosenE
}

// candidates menyusun daftar uji: nilai terpasang (atau maksimum) lebih dulu,
// lalu batas standar yang lebih kecil.
func candidates(configured int, steps []int) []int {
	start := configured
	if start <= 0 {
		start = steps[0]
	}
	out := []int{start}
	for _, v := range steps {
		if v < start {
			out = append(out, v)
		}
	}
	return out
}

// candidatesEDNS menyusun daftar uji EDNS0. Bila tidak ada nilai manual
// (configured <= 0), 1232 didahulukan — 1232 adalah default MTU server
// ePro baru (SLOWDNS-DIFF.md D12) dan jauh lebih konservatif daripada
// 4096 di jaringan yang memotong paket DNS besar — lalu diikuti tangga
// standar dari besar ke kecil.
func candidatesEDNS(configured int) []int {
	if configured > 0 {
		return candidates(configured, ednsSteps)
	}
	out := []int{1232}
	for _, v := range ednsSteps {
		if v != 1232 {
			out = append(out, v)
		}
	}
	return out
}

// limitWorks mengirim query data berukuran penuh untuk batas tertentu dan
// menerima jawaban DNS valid dari resolver/server.
func limitWorks(spec resolverSpec, domain dns.Name, qtype uint16, qnameLimit, ednsLimit int, diagnostics bool, deadline time.Time, noteReply func(int)) bool {
	capacity := dnsNameCapacity(domain, qnameLimit)
	// clientid(8) + prefiks padding(1) + padding(3) + prefiks data(1)
	dataLen := capacity - 8 - 1 - numPadding - 1
	if dataLen < 1 || capacity < 80 {
		return false
	}
	if dataLen > 200 {
		dataLen = 200 // buildQuery menolak paket ≥ 224
	}
	payload := make([]byte, dataLen)
	if diagnostics {
		// Probe dummy-data: isi acak, bukan nol — jawaban NOERROR kosong
		// tidak cukup; ukuran yang benar-benar lolos yang diuji.
		rand.Read(payload)
	}
	for attempt := 0; attempt < calibrateSamples; attempt++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		timeout := calibrateTimeout
		if remaining < timeout {
			timeout = remaining
		}
		if ok, _ := probeLimits(spec, domain, qtype, payload, ednsLimit, timeout, noteReply); ok {
			return true
		}
	}
	return false
}

// probeLimits mengirim satu query uji dan menunggu jawaban NOERROR yang
// menyebut domain tunnel. Mengembalikan (lolos, ukuran reply terbesar
// yang terlihat selama probe ini). noteReply boleh nil.
func probeLimits(spec resolverSpec, domain dns.Name, qtype uint16, payload []byte, ednsLimit int, timeout time.Duration, noteReply func(int)) (bool, int) {
	tr, err := openTransport(spec)
	if err != nil {
		return false, 0
	}
	defer tr.Close()

	buf, err := buildQuery(turbotunnel.NewClientID(), domain, qtype, payload, ednsLimit)
	if err != nil {
		return false, 0
	}
	if err := tr.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false, 0
	}
	if _, err := tr.WriteTo(buf, tr.addr); err != nil {
		return false, 0
	}
	largest := 0
	var rsp [4096]byte
	for {
		n, _, err := tr.ReadFrom(rsp[:])
		if err != nil {
			return false, largest
		}
		if n > largest {
			largest = n
			if noteReply != nil {
				noteReply(n)
			}
		}
		msg, err := dns.MessageFromWireFormat(rsp[:n])
		if err != nil {
			continue
		}
		if msg.Flags&0x8000 != 0x8000 || msg.Rcode() != dns.RcodeNoError {
			continue
		}
		for _, q := range msg.Question {
			if _, ok := q.Name.TrimSuffix(domain); ok {
				return true, largest
			}
		}
	}
}
