// Tes mesin kalibrasi goodput (calibration.go). Semua tes memakai mock
// transport/prober — tidak ada UDP sungguhan (VM ini memblokir kirim UDP
// dari socket yang belum connect()).
package slowdns

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"wanz/slowdns/internal/dns"
)

// sampleFor membuat satu sampel probe 16 KiB dengan durasi yang diberikan.
func sampleFor(totalNs, minNs, maxNs int64) calibrationSample {
	return calibrationSample{bytes: probeBytes, totalNs: totalNs, minNs: minNs, maxNs: maxNs}
}

// fixedProber menyajikan sampel dari daftar secara berurutan; habis daftar
// berarti probe gagal. calls menghitung jumlah pemanggilan.
func fixedProber(calls *int32, samples ...calibrationSample) calibrationProber {
	i := 0
	return func(ctx context.Context) (calibrationSample, bool) {
		if calls != nil {
			atomic.AddInt32(calls, 1)
		}
		if i >= len(samples) {
			return calibrationSample{}, false
		}
		s := samples[i]
		i++
		return s, true
	}
}

func testQuality(t *testing.T, samples ...calibrationSample) *calibrationQuality {
	t.Helper()
	q := &calibrationQuality{}
	for _, s := range samples {
		q.addSample(s)
	}
	return q
}

func TestCalibrationQualityAdd(t *testing.T) {
	q := &calibrationQuality{}
	// Sampel valid: 16384 byte dalam 1 detik -> goodput 16384 B/s.
	q.add(probeBytes, 1_000_000_000, 100_000_000, 200_000_000)
	if q.count != 1 || q.minDur != 1_000_000_000 || q.maxDur != 1_000_000_000 {
		t.Fatalf("sampel 1: count/minDur/maxDur = %d/%d/%d", q.count, q.minDur, q.maxDur)
	}
	if q.totalBytes != probeBytes || q.totalDur != 1_000_000_000 {
		t.Fatalf("sampel 1: totalBytes/totalDur = %d/%d", q.totalBytes, q.totalDur)
	}
	if q.minGoodput != 16384 || q.maxGoodput != 16384 || q.avgGoodput != 16384 {
		t.Fatalf("sampel 1: goodput min/max/avg = %v/%v/%v", q.minGoodput, q.maxGoodput, q.avgGoodput)
	}
	// Sampel tetap dihitung meski goodput-nya 0: byte bukan 16384.
	q.add(100, 1_000_000_000, 100_000_000, 200_000_000)
	if q.count != 2 || q.minGoodput != 0 || q.maxGoodput != 16384 {
		t.Fatalf("byte salah: count/min/max goodput = %d/%v/%v", q.count, q.minGoodput, q.maxGoodput)
	}
	if q.totalBytes != probeBytes+100 {
		t.Fatalf("totalBytes = %d, want %d", q.totalBytes, probeBytes+100)
	}
	// minNs == 0 -> goodput 0.
	q.add(probeBytes, 500_000_000, 0, 200_000_000)
	// maxNs < minNs -> goodput 0.
	q.add(probeBytes, 500_000_000, 300_000_000, 200_000_000)
	// totalNs < minNs + maxNs -> goodput 0.
	q.add(probeBytes, 250_000_000, 100_000_000, 200_000_000)
	if q.count != 5 {
		t.Fatalf("count = %d, want 5", q.count)
	}
	if q.minDur != 250_000_000 || q.maxDur != 1_000_000_000 {
		t.Fatalf("minDur/maxDur = %d/%d, want 250000000/1000000000", q.minDur, q.maxDur)
	}
	if q.totalBytes != 4*probeBytes+100 || q.totalDur != 3_250_000_000 {
		t.Fatalf("totalBytes/totalDur = %d/%d", q.totalBytes, q.totalDur)
	}
	// avgGoodput = 65636 / 3,25 detik.
	wantAvg := float64(4*probeBytes+100) / 3.25
	if q.avgGoodput < wantAvg-0.01 || q.avgGoodput > wantAvg+0.01 {
		t.Fatalf("avgGoodput = %v, want %v", q.avgGoodput, wantAvg)
	}
	if q.minGoodput != 0 || q.maxGoodput != 16384 {
		t.Fatalf("min/max goodput = %v/%v, want 0/16384", q.minGoodput, q.maxGoodput)
	}
}

func TestCalibrationQualityImproves(t *testing.T) {
	other := testQuality(t,
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
	)
	if !other.stable() {
		t.Fatal("other harus stabil")
	}
	// 2x lebih cepat: goodput 32768 vs 16384.
	this := testQuality(t,
		sampleFor(500_000_000, 50_000_000, 100_000_000),
		sampleFor(500_000_000, 50_000_000, 100_000_000),
	)
	if !this.improves(other) {
		t.Fatal("kandidat 2x lebih cepat harus improves()")
	}
	if !this.improves(nil) {
		t.Fatal("kandidat stabil dengan goodput > 0 harus improves() atas nil")
	}
	// Sama cepat: bukan improves (butuh > 1,25x).
	same := testQuality(t,
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
	)
	if same.improves(other) {
		t.Fatal("kandidat sama cepat tidak boleh improves()")
	}
}

func TestCalibrationQualityImprovesFailures(t *testing.T) {
	other := testQuality(t,
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
		sampleFor(1_000_000_000, 100_000_000, 200_000_000),
	)
	t.Run("count kurang dari 2", func(t *testing.T) {
		one := testQuality(t, sampleFor(500_000_000, 50_000_000, 100_000_000))
		if one.improves(other) {
			t.Fatal("count 1 tidak boleh improves()")
		}
	})
	t.Run("tidak stabil", func(t *testing.T) {
		// maxDur 400 ms > 3*100 ms + 50 ms = 350 ms.
		unstable := testQuality(t,
			sampleFor(100_000_000, 10_000_000, 20_000_000),
			sampleFor(400_000_000, 10_000_000, 20_000_000),
		)
		if unstable.stable() {
			t.Fatal("sampel 100 ms vs 400 ms harus tidak stabil")
		}
		if unstable.improves(other) {
			t.Fatal("kandidat tidak stabil tidak boleh improves()")
		}
	})
	t.Run("minGoodput kurang dari 1,25x", func(t *testing.T) {
		// Goodput 20000 dan 40000: min 20000 < 1,25*16384 = 20480.
		low := testQuality(t,
			sampleFor(819_200_000, 100_000_000, 200_000_000),
			sampleFor(409_600_000, 100_000_000, 200_000_000),
		)
		if !low.stable() {
			t.Fatal("kasus ini harus stabil supaya hanya minGoodput yang gagal")
		}
		if low.improves(other) {
			t.Fatal("minGoodput 20000 < 20480 tidak boleh improves()")
		}
	})
	t.Run("avgGoodput kurang dari 1,25x", func(t *testing.T) {
		// Kondisi avg tidak bisa gagal lewat add() saja (avg selalu
		// berada di antara min dan max goodput), jadi diuji langsung
		// pada field-nya: min lolos, avg tidak.
		this := &calibrationQuality{count: 2, minDur: 100_000_000, maxDur: 100_000_000,
			minGoodput: 200, maxGoodput: 200, avgGoodput: 120}
		lowOther := &calibrationQuality{count: 2, minDur: 100_000_000, maxDur: 100_000_000,
			minGoodput: 100, maxGoodput: 100, avgGoodput: 100}
		if this.improves(lowOther) {
			t.Fatal("avgGoodput 120 tidak > 1,25*100 = 125, tidak boleh improves()")
		}
	})
}

func TestCalibrationMeasureStableEarlyReturn(t *testing.T) {
	var calls int32
	probe := fixedProber(&calls,
		sampleFor(500_000_000, 50_000_000, 100_000_000),
		sampleFor(500_000_000, 50_000_000, 100_000_000),
		sampleFor(500_000_000, 50_000_000, 100_000_000),
		sampleFor(500_000_000, 50_000_000, 100_000_000),
	)
	q := measureQuality(context.Background(), probe, nil)
	if q.count != 2 || !q.stable() {
		t.Fatalf("harus berhenti di 2 sampel stabil: count=%d stabil=%v", q.count, q.stable())
	}
	if calls != 2 {
		t.Fatalf("probe dipanggil %d kali, want 2 (early return)", calls)
	}
}

func TestCalibrationMeasureRetryOnce(t *testing.T) {
	var calls int32
	// 4 sampel tidak stabil (100 ms vs 400 ms), lalu sampel stabil 400 ms.
	probe := fixedProber(&calls,
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
	)
	q := measureQuality(context.Background(), probe, nil)
	if !q.stable() || q.count != 2 {
		t.Fatalf("setelah 1 retry harus stabil dengan count 2: count=%d stabil=%v", q.count, q.stable())
	}
	if calls != 5 {
		t.Fatalf("probe dipanggil %d kali, want 5 (4 + 1 setelah reset)", calls)
	}
}

func TestCalibrationMeasureMaxOneReset(t *testing.T) {
	var calls int32
	// Selalu tidak stabil: ukur 4, reset sekali, ukur lagi sampai 4, lalu
	// berhenti (tidak ada reset kedua). Total 4 + 3 = 7 pemanggilan
	// (setelah reset, sampel terakhir dihitung ulang jadi count sudah 1).
	samples := []calibrationSample{
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
		sampleFor(100_000_000, 10_000_000, 20_000_000),
		sampleFor(400_000_000, 10_000_000, 20_000_000),
	}
	probe := fixedProber(&calls, samples...)
	q := measureQuality(context.Background(), probe, nil)
	if q.stable() {
		t.Fatal("sampel yang selalu tidak stabil tidak boleh jadi stabil")
	}
	if calls != 7 {
		t.Fatalf("probe dipanggil %d kali, want 7 (maks 1 reset)", calls)
	}
}

func TestCalibrationMeasureProbeFails(t *testing.T) {
	var calls int32
	probe := fixedProber(&calls, sampleFor(500_000_000, 50_000_000, 100_000_000))
	q := measureQuality(context.Background(), probe, nil)
	if q.count != 1 || calls != 2 {
		t.Fatalf("probe gagal harus menghentikan measure: count=%d calls=%d", q.count, calls)
	}
}

func TestAutomaticProbeBudget(t *testing.T) {
	if got := automaticProbeBudget(time.Time{}, 3); got != 3*time.Second {
		t.Fatalf("tanpa deadline = %v, want 3s", got)
	}
	now := time.Now()
	if got := automaticProbeBudget(now.Add(9*time.Second), 3); got < 2990*time.Millisecond || got > 3*time.Second {
		t.Fatalf("9 detik / 3 percobaan = %v, want ~3s (dibatasi maks)", got)
	}
	if got := automaticProbeBudget(now.Add(3*time.Second), 3); got < 900*time.Millisecond || got > 1100*time.Millisecond {
		t.Fatalf("3 detik / 3 percobaan = %v, want ~1s", got)
	}
	if got := automaticProbeBudget(now.Add(6*time.Second), 2); got < 2990*time.Millisecond || got > 3*time.Second {
		t.Fatalf("6 detik / 2 percobaan = %v, want ~3s", got)
	}
	if got := automaticProbeBudget(now.Add(-time.Second), 3); got != 0 {
		t.Fatalf("deadline lewat = %v, want 0", got)
	}
	if got := automaticProbeBudget(now.Add(3*time.Second), 0); got < 2900*time.Millisecond || got > 3100*time.Millisecond {
		t.Fatalf("percobaan 0 dianggap 1: %v, want ~3s", got)
	}
}

func TestCalibrationResponseTier(t *testing.T) {
	cases := []struct {
		code  uint16
		st    bool
		want  int
		label string
	}{
		{payloadTypeST, true, 512, "ST"},
		{payloadTypeST, false, 512, "ST tanpa flag"},
		{rrTypeNS, false, 512, "NS"},
		{rrTypeCNAME, false, 512, "CNAME"},
		{rrTypeMX, false, 512, "MX"},
		{rrTypeSRV, false, 512, "SRV"},
		{dns.RRTypeNULL, false, 1232, "NULL"},
		{payloadTypeLC, false, 1232, "LC"},
		{payloadTypeBX, false, 1232, "BX"},
		{dns.RRTypeDNSKEY, false, 1232, "DNSKEY/FT"},
		{payloadTypeHC, false, 1232, "HC"},
		{dns.RRTypeSVCB, false, 1232, "SVCB/VX"},
		{dns.RRTypeHTTPS, false, 1232, "HTTPS/RX"},
		{payloadTypeTU, false, 1232, "TU"},
		{dns.RRTypeTXT, false, 4096, "TXT"},
		{999, false, 4096, "lainnya"},
	}
	for _, c := range cases {
		if got := calibrationResponseTier(c.code, c.st); got != c.want {
			t.Errorf("tier %s = %d, want %d", c.label, got, c.want)
		}
	}
}

func TestCalibrationToken(t *testing.T) {
	if got := calibrationToken(255, 1232); got != "1-ff-4d0" {
		t.Fatalf("token(255, 1232) = %q, want \"1-ff-4d0\"", got)
	}
	if got := calibrationToken(0, 0); got != "1-0-0" {
		t.Fatalf("token(0, 0) = %q, want \"1-0-0\"", got)
	}
	if got := calibrationToken(128, 512); got != "1-80-200" {
		t.Fatalf("token(128, 512) = %q, want \"1-80-200\"", got)
	}
}

func TestAutoCandidatesOrder(t *testing.T) {
	wantCodes := []uint16{
		payloadTypeHC, payloadTypeTU, dns.RRTypeNULL, payloadTypeLC,
		dns.RRTypeTXT, dns.RRTypeHTTPS, dns.RRTypeSVCB, dns.RRTypeDNSKEY,
		payloadTypeBX, payloadTypeST,
	}
	if len(autoCandidates) != len(wantCodes) {
		t.Fatalf("jumlah kandidat AUTO = %d, want %d", len(autoCandidates), len(wantCodes))
	}
	for i, want := range wantCodes {
		if autoCandidates[i].code != want {
			t.Errorf("kandidat %d: code = %d (%s), want %d", i, autoCandidates[i].code, candidateName(autoCandidates[i]), want)
		}
	}
	for i, c := range autoCandidates {
		if c.shortTXT != (c.code == payloadTypeST) {
			t.Errorf("kandidat %d (%s): shortTXT = %v", i, candidateName(c), c.shortTXT)
		}
	}
	// CNAME/MX/NS/SRV tidak boleh jadi kandidat AUTO.
	for _, c := range autoCandidates {
		switch c.code {
		case rrTypeCNAME, rrTypeMX, rrTypeNS, rrTypeSRV:
			t.Errorf("kandidat legacy %s tidak boleh ada di AUTO", candidateName(c))
		}
	}
	// Wire type tiap kandidat.
	wantWire := []uint16{61, 10, 10, 32, 16, 65, 64, 48, 40, 16}
	for i, want := range wantWire {
		if autoCandidates[i].qtype != want {
			t.Errorf("kandidat %d (%s): wire = %d, want %d", i, candidateName(autoCandidates[i]), autoCandidates[i].qtype, want)
		}
	}
	// Label log: RX = HTTPS, VX = SVCB, FT = DNSKEY.
	if got := candidateName(autoCandidate{code: dns.RRTypeHTTPS, qtype: 65}); got != "RX" {
		t.Errorf("label HTTPS = %q, want RX", got)
	}
	if got := candidateName(autoCandidate{code: dns.RRTypeSVCB, qtype: 64}); got != "VX" {
		t.Errorf("label SVCB = %q, want VX", got)
	}
	if got := candidateName(autoCandidate{code: dns.RRTypeDNSKEY, qtype: 48}); got != "FT" {
		t.Errorf("label DNSKEY = %q, want FT", got)
	}
}

func TestCalibrationCachePerResolverDomain(t *testing.T) {
	domain, err := dns.ParseName("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	otherDomain, err := dns.ParseName("u.example.com")
	if err != nil {
		t.Fatal(err)
	}
	specA := resolverSpec{kind: "udp", addr: "8.8.8.8:53"}
	specB := resolverSpec{kind: "udp", addr: "1.1.1.1:53"}
	keyA := calibrationCacheKeyFor(specA, domain)
	keyB := calibrationCacheKeyFor(specB, domain)
	keyC := calibrationCacheKeyFor(specA, otherDomain)

	cache := newCalibrationCacheStore()
	entry := calibrationCacheEntry{qtype: 65, qnameLimit: 255, ednsLimit: 1232, token: "1-ff-4d0", avgGoodput: 1000}
	cache.put(keyA, entry)
	if got, ok := cache.get(keyA); !ok || got.token != "1-ff-4d0" {
		t.Fatalf("entri cache A tidak terbaca: ok=%v token=%q", ok, got.token)
	}
	if _, ok := cache.get(keyB); ok {
		t.Fatal("resolver berbeda harus punya entri berbeda")
	}
	if _, ok := cache.get(keyC); ok {
		t.Fatal("domain berbeda harus punya entri berbeda")
	}
	cache.forget(keyA)
	if _, ok := cache.get(keyA); ok {
		t.Fatal("forget harus menghapus entri")
	}

	// recordSelectionCache: sama, plus forget saat race tidak valid.
	selCache := newRecordSelectionCacheStore()
	sel := recordSelection{code: dns.RRTypeHTTPS, qtype: 65, token: "1-ff-4d0"}
	selCache.put(keyA, sel)
	if got, ok := selCache.get(keyA); !ok || got.qtype != 65 {
		t.Fatalf("seleksi cache tidak terbaca: ok=%v", ok)
	}
	selCache.forget(keyA)
	if _, ok := selCache.get(keyA); ok {
		t.Fatal("forget seleksi harus menghapus entri")
	}
}

func TestCalibrationOrderCandidatesWithCache(t *testing.T) {
	// Preferred cache (VX/SVCB) dipindah ke depan, sisanya tetap berurutan.
	sel := &recordSelection{code: dns.RRTypeSVCB, qtype: 64}
	ordered := orderCandidatesWithCache(autoCandidates, sel)
	if ordered[0].code != dns.RRTypeSVCB {
		t.Fatalf("kandidat pertama = %s, want VX", candidateName(ordered[0]))
	}
	wantRest := []uint16{payloadTypeHC, payloadTypeTU, dns.RRTypeNULL, payloadTypeLC,
		dns.RRTypeTXT, dns.RRTypeHTTPS, dns.RRTypeDNSKEY, payloadTypeBX, payloadTypeST}
	for i, want := range wantRest {
		if ordered[i+1].code != want {
			t.Errorf("posisi %d: code = %d, want %d", i+1, ordered[i+1].code, want)
		}
	}
	// Tanpa cache: urutan tidak berubah (dan salinan, bukan alias).
	plain := orderCandidatesWithCache(autoCandidates, nil)
	for i := range autoCandidates {
		if plain[i] != autoCandidates[i] {
			t.Fatalf("tanpa cache urutan berubah di posisi %d", i)
		}
	}
	plain[0].code = 999
	if autoCandidates[0].code == 999 {
		t.Fatal("orderCandidatesWithCache mengembalikan alias slice asli")
	}
}

func TestCalibrationImproveQName(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{255, 224}, {224, 192}, {200, 192}, {192, 160}, {160, 128}, {128, 0}, {0, 0},
	}
	for _, c := range cases {
		if got := improveQName(c.in); got != c.want {
			t.Errorf("improveQName(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestCalibrationRaceCandidates(t *testing.T) {
	// TXT cepat (500 ms per 16 KiB), NULL lambat (2 detik per 16 KiB).
	fast := []calibrationSample{
		sampleFor(500_000_000, 50_000_000, 100_000_000),
		sampleFor(500_000_000, 50_000_000, 100_000_000),
	}
	slow := []calibrationSample{
		sampleFor(2_000_000_000, 100_000_000, 200_000_000),
		sampleFor(2_000_000_000, 100_000_000, 200_000_000),
	}
	proberFor := func(cand autoCandidate) calibrationProber {
		switch cand.code {
		case dns.RRTypeTXT:
			return fixedProber(nil, fast...)
		default:
			return fixedProber(nil, slow...)
		}
	}
	cands := []autoCandidate{
		{code: dns.RRTypeNULL, qtype: rrTypeNULL},
		{code: dns.RRTypeTXT, qtype: dns.RRTypeTXT},
	}
	winner, quality, ok := raceAutomaticCandidates(context.Background(), cands, proberFor, nil)
	if !ok {
		t.Fatal("race dengan kandidat stabil harus menghasilkan pemenang")
	}
	if winner.code != dns.RRTypeTXT {
		t.Fatalf("pemenang = %s, want TXT", candidateName(winner))
	}
	if quality.avgGoodput < 30000 || quality.avgGoodput > 35000 {
		t.Fatalf("goodput pemenang = %v, want ~32768", quality.avgGoodput)
	}
}

func TestCalibrationRaceInvalid(t *testing.T) {
	// Semua probe gagal: tidak ada pemenang.
	proberFor := func(cand autoCandidate) calibrationProber {
		return fixedProber(nil)
	}
	cands := []autoCandidate{
		{code: dns.RRTypeNULL, qtype: rrTypeNULL},
		{code: dns.RRTypeTXT, qtype: dns.RRTypeTXT},
	}
	_, _, ok := raceAutomaticCandidates(context.Background(), cands, proberFor, nil)
	if ok {
		t.Fatal("race dengan semua probe gagal tidak boleh menghasilkan pemenang")
	}
}

func TestCalibrationRaceSampleBudget(t *testing.T) {
	// 10 kandidat x sampel tidak stabil selamanya: total pemanggilan
	// probe di seluruh race tidak boleh melebihi 18.
	var total int32
	proberFor := func(cand autoCandidate) calibrationProber {
		return func(ctx context.Context) (calibrationSample, bool) {
			n := atomic.AddInt32(&total, 1)
			if n%2 == 0 {
				return sampleFor(100_000_000, 10_000_000, 20_000_000), true
			}
			return sampleFor(400_000_000, 10_000_000, 20_000_000), true
		}
	}
	_, _, ok := raceAutomaticCandidates(context.Background(), autoCandidates, proberFor, nil)
	if ok {
		t.Fatal("race sampel tidak stabil tidak boleh menghasilkan pemenang")
	}
	if total != calibrationMaxSamplesPerSearch {
		t.Fatalf("total sampel race = %d, want %d (maks per search)", total, calibrationMaxSamplesPerSearch)
	}
}

// ---------------------------------------------------------------------------
// Kalibrasi terautentikasi (fix3) — semua tes memakai prober stub, tanpa
// jaringan (handshake Noise sungguhan tidak bisa jalan di VM ini karena
// kirim UDP dari socket belum connect() diblokir).
// ---------------------------------------------------------------------------

// errTestAuthFail adalah error stub untuk prober terautentikasi yang gagal.
var errTestAuthFail = errors.New("handshake gagal (stub)")

func TestSelectAuthenticatedWinnerNoHandshakeNoWinner(t *testing.T) {
	// Kandidat tanpa handshake yang selesai tidak bisa menang — tidak
	// ada coin-flip ke ST.
	results := []authenticatedProbeResult{
		{cand: autoCandidate{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS}, err: errTestAuthFail},
		{cand: autoCandidate{code: payloadTypeST, qtype: dns.RRTypeTXT, shortTXT: true}, err: errTestAuthFail},
	}
	if _, ok := selectAuthenticatedWinner(results); ok {
		t.Fatal("tanpa handshake yang selesai tidak boleh ada pemenang")
	}
	if _, ok := selectAuthenticatedWinner(nil); ok {
		t.Fatal("hasil kosong tidak boleh ada pemenang")
	}
}

func TestSelectAuthenticatedWinnerRXBeatsST(t *testing.T) {
	// RX handshake OK (byte mengalir), ST handshake gagal: ST tidak
	// boleh menang.
	results := []authenticatedProbeResult{
		{cand: autoCandidate{code: payloadTypeST, qtype: dns.RRTypeTXT, shortTXT: true}, err: errTestAuthFail},
		{cand: autoCandidate{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS}, handshakeOK: true, handshakeDur: 300 * time.Millisecond, bytesRead: 120},
	}
	winner, ok := selectAuthenticatedWinner(results)
	if !ok {
		t.Fatal("RX handshake OK harus menang")
	}
	if winner.code != dns.RRTypeHTTPS {
		t.Fatalf("pemenang = %s, want RX", candidateName(winner))
	}
}

func TestSelectAuthenticatedWinnerBytesThenSpeed(t *testing.T) {
	// Dua handshake OK: byte terbanyak menang; seri byte -> tercepat menang.
	results := []authenticatedProbeResult{
		{cand: autoCandidate{code: dns.RRTypeSVCB, qtype: dns.RRTypeSVCB}, handshakeOK: true, handshakeDur: 100 * time.Millisecond, bytesRead: 50},
		{cand: autoCandidate{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS}, handshakeOK: true, handshakeDur: 400 * time.Millisecond, bytesRead: 200},
	}
	winner, ok := selectAuthenticatedWinner(results)
	if !ok || winner.code != dns.RRTypeHTTPS {
		t.Fatalf("pemenang = %v, ok=%v, want RX (byte terbanyak)", candidateName(winner), ok)
	}
	tie := []authenticatedProbeResult{
		{cand: autoCandidate{code: dns.RRTypeSVCB, qtype: dns.RRTypeSVCB}, handshakeOK: true, handshakeDur: 100 * time.Millisecond, bytesRead: 0},
		{cand: autoCandidate{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS}, handshakeOK: true, handshakeDur: 400 * time.Millisecond, bytesRead: 0},
	}
	winner, ok = selectAuthenticatedWinner(tie)
	if !ok || winner.code != dns.RRTypeSVCB {
		t.Fatalf("pemenang seri byte = %v, ok=%v, want VX (tercepat)", candidateName(winner), ok)
	}
}

func TestRaceAuthenticatedCandidatesStub(t *testing.T) {
	// Race paralel dengan prober stub: RX melayani, ST tidak.
	probe := func(ctx context.Context, cand autoCandidate) authenticatedProbeResult {
		if cand.code == dns.RRTypeHTTPS {
			return authenticatedProbeResult{cand: cand, handshakeOK: true, handshakeDur: 200 * time.Millisecond, bytesRead: 96}
		}
		return authenticatedProbeResult{cand: cand, err: errTestAuthFail}
	}
	cands := []autoCandidate{
		{code: dns.RRTypeHTTPS, qtype: dns.RRTypeHTTPS},
		{code: payloadTypeST, qtype: dns.RRTypeTXT, shortTXT: true},
		{code: dns.RRTypeNULL, qtype: rrTypeNULL},
	}
	winner, ok := raceAuthenticatedCandidates(context.Background(), cands, probe, nil)
	if !ok {
		t.Fatal("race stub dengan RX melayani harus menghasilkan pemenang")
	}
	if winner.code != dns.RRTypeHTTPS {
		t.Fatalf("pemenang race = %s, want RX", candidateName(winner))
	}
	// Semua gagal -> tidak ada pemenang.
	probeFail := func(ctx context.Context, cand autoCandidate) authenticatedProbeResult {
		return authenticatedProbeResult{cand: cand, err: errTestAuthFail}
	}
	if _, ok := raceAuthenticatedCandidates(context.Background(), cands, probeFail, nil); ok {
		t.Fatal("race stub semua gagal tidak boleh menghasilkan pemenang")
	}
}
