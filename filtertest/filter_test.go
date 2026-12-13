package filtertest

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math"
	mathrand "math/rand"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	sh "shabnameh"
)

// FilterTransport simulates a recursive resolver + national filter middlebox.
// Only DNS packets to approved resolvers reach the server handler.
type FilterTransport struct {
	Handler func([]byte) []byte

	Loss             float64
	Delay            time.Duration // base RTT
	Jitter           time.Duration // +/- uniform
	RateQPS          float64       // per-resolver token bucket, excess dropped; 0=off
	TXTBlockAfter    int           // burn zone after N TXT answers; -1=off
	BlockAnswerTypes map[uint16]bool
	MismatchDrop     bool    // drop response if any answer type != query type
	RewriteQType     uint16  // rewrite query type before server (simulate client qtype)
	RRsetCapFilter   int     // trim answers to N records; 0=off
	MaxRespBytes     int     // drop responses larger than N (classic 512, no EDNS); 0=off
	EntropyMax       float64 // drop queries whose payload-label entropy exceeds; 0=off
	LabelMax         int     // drop queries with a payload label longer than N; 0=off
	Approved         map[string]bool

	mu                                              sync.Mutex
	rng                                             *mathrand.Rand
	tokens                                          map[string]float64
	lastRefill                                      map[string]time.Time
	Queries, Answers, TXTAnswers, TotalAnswerRRs    int
	DroppedLoss, DroppedRate, DroppedFilter, Errors int
	MaxLabelLen                                     int
	EntropySum                                      float64
	EntropyN                                        int
}

func NewFilter(handler func([]byte) []byte) *FilterTransport {
	return &FilterTransport{Handler: handler, TXTBlockAfter: -1,
		rng:    mathrand.New(mathrand.NewSource(7)),
		tokens: map[string]float64{}, lastRefill: map[string]time.Time{},
		Approved: map[string]bool{"10.0.0.1:53": true, "10.0.0.2:53": true}}
}

func (f *FilterTransport) drop(kind *int) error {
	f.mu.Lock()
	*kind++
	f.Errors++
	f.mu.Unlock()
	return errors.New("dropped by filter")
}

func (f *FilterTransport) RoundTrip(resolver string, packet []byte, timeout time.Duration) ([]byte, error) {
	f.mu.Lock()
	f.Queries++
	approved := f.Approved[resolver]
	f.mu.Unlock()
	if !approved {
		return nil, f.drop(&f.DroppedFilter)
	}
	q, err := sh.Unmarshal(packet)
	if err != nil || len(q.Questions) == 0 {
		return nil, f.drop(&f.DroppedFilter)
	}
	// label / entropy policing on payload labels (exclude zone suffix t1.example.net)
	name := q.Questions[0].Name
	labels := strings.Split(name, ".")
	payloadLabels := labels
	if len(labels) > 3 {
		payloadLabels = labels[:len(labels)-3]
	}
	joined := strings.Join(payloadLabels, "")
	ent := sh.LabelEntropy(joined)
	f.mu.Lock()
	f.EntropySum += ent
	f.EntropyN++
	for _, l := range payloadLabels {
		if len(l) > f.MaxLabelLen {
			f.MaxLabelLen = len(l)
		}
	}
	f.mu.Unlock()
	if f.LabelMax > 0 {
		for _, l := range payloadLabels {
			if len(l) > f.LabelMax {
				return nil, f.drop(&f.DroppedFilter)
			}
		}
	}
	if f.EntropyMax > 0 && ent > f.EntropyMax {
		return nil, f.drop(&f.DroppedFilter)
	}
	// rate limiting per resolver (token bucket, burst = 1s worth)
	if f.RateQPS > 0 {
		f.mu.Lock()
		now := time.Now()
		tok, seen := f.tokens[resolver]
		if !seen {
			tok = f.RateQPS
		}
		tok += now.Sub(f.lastRefill[resolver]).Seconds() * f.RateQPS
		if tok > f.RateQPS {
			tok = f.RateQPS
		}
		f.lastRefill[resolver] = now
		if tok < 1 {
			f.tokens[resolver] = tok
			f.mu.Unlock()
			return nil, f.drop(&f.DroppedRate)
		}
		f.tokens[resolver] = tok - 1
		f.mu.Unlock()
	}
	// TXT counting: zone burned once threshold crossed
	f.mu.Lock()
	burned := f.TXTBlockAfter >= 0 && f.TXTAnswers > f.TXTBlockAfter
	f.mu.Unlock()
	if burned {
		return nil, f.drop(&f.DroppedFilter)
	}
	origQType := q.Questions[0].QType
	if f.RewriteQType != 0 {
		origQType = f.RewriteQType
		q.Questions[0].QType = f.RewriteQType
		packet = q.Marshal()
	}
	if f.Delay > 0 || f.Jitter > 0 {
		f.mu.Lock()
		j := time.Duration(0)
		if f.Jitter > 0 {
			j = time.Duration(f.rng.Int63n(int64(2*f.Jitter))) - f.Jitter
		}
		f.mu.Unlock()
		d := f.Delay + j
		if d > 0 {
			time.Sleep(d)
		}
	}
	resp := f.Handler(packet)
	if resp == nil {
		return nil, f.drop(&f.DroppedFilter)
	}
	f.mu.Lock()
	lost := f.rng.Float64() < f.Loss
	f.mu.Unlock()
	if lost {
		return nil, f.drop(&f.DroppedLoss)
	}
	m, err := sh.Unmarshal(resp)
	if err != nil {
		return resp, nil
	}
	// response-shape policing
	if f.RRsetCapFilter > 0 && len(m.Answers) > f.RRsetCapFilter {
		m.Answers = m.Answers[:f.RRsetCapFilter]
		resp = m.Marshal()
	}
	if f.MaxRespBytes > 0 && len(resp) > f.MaxRespBytes {
		return nil, f.drop(&f.DroppedFilter)
	}
	for _, rr := range m.Answers {
		if f.BlockAnswerTypes[rr.Type] {
			return nil, f.drop(&f.DroppedFilter)
		}
		if f.MismatchDrop && rr.Type != origQType {
			return nil, f.drop(&f.DroppedFilter)
		}
	}
	f.mu.Lock()
	f.Answers++
	f.TotalAnswerRRs += len(m.Answers)
	for _, rr := range m.Answers {
		if rr.Type == sh.TypeTXT {
			f.TXTAnswers++
		}
	}
	f.mu.Unlock()
	return resp, nil
}

type Stats struct {
	Queries, Answers, TXTAnswers, TotalRRs          int
	DroppedLoss, DroppedRate, DroppedFilter, Errors int
	AvgEntropy                                      float64
	MaxLabel                                        int
}

func (f *FilterTransport) Snapshot() Stats {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := Stats{Queries: f.Queries, Answers: f.Answers, TXTAnswers: f.TXTAnswers,
		TotalRRs: f.TotalAnswerRRs, DroppedLoss: f.DroppedLoss, DroppedRate: f.DroppedRate,
		DroppedFilter: f.DroppedFilter, Errors: f.Errors, MaxLabel: f.MaxLabelLen}
	if f.EntropyN > 0 {
		s.AvgEntropy = f.EntropySum / float64(f.EntropyN)
	}
	return s
}

func echoServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go io.Copy(c, c)
		}
	}()
	return ln.Addr().String()
}

type Result struct {
	Level, Mode                             string
	Size                                    int
	Compressible                            bool
	OK                                      bool
	Elapsed                                 time.Duration
	Queries, TXTAnswers, TotalRRs           int
	DroppedLoss, DroppedRate, DroppedFilter int
	AvgEntropy                              float64
	MaxLabel                                int
	Note                                    string
}

func (r Result) KBs() float64 {
	if r.Elapsed == 0 {
		return 0
	}
	return float64(r.Size) / 1024 / r.Elapsed.Seconds()
}
func (r Result) String() string {
	status := "FAIL"
	if r.OK {
		status = "PASS"
	}
	txtShare := 0.0
	if r.TotalRRs > 0 {
		txtShare = 100 * float64(r.TXTAnswers) / float64(r.TotalRRs)
	}
	ppq := 0.0
	if r.Queries > 0 {
		ppq = float64(r.Size*2) / float64(r.Queries)
	}
	return fmt.Sprintf("| %s | %s | %dKB%s | %s | %.1fs | %.2f KB/s (%.1f kbit/s) | %d | %.0f B/q | %.0f%% | loss=%d rate=%d filt=%d | ent=%.2f maxLabel=%d | %s |",
		r.Level, r.Mode, r.Size/1024, map[bool]string{true: " comp", false: ""}[r.Compressible],
		status, r.Elapsed.Seconds(), r.KBs(), r.KBs()*8, r.Queries, ppq, txtShare,
		r.DroppedLoss, r.DroppedRate, r.DroppedFilter, r.AvgEntropy, r.MaxLabel, r.Note)
}

// run one transfer through a fresh server+client+filter
func run(t *testing.T, level, mode string, size int, compressible bool, timeout time.Duration, cfg func(*FilterTransport)) Result {
	t.Helper()
	srv := sh.NewServer(sh.ServerConfig{Zone: "t1.example.net", Secret: "test-secret", Mode: mode, RRsetCap: 8})
	f := NewFilter(srv.HandlePacket)
	f.Delay = 30 * time.Millisecond
	if cfg != nil {
		cfg(f)
	}
	client := sh.NewClient(sh.ClientConfig{
		Zones: []string{"t1.example.net"}, Secret: "test-secret",
		Resolvers: []string{"10.0.0.1:53", "10.0.0.2:53"},
		Pipeline:  8, Compress: true, Transport: f,
		QueryTimeout: 2 * time.Second})
	client.Start()
	defer client.Close()
	target := echoServer(t)

	data := make([]byte, size)
	if compressible {
		for i := range data {
			data[i] = byte('a' + i%4)
		}
	} else {
		rand.Read(data)
	}
	start := time.Now()
	stream, _ := client.OpenStream(target)
	go stream.Write(data)
	got := make([]byte, size)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(stream, got); done <- err }()
	ok := false
	select {
	case err := <-done:
		ok = err == nil && bytes.Equal(data, got)
	case <-time.After(timeout):
	}
	elapsed := time.Since(start)
	s := f.Snapshot()
	return Result{Level: level, Mode: mode, Size: size, Compressible: compressible, OK: ok,
		Elapsed: elapsed, Queries: s.Queries, TXTAnswers: s.TXTAnswers, TotalRRs: s.TotalRRs,
		DroppedLoss: s.DroppedLoss, DroppedRate: s.DroppedRate, DroppedFilter: s.DroppedFilter,
		AvgEntropy: s.AvgEntropy, MaxLabel: s.MaxLabel}
}

func TestFilterLevels(t *testing.T) {
	var rows []Result
	add := func(r Result, note string) {
		r.Note = note
		rows = append(rows, r)
		t.Log(r.String())
	}

	// L0 baseline + direct-blocked check
	srv := sh.NewServer(sh.ServerConfig{Zone: "t1.example.net", Secret: "test-secret", Mode: sh.ModeAAAA, RRsetCap: 8})
	f0 := NewFilter(srv.HandlePacket)
	if _, err := f0.RoundTrip("1.2.3.4:443", []byte{0, 1}, time.Second); err == nil {
		t.Fatal("direct/non-approved path not blocked")
	}
	t.Log("L0 direct connection to non-approved resolver: BLOCKED as expected")

	add(run(t, "L0 baseline RTT30", sh.ModeAAAA, 65536, false, 90*time.Second, nil), "64KB incompressible")
	add(run(t, "L0 baseline RTT30", sh.ModeAAAA, 65536, true, 90*time.Second, nil), "64KB compressible")
	for _, mode := range []string{sh.ModeAAAA, sh.ModeSVCB, sh.ModeTXT, sh.ModeMixed} {
		add(run(t, "L0 mode-compare", mode, 32768, false, 90*time.Second, nil), "")
	}

	// L1 TXT counting: burn zone after 20 TXT answers
	add(run(t, "L1 TXT-count>20 burn", sh.ModeAAAA, 16384, false, 60*time.Second,
		func(f *FilterTransport) { f.TXTBlockAfter = 20 }), "zero TXT => unaffected")
	add(run(t, "L1 TXT-count>20 burn", sh.ModeTXT, 16384, false, 30*time.Second,
		func(f *FilterTransport) { f.TXTBlockAfter = 20 }), "zone burned mid-transfer")

	// L2 loss + latency + jitter
	add(run(t, "L2 loss10 RTT50", sh.ModeAAAA, 32768, false, 120*time.Second,
		func(f *FilterTransport) {
			f.Loss = 0.10
			f.Delay = 50 * time.Millisecond
			f.Jitter = 15 * time.Millisecond
		}), "")
	add(run(t, "L2 loss25 RTT100", sh.ModeAAAA, 32768, false, 180*time.Second,
		func(f *FilterTransport) {
			f.Loss = 0.25
			f.Delay = 100 * time.Millisecond
			f.Jitter = 30 * time.Millisecond
		}), "")
	add(run(t, "L2 loss40 RTT200", sh.ModeAAAA, 32768, false, 240*time.Second,
		func(f *FilterTransport) {
			f.Loss = 0.40
			f.Delay = 200 * time.Millisecond
			f.Jitter = 60 * time.Millisecond
		}), "")

	// L3 rate limiting per resolver
	for _, qps := range []float64{20, 10, 5} {
		q := qps
		add(run(t, fmt.Sprintf("L3 rate %.0fqps", q), sh.ModeAAAA, 8192, false, 180*time.Second,
			func(f *FilterTransport) { f.RateQPS = q }), "client pacing/backoff active")
	}

	// L4 response-shape policing
	add(run(t, "L4 RRset cap4", sh.ModeAAAA, 32768, false, 120*time.Second,
		func(f *FilterTransport) { f.RRsetCapFilter = 4 }), "excess AAAA records trimmed")
	add(run(t, "L4 RRset cap2", sh.ModeAAAA, 32768, false, 180*time.Second,
		func(f *FilterTransport) { f.RRsetCapFilter = 2 }), "excess AAAA records trimmed")
	add(run(t, "L4 resp<=512B", sh.ModeAAAA, 32768, false, 120*time.Second,
		func(f *FilterTransport) { f.MaxRespBytes = 512 }), "classic DNS limit, no EDNS")
	add(run(t, "L4 resp<=512B", sh.ModeSVCB, 16384, false, 30*time.Second,
		func(f *FilterTransport) { f.MaxRespBytes = 512 }), "SVCB responses >512 dropped")
	add(run(t, "L4 resp<=512B", sh.ModeTXT, 16384, false, 30*time.Second,
		func(f *FilterTransport) { f.MaxRespBytes = 512 }), "TXT responses >512 dropped")

	// L5 qtype mismatch / type blocking
	add(run(t, "L5 qtype=AAAA match", sh.ModeAAAA, 16384, false, 60*time.Second,
		func(f *FilterTransport) { f.MismatchDrop = true }), "client already sends AAAA")
	add(run(t, "L5 qtype=A mismatch", sh.ModeAAAA, 8192, false, 20*time.Second,
		func(f *FilterTransport) { f.MismatchDrop = true; f.RewriteQType = sh.TypeA }), "A query + AAAA answer dropped")
	add(run(t, "L5 SVCB blocked", sh.ModeSVCB, 8192, false, 20*time.Second,
		func(f *FilterTransport) { f.BlockAnswerTypes = map[uint16]bool{sh.TypeHTTPS: true} }), "")
	add(run(t, "L5 TXT blocked", sh.ModeTXT, 8192, false, 20*time.Second,
		func(f *FilterTransport) { f.BlockAnswerTypes = map[uint16]bool{sh.TypeTXT: true} }), "")
	add(run(t, "L5 mismatch-drop", sh.ModeSVCB, 8192, false, 20*time.Second,
		func(f *FilterTransport) { f.MismatchDrop = true }), "AAAA query + SVCB answer dropped")

	// L6 entropy / label policing
	add(run(t, "L6 entropy>4.2 drop", sh.ModeAAAA, 4096, false, 15*time.Second,
		func(f *FilterTransport) { f.EntropyMax = 4.2 }), "lowent labels ~3.5 bits/char")
	add(run(t, "L6 label>40 drop", sh.ModeAAAA, 4096, false, 15*time.Second,
		func(f *FilterTransport) { f.LabelMax = 40 }), "labels <=32 chars")

	// L8 combined worst case + harsh mode compare
	harsh := func(f *FilterTransport) {
		f.Loss = 0.25
		f.Delay = 150 * time.Millisecond
		f.Jitter = 40 * time.Millisecond
		f.RateQPS = 10
		f.RRsetCapFilter = 4
		f.BlockAnswerTypes = map[uint16]bool{sh.TypeTXT: true}
	}
	add(run(t, "L8 combined worst", sh.ModeAAAA, 16384, false, 240*time.Second, harsh),
		"loss25 RTT150 10qps cap4 TXT-blocked")
	for _, mode := range []string{sh.ModeSVCB, sh.ModeTXT, sh.ModeMixed} {
		add(run(t, "L8 harsh mode-compare", mode, 8192, false, 60*time.Second, harsh), "")
	}

	t.Logf("avg payload-label entropy=%.2f bits/char maxLabel=%d", rows[0].AvgEntropy, rows[0].MaxLabel)
	_ = math.NaN
}

func TestActiveProbing(t *testing.T) {
	srv := sh.NewServer(sh.ServerConfig{Zone: "t1.example.net", Secret: "k", Mode: sh.ModeAAAA, RRsetCap: 8})
	q := func(name string, qtype uint16) *sh.Message {
		m, _ := sh.Unmarshal(srv.HandlePacket((&sh.Message{ID: 1,
			Questions: []sh.Question{{Name: name, QType: qtype}}}).Marshal()))
		return m
	}
	cases := []struct{ name, qname string }{
		{"foreign zone", "other.org"},
		{"random name in zone", "x7k2p9q4m8z3.t1.example.net"},
		{"garbage label", "not-base32!!!.t1.example.net"},
		{"zone apex", "t1.example.net"},
	}
	for _, c := range cases {
		m := q(c.qname, sh.TypeAAAA)
		t.Logf("probe %-20s rcode=%d answers=%d", c.name, m.Rcode, len(m.Answers))
	}
	bad := sh.NewCrypto("wrong", "up").Seal(1, (&sh.Frame{SID: 1, Flags: sh.FlagPing}).Marshal())
	m := q(sh.EncodeLabels(bad, "t1.example.net"), sh.TypeAAAA)
	t.Logf("probe %-20s rcode=%d answers=%d", "wrong key ping", m.Rcode, len(m.Answers))
	good := sh.NewCrypto("k", "up").Seal(1, (&sh.Frame{SID: 1, Flags: sh.FlagPing}).Marshal())
	m = q(sh.EncodeLabels(good, "t1.example.net"), sh.TypeAAAA)
	t.Logf("probe %-20s rcode=%d answers=%d", "correct key ping", m.Rcode, len(m.Answers))
	// TXT/SVCB qtype probing of tunnel zone
	for _, qt := range []uint16{sh.TypeTXT, sh.TypeHTTPS, sh.TypeA} {
		m = q("x7k2p9q4m8z3.t1.example.net", qt)
		t.Logf("probe qtype=%d random     rcode=%d answers=%d", qt, m.Rcode, len(m.Answers))
	}
}
