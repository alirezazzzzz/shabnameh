package shabnameh

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"
)

func echoServer(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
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

func setup(t *testing.T, mode string, loss float64, delay time.Duration, pipeline int) (*Client, *InProcessTransport, string) {
	srv := NewServer(ServerConfig{Zone: "t1.example.net", Secret: "test-secret", Mode: mode, RRsetCap: 8})
	tr := NewInProcess(srv.HandlePacket, loss, delay)
	client := NewClient(ClientConfig{
		Zones: []string{"t1.example.net"}, Secret: "test-secret",
		Resolvers: []string{"10.0.0.1:53", "10.0.0.2:53"},
		Pipeline:  pipeline, Compress: true, Transport: tr,
		QueryTimeout: 500 * time.Millisecond})
	client.Start()
	t.Cleanup(client.Close)
	return client, tr, echoServer(t)
}

func transfer(t *testing.T, client *Client, target string, size int, compressible bool) time.Duration {
	stream, err := client.OpenStream(target)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	if compressible {
		for i := range data {
			data[i] = byte('a' + i%4)
		}
	} else {
		rand.Read(data)
	}
	start := time.Now()
	go stream.Write(data)
	got := make([]byte, size)
	stream2 := stream
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(stream2, got)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("read: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("transfer timeout")
	}
	if !bytes.Equal(data, got) {
		t.Fatal("integrity mismatch")
	}
	return time.Since(start)
}

func TestDNSCodec(t *testing.T) {
	m := &Message{ID: 42, Questions: []Question{{"abc.t1.example.net", TypeAAAA}}, EDNSSize: 1232}
	m.Answers = packRecords(ModeAAAA, 0, []byte("hello world hello"), 8)
	for i := range m.Answers {
		m.Answers[i].Name = "abc.t1.example.net"
	}
	m.Response = true
	back, err := Unmarshal(m.Marshal())
	if err != nil || len(back.Answers) != len(m.Answers) {
		t.Fatalf("codec: %v answers=%d", err, len(back.Answers))
	}
	off, payload, ok := unpackRecords(back.Answers)
	if !ok || off != 0 || string(payload) != "hello world hello" {
		t.Fatalf("unpack: %v %d %q", ok, off, payload)
	}
}

func TestCrypto(t *testing.T) {
	c := NewCrypto("s", "up")
	wire := c.Seal(7, []byte("secret data"))
	ctr, pt, err := c.Open(wire)
	if err != nil || ctr != 7 || string(pt) != "secret data" {
		t.Fatal("roundtrip")
	}
	wire[len(wire)-1] ^= 1
	if _, _, err := c.Open(wire); err == nil {
		t.Fatal("tamper accepted")
	}
	if _, _, err := NewCrypto("wrong", "up").Open(c.Seal(8, []byte("x"))); err == nil {
		t.Fatal("wrong key accepted")
	}
	w := NewReplayWindow()
	if !w.Check(5) || w.Check(5) {
		t.Fatal("replay window")
	}
}

func TestStealth(t *testing.T) {
	srv := NewServer(ServerConfig{Zone: "t1.example.net", Secret: "k"})
	q := func(name string) *Message {
		m, _ := Unmarshal(srv.HandlePacket((&Message{ID: 1,
			Questions: []Question{{name, TypeAAAA}}}).Marshal()))
		return m
	}
	if q("other.org").Rcode != RcodeRefused {
		t.Fatal("outside zone not REFUSED")
	}
	if q("garbage.t1.example.net").Rcode != RcodeNXDomain {
		t.Fatal("garbage not NXDOMAIN")
	}
	// wrong key
	bad := NewCrypto("wrong", "up").Seal(1, (&Frame{SID: 1, Flags: FlagPing}).Marshal())
	if q(EncodeLabels(bad, "t1.example.net")).Rcode != RcodeNXDomain {
		t.Fatal("wrong key not NXDOMAIN")
	}
	good := NewCrypto("k", "up").Seal(1, (&Frame{SID: 1, Flags: FlagPing}).Marshal())
	if q(EncodeLabels(good, "t1.example.net")).Rcode != RcodeNoError {
		t.Fatal("good key rejected")
	}
}

func TestE2EAAAA64KB(t *testing.T) {
	client, tr, target := setup(t, ModeAAAA, 0, 0, 8)
	d := transfer(t, client, target, 65536, false)
	t.Logf("64KB aaaa pipeline=8: %v queries=%d payload/query=%.1fB txt=%d",
		d, tr.Queries, 65536*2/float64(tr.Queries), tr.TXTAns)
	if tr.TXTAns != 0 {
		t.Fatal("TXT answers in aaaa mode")
	}
}

func TestE2ELoss10(t *testing.T) {
	client, _, target := setup(t, ModeAAAA, 0.10, 0, 8)
	d := transfer(t, client, target, 32768, false)
	t.Logf("32KB aaaa 10%% loss: %v", d)
}

func TestE2EModesAndCompression(t *testing.T) {
	for _, mode := range []string{ModeSVCB, ModeTXT, ModeMixed} {
		client, tr, target := setup(t, mode, 0, 0, 8)
		d := transfer(t, client, target, 16384, true)
		t.Logf("16KB compressible %s: %v queries=%d", mode, d, tr.Queries)
		client.Close()
	}
	comp, ok := Compress(bytes.Repeat([]byte("abcd"), 4096))
	if !ok || len(comp) > 1024 {
		t.Fatalf("compression weak: %d", len(comp))
	}
}

func TestMultiResolverFailover(t *testing.T) {
	client, tr, target := setup(t, ModeAAAA, 0, 0, 4)
	tr.Dead["10.0.0.1:53"] = true
	d := transfer(t, client, target, 16384, false)
	t.Logf("16KB with dead resolver: %v", d)
}

func TestPipelineBenefit(t *testing.T) {
	// 5ms simulated RTT: pipelining must beat single-flight clearly
	c1, _, target1 := setup(t, ModeAAAA, 0, 5*time.Millisecond, 1)
	d1 := transfer(t, c1, target1, 16384, false)
	c1.Close()
	c8, _, target8 := setup(t, ModeAAAA, 0, 5*time.Millisecond, 8)
	d8 := transfer(t, c8, target8, 16384, false)
	t.Logf("16KB @5ms RTT pipeline1=%v pipeline8=%v speedup=%.1fx", d1, d8, float64(d1)/float64(d8))
	if d8 > d1/2 {
		t.Fatal("pipelining did not help")
	}
}

func TestProxySOCKS5(t *testing.T) {
	client, _, target := setup(t, ModeAAAA, 0, 0, 8)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go client.handleProxy(c)
		}
	}()
	// SOCKS5 handshake to echo target
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write([]byte{5, 1, 0})
	buf := make([]byte, 2)
	io.ReadFull(conn, buf)
	host, portStr, _ := net.SplitHostPort(target)
	ip := net.ParseIP(host).To4()
	var port int
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}
	conn.Write([]byte{5, 1, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)})
	reply := make([]byte, 10)
	io.ReadFull(conn, reply)
	if reply[1] != 0 {
		t.Fatalf("socks reply %v", reply)
	}
	msg := []byte("hello through socks5 tunnel")
	conn.Write(msg)
	got := make([]byte, len(msg))
	conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(msg, got) {
		t.Fatalf("socks echo: %v %q", err, got)
	}
}

func TestLowEntropyLabels(t *testing.T) {
	for _, n := range []int{27, 60, 80} {
		data := make([]byte, n)
		rand.Read(data)
		name := EncodeLabelsMode(data, "t1.example.net", LabelLowEnt, 3)
		labels := splitName(name)
		payload := labels[:len(labels)-3]
		joined := ""
		for _, l := range payload {
			if len(l) > 32 {
				t.Fatalf("label too long: %d", len(l))
			}
			joined += l
		}
		if ent := LabelEntropy(joined); ent > 4.0 {
			t.Fatalf("entropy %.2f too high", ent)
		} else {
			t.Logf("n=%d entropy=%.2f maxLabel<=32 nameLen=%d", n, ent, len(name))
		}
		dec := DecodeLabelsMode(name, "t1.example.net", "")
		if len(dec) == 0 || !bytes.Equal(dec[0], data) {
			t.Fatal("lowent roundtrip failed")
		}
	}
	// legacy base32 still decodes (auto-detect)
	data := []byte("legacy payload 12345")
	name := EncodeLabels(data, "t1.example.net")
	found := false
	for _, dec := range DecodeLabelsMode(name, "t1.example.net", "") {
		if bytes.Equal(dec, data) {
			found = true
		}
	}
	if !found {
		t.Fatal("legacy base32 decode failed")
	}
}

func splitName(name string) []string {
	var out []string
	cur := ""
	for _, c := range name {
		if c == '.' {
			out = append(out, cur)
			cur = ""
		} else {
			cur += string(c)
		}
	}
	return append(out, cur)
}

func TestPacerBackoff(t *testing.T) {
	p := newPacer(2000)
	// all dropped: rate must collapse, not hammer
	for i := 0; i < 40; i++ {
		p.record(false)
		time.Sleep(15 * time.Millisecond)
	}
	if p.Rate() > 20 {
		t.Fatalf("pacer did not back off: rate=%.1f", p.Rate())
	}
	t.Logf("pacer rate after sustained drops: %.1f qps", p.Rate())
	// clean network: rate recovers
	for i := 0; i < 40; i++ {
		p.record(true)
		time.Sleep(15 * time.Millisecond)
	}
	if p.Rate() < 100 {
		t.Fatalf("pacer did not recover: rate=%.1f", p.Rate())
	}
	t.Logf("pacer rate after recovery: %.1f qps", p.Rate())
}

func TestSackFastRetransmit(t *testing.T) {
	recv := NewReassembler()
	recv.InsertMod(0, make([]byte, 64), 1<<24)
	recv.InsertMod(128, make([]byte, 64), 1<<24) // hole at 64..128
	recv.InsertMod(192, make([]byte, 64), 1<<24)
	if recv.Ack() != 64 {
		t.Fatalf("ack=%d", recv.Ack())
	}
	bm := recv.Sack()
	if bm == 0 {
		t.Fatal("empty sack bitmap")
	}
	send := &SendBuffer{}
	send.Write(make([]byte, 256))
	// send everything once
	for {
		_, d := send.Next(64)
		if len(d) == 0 {
			break
		}
	}
	send.Sack(recv.Ack(), bm)
	off, d := send.Next(64)
	if off != 64 || len(d) == 0 {
		t.Fatalf("fast retransmit should resend hole at 64, got off=%d len=%d", off, len(d))
	}
}
