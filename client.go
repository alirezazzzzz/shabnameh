package shabnameh

import (
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type ClientConfig struct {
	Zones        []string // multi-zone auto-switch, priority order
	Secret       string
	Resolvers    []string
	Mode         string
	RRsetCap     int
	Pipeline     int  // queries in flight
	Duplicate    bool // send each query via 2 resolvers, take first answer
	Compress     bool
	NameBudget   int // MTU/label tuning: max query name length
	Transport    PacketTransport
	QueryTimeout time.Duration
	LabelMode    string  // lowent (default) | base32 (legacy)
	MaxQPS       float64 // aggregate query-rate cap; 0 = 2000
}

type resolverHealth struct {
	addr     string
	score    float64 // EWMA success
	rtt      time.Duration
	failures int
	inFlight atomic.Int32
}

type clientStream struct {
	id       byte
	send     *SendBuffer
	compRecv *Reassembler // downstream block-stream (compressed domain)
	blockBuf []byte       // partial block awaiting completion
	ready    chan []byte
	closed   atomic.Bool
	buf      []byte
	mu       sync.Mutex
}

type Client struct {
	cfg          ClientConfig
	upCrypto     *Crypto
	dnCrypto     *Crypto
	sid          byte
	ctr          atomic.Uint32
	zoneIdx      atomic.Int32
	down         *Reassembler // downstream blob stream
	replay       *ReplayWindow
	mu           sync.Mutex
	streams      map[byte]*clientStream
	nextID       byte
	health       []*resolverHealth
	healthMu     sync.Mutex
	done         chan struct{}
	closeOnce    sync.Once
	downMu       sync.Mutex
	downLeftover []byte
	queries      atomic.Int64
	answers      atomic.Int64
	rng          *rand.Rand
	pacer        *pacer
	rrCounter    atomic.Uint64
	lastDataAt   atomic.Int64 // unixnano of last useful answer / pending data
	lastUsefulAt atomic.Int64 // unixnano of last downstream progress
	rttEWMA      atomic.Int64 // ns
	lastRRCount  atomic.Int32
	rrStreak     atomic.Int32
}

func NewClient(cfg ClientConfig) *Client {
	if cfg.Pipeline <= 0 {
		cfg.Pipeline = 8
	}
	if cfg.NameBudget <= 0 {
		cfg.NameBudget = 248
	}
	if cfg.QueryTimeout <= 0 {
		cfg.QueryTimeout = 3 * time.Second
	}
	if cfg.Transport == nil {
		cfg.Transport = UDPTransport{}
	}
	if len(cfg.Resolvers) == 0 {
		cfg.Resolvers = []string{"127.0.0.1:53"}
	}
	if cfg.LabelMode == "" {
		cfg.LabelMode = LabelLowEnt
	}
	c := &Client{cfg: cfg,
		upCrypto: NewCrypto(cfg.Secret, "up"),
		dnCrypto: NewCrypto(cfg.Secret, "down"),
		sid:      byte(rand.Intn(255) + 1),
		down:     NewReassembler(),
		replay:   NewReplayWindow(),
		streams:  map[byte]*clientStream{},
		nextID:   1,
		done:     make(chan struct{}),
		rng:      rand.New(rand.NewSource(time.Now().UnixNano())),
		pacer:    newPacer(cfg.MaxQPS),
	}
	c.lastDataAt.Store(time.Now().UnixNano())
	for _, r := range cfg.Resolvers {
		c.health = append(c.health, &resolverHealth{addr: r, score: 1})
	}
	return c
}

func (c *Client) Zone() string { return c.cfg.Zones[c.zoneIdx.Load()%int32(len(c.cfg.Zones))] }

func (c *Client) Start() {
	for i := 0; i < c.cfg.Pipeline; i++ {
		go c.worker(i)
	}
	go c.zoneWatchdog()
}

// QueryRate reports the pacer's current aggregate query budget (qps).
func (c *Client) QueryRate() float64 { return c.pacer.Rate() }

func (c *Client) Close() { c.closeOnce.Do(func() { close(c.done) }) }

// zoneWatchdog: if answers stop, rotate zone (auto-switch).
func (c *Client) zoneWatchdog() {
	last := c.answers.Load()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-t.C:
			cur := c.answers.Load()
			if cur == last && len(c.cfg.Zones) > 1 && c.queries.Load() > 20 {
				c.zoneIdx.Add(1)
			}
			last = cur
		}
	}
}

func (c *Client) pickResolver() *resolverHealth {
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	var healthy []*resolverHealth
	for _, h := range c.health {
		if h.score >= 0.4 || h.failures < 3 {
			healthy = append(healthy, h)
		}
	}
	if len(healthy) == 0 {
		healthy = c.health
	}
	// round-robin among healthy, skipping busy ones when possible
	start := int(c.rrCounter.Add(1))
	best := healthy[start%len(healthy)]
	for i := 0; i < len(healthy); i++ {
		h := healthy[(start+i)%len(healthy)]
		if h.inFlight.Load() < best.inFlight.Load() {
			best = h
		}
	}
	return best
}

func (c *Client) recordHealth(h *resolverHealth, ok bool, rtt time.Duration) {
	if ok && rtt > 0 {
		for {
			old := c.rttEWMA.Load()
			nw := int64(rtt)
			if old > 0 {
				nw = old*3/4 + int64(rtt)/4
			}
			if c.rttEWMA.CompareAndSwap(old, nw) {
				break
			}
		}
	}
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	if ok {
		h.score = h.score*0.8 + 0.2
		h.rtt = rtt
		h.failures = 0
	} else {
		h.score *= 0.7
		h.failures++
	}
}

// wire overhead: counter3 + frame12 + gcm tag12
const wireOverhead = 3 + FrameHeaderSize + 12

func (c *Client) maxUpstreamData() int {
	return MaxUpstreamBytesMode(c.Zone(), c.cfg.NameBudget, c.cfg.LabelMode) - wireOverhead
}

func (c *Client) buildQuery() []byte {
	c.mu.Lock()
	var chosen *clientStream
	for _, st := range c.streams {
		if st.send.Pending() > 0 {
			chosen = st
			break
		}
	}
	c.mu.Unlock()

	frame := &Frame{SID: c.sid, Flags: FlagPing, Ack: c.down.Ack(), Sack: c.down.Sack()}
	if chosen != nil {
		if rtt := c.rttEWMA.Load(); rtt > 0 {
			chosen.send.SetHoleInterval(time.Duration(rtt))
		}
		maxData := c.maxUpstreamData()
		// try upstream compression on a larger sequential chunk first
		if c.cfg.Compress {
			if off, comp, ok := chosen.send.ClaimCompressed(maxData, Compress); ok {
				frame = &Frame{SID: c.sid, Stream: chosen.id, Flags: FlagData | FlagComp,
					Offset: off, Ack: c.down.Ack(), Sack: c.down.Sack(), Data: comp}
			}
		}
		if frame.Flags == FlagPing {
			off, data := chosen.send.Next(maxData)
			if len(data) > 0 {
				frame = &Frame{SID: c.sid, Stream: chosen.id, Flags: FlagData,
					Offset: off, Ack: c.down.Ack(), Sack: c.down.Sack(), Data: data}
			}
		}
	}
	frame.Flags |= c.capCode()
	ctr := c.ctr.Add(1)
	wire := c.upCrypto.Seal(ctr, frame.Marshal())
	name := EncodeLabelsMode(wire, c.Zone(), c.cfg.LabelMode, ctr)
	msg := &Message{ID: uint16(ctr), Questions: []Question{{name, TypeAAAA}}, EDNSSize: 1232}
	return msg.Marshal()
}

func (c *Client) capCode() byte {
	if c.rrStreak.Load() < 6 {
		return 0 // only systematic trimming, not loss fragments
	}
	switch c.lastRRCount.Load() {
	case 4:
		return 1 << 6
	case 2:
		return 2 << 6
	case 1:
		return 3 << 6
	}
	return 0
}

func (c *Client) worker(id int) {
	for {
		select {
		case <-c.done:
			return
		default:
		}
		pending := c.anyPending()
		if pending {
			// downstream blocked (answers dropped) but upstream pending:
			// don't hammer; keep 1-2 workers probing for recovery
			sinceUseful := time.Since(time.Unix(0, c.lastUsefulAt.Load()))
			if sinceUseful > 3*time.Second && id >= 1 {
				time.Sleep(200 * time.Millisecond)
				continue
			}
			if sinceUseful > time.Second && id >= 2 {
				time.Sleep(100 * time.Millisecond)
				continue
			}
		}
		idleFor := time.Since(time.Unix(0, c.lastDataAt.Load()))
		if !pending && idleFor > 300*time.Millisecond {
			// idle: only worker 0 polls, gently (stealth + rate budget)
			if id != 0 {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			if idleFor > 2*time.Second {
				time.Sleep(200 * time.Millisecond)
			}
		}
		if !c.pacer.wait(c.done) {
			return
		}
		packet := c.buildQuery()
		c.queries.Add(1)
		resp, ok := c.roundTrip(packet)
		c.pacer.record(ok)
		if !ok {
			continue
		}
		c.answers.Add(1)
		if c.handleResponse(resp) {
			c.lastDataAt.Store(time.Now().UnixNano())
			c.lastUsefulAt.Store(time.Now().UnixNano())
		}
		if pending {
			c.lastDataAt.Store(time.Now().UnixNano())
		}
	}
}

func (c *Client) anyPending() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, st := range c.streams {
		if st.send.Pending() > 0 {
			return true
		}
	}
	return false
}

func (c *Client) roundTrip(packet []byte) ([]byte, bool) {
	if c.cfg.Duplicate && len(c.health) > 1 {
		type res struct {
			data []byte
			ok   bool
		}
		ch := make(chan res, 2)
		for i := 0; i < 2; i++ {
			h := c.pickResolver()
			go func(h *resolverHealth) {
				h.inFlight.Add(1)
				defer h.inFlight.Add(-1)
				start := time.Now()
				data, err := c.cfg.Transport.RoundTrip(h.addr, packet, c.cfg.QueryTimeout)
				c.recordHealth(h, err == nil, time.Since(start))
				ch <- res{data, err == nil}
			}(h)
		}
		for i := 0; i < 2; i++ {
			if r := <-ch; r.ok {
				return r.data, true
			}
		}
		return nil, false
	}
	h := c.pickResolver()
	h.inFlight.Add(1)
	defer h.inFlight.Add(-1)
	start := time.Now()
	data, err := c.cfg.Transport.RoundTrip(h.addr, packet, c.cfg.QueryTimeout)
	c.recordHealth(h, err == nil, time.Since(start))
	return data, err == nil
}

func (c *Client) handleResponse(packet []byte) bool {
	m, err := Unmarshal(packet)
	if err != nil || m.Rcode != RcodeNoError {
		return false
	}
	if len(m.Answers) > 0 {
		n := int32(len(m.Answers))
		if c.lastRRCount.Load() == n {
			c.rrStreak.Add(1)
		} else {
			c.lastRRCount.Store(n)
			c.rrStreak.Store(1)
		}
	}
	off, blob, ok := unpackRecords(m.Answers)
	if !ok {
		return false
	}
	c.downMu.Lock()
	defer c.downMu.Unlock()
	c.down.Insert(off, blob)
	useful := false
	for {
		data := c.down.Read()
		if len(data) == 0 {
			return useful
		}
		useful = true
		c.parseDownFrames(data)
	}
}

func (c *Client) parseDownFrames(data []byte) {
	buf := append(c.downLeftover, data...)
	for len(buf) >= 2 {
		n := int(binary.BigEndian.Uint16(buf[:2]))
		if len(buf) < 2+n {
			break
		}
		wire := buf[2 : 2+n]
		buf = buf[2+n:]
		ctr, plain, err := c.dnCrypto.Open(wire)
		if err != nil || !c.replay.Check(ctr) {
			continue
		}
		frame, err := UnmarshalFrame(plain)
		if err != nil {
			continue
		}
		c.mu.Lock()
		st := c.streams[frame.Stream]
		c.mu.Unlock()
		if st == nil {
			continue
		}
		st.send.Sack(frame.Ack, frame.Sack)
		if frame.Flags&FlagData != 0 && len(frame.Data) > 0 {
			// downstream data is a block stream: [origLen2][compLen2][payload]
			st.compRecv.InsertMod(frame.Offset, frame.Data, 1<<24)
			if out := st.compRecv.Read(); len(out) > 0 {
				st.blockBuf = append(st.blockBuf, out...)
				for len(st.blockBuf) >= 4 {
					origLen := int(binary.BigEndian.Uint16(st.blockBuf[0:2]))
					compLen := int(binary.BigEndian.Uint16(st.blockBuf[2:4]))
					if len(st.blockBuf) < 4+compLen {
						break
					}
					payload := st.blockBuf[4 : 4+compLen]
					st.blockBuf = st.blockBuf[4+compLen:]
					d := payload
					if compLen < origLen {
						if dec, err := Decompress(payload); err == nil {
							d = dec
						} else {
							continue
						}
					}
					select {
					case st.ready <- append([]byte(nil), d...):
					default:
						go func(b []byte) { st.ready <- b }(append([]byte(nil), d...))
					}
				}
			}
		}
		if frame.Flags&(FlagFIN|FlagRST) != 0 {
			st.closed.Store(true)
			select {
			case st.ready <- nil:
			default:
			}
		}
	}
	c.downLeftover = append([]byte(nil), buf...)
}

// OpenStream dials target through the tunnel (session multiplexing).
func (c *Client) OpenStream(target string) (*StreamConn, error) {
	c.mu.Lock()
	id := c.nextID
	c.nextID++
	st := &clientStream{id: id, send: &SendBuffer{}, compRecv: NewReassembler(),
		ready: make(chan []byte, 64)}
	c.streams[id] = st
	c.mu.Unlock()

	// SYN as a dedicated query, paced with exponential backoff + jitter
	// (never hammer: a burned/filtered zone must go quiet, not loud).
	backoff := 100 * time.Millisecond
	for attempt := 0; attempt < 24; attempt++ {
		frame := &Frame{SID: c.sid, Stream: id, Flags: FlagSYN, Ack: c.down.Ack(), Sack: c.down.Sack(), Data: []byte(target)}
		ctr := c.ctr.Add(1)
		wire := c.upCrypto.Seal(ctr, frame.Marshal())
		name := EncodeLabelsMode(wire, c.Zone(), c.cfg.LabelMode, ctr)
		msg := &Message{ID: uint16(ctr), Questions: []Question{{name, TypeAAAA}}, EDNSSize: 1232}
		if !c.pacer.wait(c.done) {
			break
		}
		c.queries.Add(1)
		resp, ok := c.roundTrip(msg.Marshal())
		c.pacer.record(ok)
		if ok {
			c.answers.Add(1)
			c.handleResponse(resp)
			c.lastDataAt.Store(time.Now().UnixNano())
			break
		}
		jitter := time.Duration(c.rng.Int63n(int64(backoff / 2)))
		select {
		case <-c.done:
			return &StreamConn{client: c, st: st}, nil
		case <-time.After(backoff + jitter):
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
	return &StreamConn{client: c, st: st}, nil
}

type StreamConn struct {
	client *Client
	st     *clientStream
}

func (s *StreamConn) Write(p []byte) (int, error) {
	s.st.send.Write(p)
	return len(p), nil
}

func (s *StreamConn) Read(p []byte) (int, error) {
	s.st.mu.Lock()
	defer s.st.mu.Unlock()
	for len(s.st.buf) == 0 {
		chunk, ok := <-s.st.ready
		if !ok || chunk == nil {
			if s.st.closed.Load() {
				return 0, io.EOF
			}
			continue
		}
		s.st.buf = chunk
	}
	n := copy(p, s.st.buf)
	s.st.buf = s.st.buf[n:]
	return n, nil
}

func (s *StreamConn) Close() error {
	s.st.closed.Store(true)
	return nil
}

var errClosed = errors.New("closed")

// ServeProxy runs SOCKS5 + HTTP CONNECT on addr.
func (c *Client) ServeProxy(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go c.handleProxy(conn)
	}
}
