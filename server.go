package shabnameh

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ServerConfig struct {
	Zone     string
	Secret   string
	Mode     string // aaaa|https|txt|mixed
	RRsetCap int
	QType    uint16 // expected query type (aaaa default)
}

type serverStream struct {
	mu     sync.Mutex
	recv   *Reassembler
	conn   net.Conn
	offset uint32 // downstream block-stream offset
}

type serverSession struct {
	down    *SendBuffer // len-prefixed encrypted downstream frames
	streams map[byte]*serverStream
	replay  *ReplayWindow
	ctr     atomic.Uint32

	mu           sync.Mutex
	lastQueryAt  time.Time
	intervalEWMA float64 // seconds between queries; RTT ~= pipeline * interval
}

type Server struct {
	cfg      ServerConfig
	upCrypto *Crypto
	dnCrypto *Crypto
	mu       sync.Mutex
	sessions map[byte]*serverSession
	queries  atomic.Int64
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.Mode == "" {
		cfg.Mode = ModeAAAA
	}
	if cfg.RRsetCap <= 0 {
		cfg.RRsetCap = 8
	}
	if cfg.QType == 0 {
		cfg.QType = TypeAAAA
	}
	return &Server{cfg: cfg,
		upCrypto: NewCrypto(cfg.Secret, "up"),
		dnCrypto: NewCrypto(cfg.Secret, "down"),
		sessions: map[byte]*serverSession{}}
}

func (s *Server) session(sid byte) *serverSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sid]
	if !ok {
		sess = &serverSession{down: &SendBuffer{AdaptCap: true}, streams: map[byte]*serverStream{},
			replay: NewReplayWindow()}
		s.sessions[sid] = sess
	}
	return sess
}

func (s *Server) errorResp(q *Message, rcode uint16) []byte {
	resp := &Message{ID: q.ID, Response: true, Rcode: rcode, Questions: q.Questions}
	return resp.Marshal()
}

// HandlePacket is the authoritative-server entry: one DNS packet in, one out.
// Stealth: outside zone -> REFUSED; garbage/wrong key/no key -> NXDOMAIN.
func (s *Server) HandlePacket(packet []byte) []byte {
	s.queries.Add(1)
	q, err := Unmarshal(packet)
	if err != nil || len(q.Questions) == 0 {
		return nil
	}
	name := strings.ToLower(q.Questions[0].Name)
	zone := strings.ToLower(s.cfg.Zone)
	if name != zone && !strings.HasSuffix(name, "."+zone) {
		return s.errorResp(q, RcodeRefused)
	}
	// auto-detect label encoding (lowent default, legacy base32);
	// AEAD verification is the authenticator, garbage -> NXDOMAIN.
	var frame *Frame
	for _, raw := range DecodeLabelsMode(name, zone, "") {
		ctr, plain, err := s.upCrypto.Open(raw)
		if err != nil {
			continue
		}
		f, err := UnmarshalFrame(plain)
		if err != nil {
			continue
		}
		sess0 := s.session(f.SID)
		if !sess0.replay.Check(ctr) {
			// replayed query: still answer with downstream (idempotent poll)
			return s.respond(q, sess0, f)
		}
		frame = f
		break
	}
	if frame == nil {
		return s.errorResp(q, RcodeNXDomain)
	}
	sess := s.session(frame.SID)
	// estimate RTT from query spacing (pipeline ~8) for hole-resend pacing
	sess.mu.Lock()
	now := time.Now()
	if !sess.lastQueryAt.IsZero() {
		iv := now.Sub(sess.lastQueryAt).Seconds()
		if sess.intervalEWMA == 0 {
			sess.intervalEWMA = iv
		} else {
			sess.intervalEWMA = sess.intervalEWMA*0.9 + iv*0.1
		}
		sess.down.SetHoleInterval(time.Duration(sess.intervalEWMA * 8 * float64(time.Second)))
	}
	sess.lastQueryAt = now
	sess.mu.Unlock()
	if s.cfg.Mode == ModeAAAA {
		sess.down.NoteObservedCap(int(frame.Flags >> 6))
	}
	sess.down.Sack(frame.Ack, frame.Sack)
	s.handleFrame(sess, frame)
	return s.respond(q, sess, frame)
}

func (s *Server) handleFrame(sess *serverSession, f *Frame) {
	if f.Flags&FlagPing != 0 || f.Stream == 0 {
		return
	}
	s.mu.Lock()
	st, ok := sess.streams[f.Stream]
	if !ok {
		st = &serverStream{recv: NewReassembler()}
		sess.streams[f.Stream] = st
	}
	s.mu.Unlock()

	if f.Flags&FlagSYN != 0 && st.conn == nil {
		target := string(f.Data)
		conn, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			s.enqueueDown(sess, &Frame{SID: f.SID, Stream: f.Stream, Flags: FlagRST})
			return
		}
		st.conn = conn
		go s.egressReader(sess, f.SID, f.Stream, st)
		return
	}
	if f.Flags&FlagData != 0 && len(f.Data) > 0 {
		data := f.Data
		if f.Flags&FlagComp != 0 {
			if dec, err := Decompress(data); err == nil {
				data = dec
			}
		}
		st.mu.Lock()
		st.recv.InsertMod(f.Offset, data, 1<<24)
		if out := st.recv.Read(); len(out) > 0 && st.conn != nil {
			st.conn.Write(out)
		}
		st.mu.Unlock()
	}
	if f.Flags&FlagFIN != 0 && st.conn != nil {
		if tc, ok := st.conn.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}
}

func (s *Server) egressReader(sess *serverSession, sid, stream byte, st *serverStream) {
	buf := make([]byte, 4096)
	for {
		n, err := st.conn.Read(buf)
		if n > 0 {
			orig := append([]byte(nil), buf[:n]...)
			// downstream block stream: [origLen2][compLen2][payload],
			// split across frames; compression over whole blocks (not
			// just single-frame units) so it actually helps.
			for len(orig) > 0 {
				blk := orig
				if len(blk) > 2048 {
					blk = orig[:2048]
				}
				orig = orig[len(blk):]
				payload := blk
				if comp, ok := Compress(blk); ok {
					payload = comp
				}
				block := make([]byte, 4, 4+len(payload))
				binary.BigEndian.PutUint16(block[0:2], uint16(len(blk)))
				binary.BigEndian.PutUint16(block[2:4], uint16(len(payload)))
				block = append(block, payload...)
				maxData := DownstreamCapacity(s.effectiveMode(), s.cfg.RRsetCap) - 2 - wireOverhead
				if maxData < 16 {
					maxData = 16
				}
				for len(block) > 0 {
					m := min(maxData, len(block))
					fr := &Frame{SID: sid, Stream: stream, Flags: FlagData,
						Offset: st.offset, Ack: st.recv.Ack(), Sack: st.recv.Sack(), Data: block[:m]}
					st.offset += uint32(m)
					block = block[m:]
					s.enqueueDown(sess, fr)
				}
			}
		}
		if err != nil {
			s.enqueueDown(sess, &Frame{SID: sid, Stream: stream, Flags: FlagFIN,
				Offset: st.offset, Ack: st.recv.Ack(), Sack: st.recv.Sack()})
			return
		}
	}
}

func (s *Server) enqueueDown(sess *serverSession, f *Frame) {
	wire := s.dnCrypto.Seal(sess.ctr.Add(1), f.Marshal())
	blob := make([]byte, 2, 2+len(wire))
	binary.BigEndian.PutUint16(blob, uint16(len(wire)))
	sess.down.Write(append(blob, wire...))
}

func (s *Server) effectiveMode() string {
	if s.cfg.Mode == ModeMixed {
		if s.queries.Load()%4 == 3 {
			return ModeSVCB
		}
		return ModeAAAA
	}
	return s.cfg.Mode
}

func (s *Server) respond(q *Message, sess *serverSession, req *Frame) []byte {
	if sess.down.Pending() == 0 && req.Stream != 0 {
		s.mu.Lock()
		st := sess.streams[req.Stream]
		s.mu.Unlock()
		if st != nil && st.recv.Ack() > 0 {
			s.enqueueDown(sess, &Frame{SID: req.SID, Stream: req.Stream,
				Flags: FlagPing, Ack: st.recv.Ack(), Sack: st.recv.Sack()})
		}
	}
	mode := s.effectiveMode()
	capacity := DownstreamCapacity(mode, s.cfg.RRsetCap)
	off, data := sess.down.Next(capacity)
	resp := &Message{ID: q.ID, Response: true, Questions: q.Questions, EDNSSize: 1232}
	if len(data) > 0 {
		rrs := packRecords(mode, off, data, s.cfg.RRsetCap)
		for i := range rrs {
			rrs[i].Name = q.Questions[0].Name
		}
		resp.Answers = rrs
	}
	return resp.Marshal()
}

// ServeUDP runs the real authoritative server on UDP addr (e.g. :53).
func (s *Server) ServeUDP(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, remote, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		packet := append([]byte(nil), buf[:n]...)
		go func() {
			if resp := s.HandlePacket(packet); resp != nil {
				pc.WriteTo(resp, remote)
			}
		}()
	}
}
