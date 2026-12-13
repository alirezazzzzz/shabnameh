package shabnameh

import (
	"sync"
	"time"
)

const WindowSize = 8192 // << 32768 so 15-bit blob offsets stay unambiguous vs duplicates
const SackBlock = 64    // bytes per SACK bitmap bit

// Reassembler: hole- and reorder-tolerant byte stream receiver.
type Reassembler struct {
	mu     sync.Mutex
	next   uint32
	chunks map[uint32][]byte
	ready  []byte
}

func NewReassembler() *Reassembler { return &Reassembler{chunks: map[uint32][]byte{}} }

func (r *Reassembler) Insert(wireOff uint32, data []byte) {
	r.InsertMod(wireOff, data, 32768)
}

// InsertMod: wireOff is absolute offset modulo mod (power of two).
func (r *Reassembler) InsertMod(wireOff uint32, data []byte, mod uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	base := r.next &^ (mod - 1)
	abs := base | (wireOff & (mod - 1))
	if abs+uint32(len(data)) <= r.next {
		// duplicate of delivered data, unless it is plausibly the next
		// epoch's chunk within the receive window
		if abs+mod > r.next+WindowSize {
			return
		}
		abs += mod
	}
	if abs > r.next+WindowSize {
		return
	}
	if abs < r.next {
		trim := r.next - abs
		if int(trim) >= len(data) {
			return
		}
		data = data[trim:]
		abs = r.next
	}
	if _, dup := r.chunks[abs]; !dup {
		r.chunks[abs] = append([]byte(nil), data...)
	}
	for {
		// deliver chunk starting at or overlapping r.next (resends may
		// be truncated at SACK boundaries, creating overlaps)
		progressed := false
		for off, c := range r.chunks {
			if off <= r.next && r.next < off+uint32(len(c)) {
				delete(r.chunks, off)
				suffix := c[r.next-off:]
				r.ready = append(r.ready, suffix...)
				r.next += uint32(len(suffix))
				progressed = true
				break
			}
			if off+uint32(len(c)) <= r.next {
				delete(r.chunks, off) // stale duplicate
			}
		}
		if !progressed {
			break
		}
	}
}

func (r *Reassembler) Read() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.ready
	r.ready = nil
	return out
}

func (r *Reassembler) Ack() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.next
}

// Sack: bitmap of fully-received 64-byte blocks beyond Ack;
// bit i covers [ack+(i+1)*64, ack+(i+2)*64).
func (r *Reassembler) Sack() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var bm uint32
	for i := 0; i < 24; i++ {
		start := r.next + uint32(i+1)*SackBlock
		if r.coveredLocked(start, start+SackBlock) {
			bm |= 1 << uint(i)
		}
	}
	return bm
}

func (r *Reassembler) coveredLocked(start, end uint32) bool {
	pos := start
	for pos < end {
		found := false
		for off, c := range r.chunks {
			if off <= pos && pos < off+uint32(len(c)) {
				pos = off + uint32(len(c))
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// SendBuffer: unacked bytes with selective retransmission.
// Next() prioritises the oldest hole when SACK proves later data arrived
// (fast retransmit), otherwise sends sequentially skipping SACKed ranges.
// When all is in flight and ACK progress stalls for HoleInterval, it resends
// the oldest unacked chunk (RTO) instead of duplicating every query.
type SendBuffer struct {
	mu    sync.Mutex
	base  uint32
	buf   []byte
	sent  uint32
	acked uint32

	sacked        [][2]uint32
	lastAckAt     time.Time
	lastHoleAt    time.Time
	lastHoleOff   uint32
	dupReports    int // SACK reports with same hole (fast-retransmit trigger)
	callsSinceAck int
	AdaptCap      bool // infer effective chunk cap from ACK steps (RRset trimming)
	effCap        int
	lastChunk     int
	capCand       int
	capCandN      int
	HoleInterval  time.Duration
}

func (s *SendBuffer) SetHoleInterval(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if d < 8*time.Millisecond {
		d = 8 * time.Millisecond
	}
	if d > 300*time.Millisecond {
		d = 300 * time.Millisecond
	}
	s.HoleInterval = d
}

func (s *SendBuffer) holeInterval() time.Duration {
	if s.HoleInterval > 0 {
		return s.HoleInterval
	}
	return 50 * time.Millisecond
}

func (s *SendBuffer) Write(data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 && s.lastAckAt.IsZero() {
		s.lastAckAt = time.Now()
		s.dupReports = 0
		s.callsSinceAck = 0
	}
	s.buf = append(s.buf, data...)
}

func (s *SendBuffer) resolveAck(wireAck uint32) uint32 {
	const mod = 1 << 24
	if wireAck >= mod {
		return wireAck
	}
	cand := (s.base &^ (mod - 1)) | wireAck
	if cand < s.base {
		if s.base-cand > mod/2 {
			cand += mod
		} else {
			return s.base
		}
	}
	if cand > s.base+uint32(len(s.buf)) {
		if cand >= mod && cand-mod >= s.base {
			cand -= mod
		} else {
			cand = s.base + uint32(len(s.buf))
		}
	}
	return cand
}

func (s *SendBuffer) Ack(wireAck uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ackLocked(s.resolveAck(wireAck))
}

func (s *SendBuffer) ackLocked(ack uint32) {
	if ack > s.acked && ack <= s.base+uint32(len(s.buf)) {
		s.acked = ack
		trim := int(ack - s.base)
		s.buf = append([]byte(nil), s.buf[trim:]...)
		s.base = ack
		if s.sent < s.base {
			s.sent = s.base
		}
		s.lastAckAt = time.Now()
		s.dupReports = 0
		s.callsSinceAck = 0
		kept := s.sacked[:0]
		for _, r := range s.sacked {
			if r[1] > ack {
				if r[0] < ack {
					r[0] = ack
				}
				kept = append(kept, r)
			}
		}
		s.sacked = kept
	}
}

func (s *SendBuffer) Sack(wireAck uint32, bitmap uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ack := s.resolveAck(wireAck)
	prevAcked := s.acked
	s.ackLocked(ack)
	ackDelta := int(s.acked - prevAcked)
	if bitmap == 0 {
		return
	}
	for i := 0; i < 24; i++ {
		if bitmap&(1<<uint(i)) == 0 {
			continue
		}
		start := ack + uint32(i+1)*SackBlock
		end := start + SackBlock
		if end <= s.base || start >= s.base+uint32(len(s.buf)) {
			continue
		}
		dup := false
		for _, r := range s.sacked {
			if r[0] <= start && end <= r[1] {
				dup = true
				break
			}
		}
		if !dup {
			s.sacked = append(s.sacked, [2]uint32{start, end})
		}
	}
	if s.sackBeyond() {
		s.dupReports++
		// ACK advanced by less than a full chunk while later data is
		// SACKed: a middlebox is trimming responses (RRset cap).
		// Adapt chunk size to the observed step.
		if s.AdaptCap && ackDelta >= 24 && ackDelta%12 == 0 && ackDelta < s.lastChunk {
			// require the same step repeatedly: trimming is systematic,
			// loss fragments are not
			if ackDelta == s.capCand {
				s.capCandN++
			} else {
				s.capCand = ackDelta
				s.capCandN = 1
			}
			if s.capCandN >= 3 {
				s.effCap = ackDelta
			}
		}
		if s.AdaptCap && s.effCap > 0 && ackDelta > s.effCap && ackDelta%12 == 0 {
			s.effCap = ackDelta // cap relaxed; grow back
		}
	}
}

func (s *SendBuffer) isSacked(off uint32) bool {
	for _, r := range s.sacked {
		if off >= r[0] && off < r[1] {
			return true
		}
	}
	return false
}

func (s *SendBuffer) sackBeyond() bool {
	for _, r := range s.sacked {
		if r[1] > s.acked+SackBlock {
			return true
		}
	}
	return false
}

func (s *SendBuffer) chunkLocked(off uint32, n int) (uint32, []byte) {
	if s.AdaptCap && s.effCap > 0 && n > s.effCap {
		n = s.effCap
	}
	start := int(off - s.base)
	end := min(len(s.buf), start+n)
	// never cross a 15-bit offset boundary inside one chunk
	if boundary := int((off/32768+1)*32768 - s.base); end > boundary {
		end = boundary
	}
	for _, r := range s.sacked {
		if r[0] > off && int(r[0]-s.base) < end {
			end = int(r[0] - s.base)
		}
	}
	if end <= start {
		return off, nil
	}
	s.lastChunk = end - start
	return off, append([]byte(nil), s.buf[start:end]...)
}

// Next returns next chunk, or nil when all is in flight and RTO has not
// expired (caller sends a poll instead of a duplicate).
func (s *SendBuffer) Next(n int) (uint32, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.buf) == 0 || n <= 0 {
		return s.base, nil
	}
	now := time.Now()
	s.callsSinceAck++
	end := s.base + uint32(len(s.buf))
	if s.sackBeyond() {
		if s.lastHoleOff != s.acked || now.Sub(s.lastHoleAt) >= s.holeInterval() ||
			(s.dupReports >= 6 && now.Sub(s.lastHoleAt) >= s.holeInterval()/2) {
			s.lastHoleOff = s.acked
			s.lastHoleAt = now
			s.dupReports = 0
			return s.chunkLocked(s.acked, n)
		}
	}
	off := s.sent
	for off < end && s.isSacked(off) {
		off++
	}
	if off < end && off-s.acked <= WindowSize {
		o, data := s.chunkLocked(off, n)
		if len(data) > 0 {
			s.sent = o + uint32(len(data))
			return o, data
		}
	}
	if (now.Sub(s.lastAckAt) >= s.holeInterval() || s.callsSinceAck >= 32) &&
		(s.lastHoleOff != s.acked || now.Sub(s.lastHoleAt) >= s.holeInterval() ||
			(s.dupReports >= 6 && now.Sub(s.lastHoleAt) >= s.holeInterval()/2)) {
		s.lastHoleOff = s.acked
		s.lastHoleAt = now
		s.dupReports = 0
		s.callsSinceAck = 0
		s.sent = s.acked
		o, data := s.chunkLocked(s.acked, n)
		if len(data) > 0 {
			s.sent = o + uint32(len(data))
		}
		return o, data
	}
	return s.base, nil
}

// PeekSequential: unsent sequential bytes without advancing
// (try-compress-then-commit). ok=false when hole resend has priority.
func (s *SendBuffer) PeekSequential(n int) (uint32, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sackBeyond() || len(s.buf) == 0 {
		return 0, nil, false
	}
	end := s.base + uint32(len(s.buf))
	off := s.sent
	for off < end && s.isSacked(off) {
		off++
	}
	if off >= end || off-s.acked > WindowSize {
		return 0, nil, false
	}
	o, data := s.chunkLocked(off, n)
	return o, data, len(data) > 0
}

// ClaimCompressed atomically peeks up to maxData*6 sequential bytes,
// compresses via fn, and commits only if the result fits maxData.
// Atomicity prevents concurrent workers peeking/committing the same
// range and skipping unsent bytes.
func (s *SendBuffer) ClaimCompressed(maxData int, fn func([]byte) ([]byte, bool)) (uint32, []byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sackBeyond() || len(s.buf) == 0 {
		return 0, nil, false
	}
	end := s.base + uint32(len(s.buf))
	off := s.sent
	for off < end && s.isSacked(off) {
		off++
	}
	if off >= end || off-s.acked > WindowSize {
		return 0, nil, false
	}
	start := int(off - s.base)
	e := min(len(s.buf), start+maxData*6)
	for _, r := range s.sacked {
		if r[0] > off && int(r[0]-s.base) < e {
			e = int(r[0] - s.base)
		}
	}
	if e-start <= maxData {
		return 0, nil, false
	}
	data := append([]byte(nil), s.buf[start:e]...)
	comp, ok := fn(data)
	if !ok || len(comp) > maxData {
		return 0, nil, false
	}
	s.sent = off + uint32(len(data))
	return off, comp, true
}

func (s *SendBuffer) Commit(off uint32, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if off+uint32(n) > s.sent {
		s.sent = off + uint32(n)
	}
}

// NoteObservedCap: client reports answer record count code
// (1=>4 records/48B, 2=>2/24B, 3=>1/12B). Repeated reports below the
// sent chunk size mean a middlebox trims RRsets; adapt chunk size.
func (s *SendBuffer) NoteObservedCap(code int) {
	if !s.AdaptCap || code <= 0 || code > 3 {
		return
	}
	bytesCap := []int{0, 48, 24, 12}[code]
	s.mu.Lock()
	defer s.mu.Unlock()
	if bytesCap >= s.lastChunk {
		return
	}
	if bytesCap == s.capCand {
		s.capCandN++
	} else {
		s.capCand = bytesCap
		s.capCandN = 1
	}
	if s.capCandN >= 3 {
		s.effCap = bytesCap
	}
}

func (s *SendBuffer) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.buf)
}

func (s *SendBuffer) Total() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base + uint32(len(s.buf))
}

func (s *SendBuffer) Base() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acked
}
