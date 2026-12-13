package shabnameh

import (
	"bytes"
	"compress/flate"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"strings"
)

// Modes for downstream record type. AAAA is default: zero TXT.
const (
	ModeAAAA  = "aaaa"
	ModeSVCB  = "https"
	ModeTXT   = "txt"
	ModeMixed = "mixed" // rotate aaaa/https to shape statistics
)

const (
	FlagSYN  = 1
	FlagFIN  = 2
	FlagRST  = 4
	FlagData = 8
	FlagPing = 16
	FlagComp = 32
)

// Frame is the logical unit carried upstream (in labels) and downstream (in records).
// Wire plaintext v3: sid(1) stream(1) flags(1) offset(3) ack(3) sack(3) data...
// offset/ack are modulo 2^24 (window is 8KB, so resolution is unambiguous);
// sack is a bitmap of 64-byte blocks received beyond ack (selective ACK).
type Frame struct {
	SID    byte
	Stream byte
	Flags  byte
	Offset uint32
	Ack    uint32
	Sack   uint32
	Data   []byte
}

const FrameHeaderSize = 12

func (f *Frame) Marshal() []byte {
	buf := make([]byte, FrameHeaderSize, FrameHeaderSize+len(f.Data))
	buf[0] = f.SID
	buf[1] = f.Stream
	buf[2] = f.Flags
	buf[3] = byte(f.Offset >> 16)
	binary.BigEndian.PutUint16(buf[4:6], uint16(f.Offset))
	buf[6] = byte(f.Ack >> 16)
	binary.BigEndian.PutUint16(buf[7:9], uint16(f.Ack))
	buf[9] = byte(f.Sack >> 16)
	binary.BigEndian.PutUint16(buf[10:12], uint16(f.Sack))
	return append(buf, f.Data...)
}

func UnmarshalFrame(b []byte) (*Frame, error) {
	if len(b) < FrameHeaderSize {
		return nil, errors.New("short frame")
	}
	return &Frame{b[0], b[1], b[2],
		uint32(b[3])<<16 | uint32(binary.BigEndian.Uint16(b[4:6])),
		uint32(b[6])<<16 | uint32(binary.BigEndian.Uint16(b[7:9])),
		uint32(b[9])<<16 | uint32(binary.BigEndian.Uint16(b[10:12])),
		append([]byte(nil), b[FrameHeaderSize:]...)}, nil
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeLabels turns bytes into DNS labels (<=60 chars each) under zone.
func EncodeLabels(data []byte, zone string) string {
	s := strings.ToLower(b32.EncodeToString(data))
	var labels []string
	for len(s) > 60 {
		labels = append(labels, s[:60])
		s = s[60:]
	}
	if s != "" {
		labels = append(labels, s)
	}
	return strings.Join(append(labels, zone), ".")
}

func DecodeLabels(name, zone string) ([]byte, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if !strings.HasSuffix(name, "."+zone) && name != zone {
		return nil, errors.New("outside zone")
	}
	prefix := strings.TrimSuffix(strings.TrimSuffix(name, zone), ".")
	if prefix == "" {
		return nil, errors.New("empty payload")
	}
	return b32.DecodeString(strings.ToUpper(strings.ReplaceAll(prefix, ".", "")))
}

// MaxUpstreamBytes for a given total name budget (MTU/label tuning).
func MaxUpstreamBytes(zone string, nameBudget int) int {
	avail := nameBudget - len(zone) - 1
	labels := avail / 61
	chars := labels*60 + (avail - labels*61)
	if chars < 0 {
		chars = 0
	}
	return chars * 5 / 8
}

// --- downstream record packing ---
// AAAA rdata: [0x20][offset:15|ctrl:1][len][12B payload]  (16 bytes, in 2000::/3)
// SVCB rdata: priority(2)=1, target=root(1), key 65280, len(2), blob=[off:15|ctrl][len:2][payload]
// TXT rdata: length-prefixed strings, blob=[off:15|ctrl][len:2][payload]

func packRecords(mode string, offset uint32, payload []byte, rrsetCap int) []RR {
	var rrs []RR
	switch mode {
	case ModeAAAA:
		for len(payload) > 0 && len(rrs) < rrsetCap {
			n := min(12, len(payload))
			rd := make([]byte, 16)
			rd[0] = 0x20
			v := uint16(offset&0x7FFF) << 1
			if len(rrs) == 0 {
				v |= 1 // ctrl bit on first record of chunk
			}
			binary.BigEndian.PutUint16(rd[1:3], v)
			rd[3] = byte(n)
			copy(rd[4:], payload[:n])
			rrs = append(rrs, RR{Type: TypeAAAA, TTL: 60, RData: rd})
			payload = payload[n:]
			offset += uint32(n)
		}
	case ModeSVCB, ModeTXT:
		blob := make([]byte, 4, 4+len(payload))
		binary.BigEndian.PutUint16(blob[0:2], uint16(offset&0x7FFF)<<1|1)
		binary.BigEndian.PutUint16(blob[2:4], uint16(len(payload)))
		blob = append(blob, payload...)
		if mode == ModeSVCB {
			rd := []byte{0, 1, 0, 0xFF, 0x00, 0, 0}
			binary.BigEndian.PutUint16(rd[5:7], uint16(len(blob)))
			rd = append(rd, blob...)
			rrs = append(rrs, RR{Type: TypeHTTPS, TTL: 60, RData: rd})
		} else {
			var rd []byte
			for len(blob) > 0 {
				n := min(255, len(blob))
				rd = append(rd, byte(n))
				rd = append(rd, blob[:n]...)
				blob = blob[n:]
			}
			rrs = append(rrs, RR{Type: TypeTXT, TTL: 60, RData: rd})
		}
	}
	return rrs
}

// DownstreamCapacity: payload bytes one response can carry in mode.
func DownstreamCapacity(mode string, rrsetCap int) int {
	switch mode {
	case ModeAAAA:
		return rrsetCap * 12
	case ModeSVCB:
		return 398
	case ModeTXT:
		return 600
	}
	return rrsetCap * 12
}

// unpackRecords extracts (offset, payload) chunks; returns concatenated payload
// and the offset of its first byte. Records may arrive reordered.
func unpackRecords(rrs []RR) (uint32, []byte, bool) {
	type chunk struct {
		off  uint32
		data []byte
	}
	var chunks []chunk
	for _, rr := range rrs {
		switch rr.Type {
		case TypeAAAA:
			if len(rr.RData) != 16 || rr.RData[0] != 0x20 {
				continue
			}
			off := uint32(binary.BigEndian.Uint16(rr.RData[1:3]) >> 1)
			n := int(rr.RData[3])
			if n > 12 {
				continue
			}
			chunks = append(chunks, chunk{off, append([]byte(nil), rr.RData[4:4+n]...)})
		case TypeHTTPS:
			if len(rr.RData) < 11 {
				continue
			}
			blob := rr.RData[7:]
			if len(blob) < 4 {
				continue
			}
			off := uint32(binary.BigEndian.Uint16(blob[0:2]) >> 1)
			n := int(binary.BigEndian.Uint16(blob[2:4]))
			if 4+n > len(blob) {
				continue
			}
			chunks = append(chunks, chunk{off, append([]byte(nil), blob[4:4+n]...)})
		case TypeTXT:
			var blob []byte
			rd := rr.RData
			for len(rd) > 0 {
				n := int(rd[0])
				rd = rd[1:]
				if n > len(rd) {
					break
				}
				blob = append(blob, rd[:n]...)
				rd = rd[n:]
			}
			if len(blob) < 4 {
				continue
			}
			off := uint32(binary.BigEndian.Uint16(blob[0:2]) >> 1)
			n := int(binary.BigEndian.Uint16(blob[2:4]))
			if 4+n > len(blob) {
				continue
			}
			chunks = append(chunks, chunk{off, append([]byte(nil), blob[4:4+n]...)})
		}
	}
	if len(chunks) == 0 {
		return 0, nil, false
	}
	// sort by offset (small n)
	for i := 1; i < len(chunks); i++ {
		for j := i; j > 0 && chunks[j].off < chunks[j-1].off; j-- {
			chunks[j], chunks[j-1] = chunks[j-1], chunks[j]
		}
	}
	var out []byte
	for _, c := range chunks {
		out = append(out, c.data...)
	}
	return chunks[0].off, out, true
}

// --- compression (stdlib flate) ---
func Compress(data []byte) ([]byte, bool) {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	w.Write(data)
	w.Close()
	if buf.Len() < len(data) {
		return buf.Bytes(), true
	}
	return data, false
}

func Decompress(data []byte) ([]byte, error) {
	r := flate.NewReader(bytes.NewReader(data))
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, 1<<20))
}

// --- statistical noise scoring ---
func LabelEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := map[rune]int{}
	for _, c := range s {
		counts[c]++
	}
	var h float64
	for _, n := range counts {
		p := float64(n) / float64(len([]rune(s)))
		h -= p * math.Log2(p)
	}
	return h
}

// NoiseScore 0..100: how conspicuous traffic looks (entropy, TXT share, RRset size, rate).
func NoiseScore(entropy, txtShare float64, rrsetSize int, qps float64) float64 {
	score := 0.0
	score += math.Max(0, (entropy-3.0)/2.0) * 35
	score += txtShare * 35
	score += math.Min(1, float64(rrsetSize)/40) * 15
	score += math.Min(1, qps/200) * 15
	return math.Min(100, score)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
