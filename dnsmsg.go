package shabnameh

import (
	"encoding/binary"
	"errors"
	"strings"
)

const (
	TypeA     = 1
	TypeNS    = 2
	TypeTXT   = 16
	TypeAAAA  = 28
	TypeSVCB  = 64
	TypeHTTPS = 65
	TypeOPT   = 41

	RcodeNoError  = 0
	RcodeRefused  = 5
	RcodeNXDomain = 3
)

type Question struct {
	Name  string
	QType uint16
}

type RR struct {
	Name  string
	Type  uint16
	TTL   uint32
	RData []byte
}

type Message struct {
	ID        uint16
	Response  bool
	Opcode    uint16
	Rcode     uint16
	Questions []Question
	Answers   []RR
	EDNSSize  uint16 // 0 = no OPT
}

func encodeName(buf []byte, name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(buf, 0)
	}
	for _, label := range strings.Split(name, ".") {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	return append(buf, 0)
}

func decodeName(data []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	end := off
	hops := 0
	for {
		if off >= len(data) {
			return "", 0, errors.New("name out of bounds")
		}
		l := int(data[off])
		if l == 0 {
			off++
			if !jumped {
				end = off
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(data) {
				return "", 0, errors.New("bad pointer")
			}
			ptr := (l&0x3F)<<8 | int(data[off+1])
			if !jumped {
				end = off + 2
			}
			jumped = true
			off = ptr
			hops++
			if hops > 20 {
				return "", 0, errors.New("pointer loop")
			}
			continue
		}
		off++
		if off+l > len(data) {
			return "", 0, errors.New("label out of bounds")
		}
		labels = append(labels, string(data[off:off+l]))
		off += l
	}
	return strings.Join(labels, "."), end, nil
}

func (m *Message) Marshal() []byte {
	buf := make([]byte, 12)
	binary.BigEndian.PutUint16(buf[0:2], m.ID)
	var flags uint16
	if m.Response {
		flags |= 0x8000
	}
	flags |= (m.Opcode & 0xF) << 11
	flags |= 0x0100 // RD
	if m.Response {
		flags |= 0x0080 // RA
	}
	flags |= m.Rcode & 0xF
	binary.BigEndian.PutUint16(buf[2:4], flags)
	ar := 0
	if m.EDNSSize > 0 {
		ar = 1
	}
	binary.BigEndian.PutUint16(buf[4:6], uint16(len(m.Questions)))
	binary.BigEndian.PutUint16(buf[6:8], uint16(len(m.Answers)))
	binary.BigEndian.PutUint16(buf[10:12], uint16(ar))
	for _, q := range m.Questions {
		buf = encodeName(buf, q.Name)
		var tmp [4]byte
		binary.BigEndian.PutUint16(tmp[0:2], q.QType)
		binary.BigEndian.PutUint16(tmp[2:4], 1)
		buf = append(buf, tmp[:]...)
	}
	for _, rr := range m.Answers {
		// compression pointer to question name when same
		if len(m.Questions) > 0 && strings.EqualFold(rr.Name, m.Questions[0].Name) {
			buf = append(buf, 0xC0, 0x0C)
		} else {
			buf = encodeName(buf, rr.Name)
		}
		var tmp [10]byte
		binary.BigEndian.PutUint16(tmp[0:2], rr.Type)
		binary.BigEndian.PutUint16(tmp[2:4], 1)
		binary.BigEndian.PutUint32(tmp[4:8], rr.TTL)
		binary.BigEndian.PutUint16(tmp[8:10], uint16(len(rr.RData)))
		buf = append(buf, tmp[:]...)
		buf = append(buf, rr.RData...)
	}
	if m.EDNSSize > 0 {
		buf = append(buf, 0) // root name
		var tmp [10]byte
		binary.BigEndian.PutUint16(tmp[0:2], TypeOPT)
		binary.BigEndian.PutUint16(tmp[2:4], m.EDNSSize)
		buf = append(buf, tmp[:]...)
	}
	return buf
}

func Unmarshal(data []byte) (*Message, error) {
	if len(data) < 12 {
		return nil, errors.New("short message")
	}
	m := &Message{ID: binary.BigEndian.Uint16(data[0:2])}
	flags := binary.BigEndian.Uint16(data[2:4])
	m.Response = flags&0x8000 != 0
	m.Opcode = (flags >> 11) & 0xF
	m.Rcode = flags & 0xF
	qd := int(binary.BigEndian.Uint16(data[4:6]))
	an := int(binary.BigEndian.Uint16(data[6:8]))
	ns := int(binary.BigEndian.Uint16(data[8:10]))
	ar := int(binary.BigEndian.Uint16(data[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		name, n, err := decodeName(data, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+4 > len(data) {
			return nil, errors.New("short question")
		}
		m.Questions = append(m.Questions, Question{name, binary.BigEndian.Uint16(data[off : off+2])})
		off += 4
	}
	readRR := func() (*RR, error) {
		name, n, err := decodeName(data, off)
		if err != nil {
			return nil, err
		}
		off = n
		if off+10 > len(data) {
			return nil, errors.New("short rr")
		}
		rr := &RR{Name: name, Type: binary.BigEndian.Uint16(data[off : off+2]),
			TTL: binary.BigEndian.Uint32(data[off+4 : off+8])}
		rdlen := int(binary.BigEndian.Uint16(data[off+8 : off+10]))
		off += 10
		if off+rdlen > len(data) {
			return nil, errors.New("short rdata")
		}
		rr.RData = append([]byte(nil), data[off:off+rdlen]...)
		off += rdlen
		return rr, nil
	}
	for i := 0; i < an; i++ {
		rr, err := readRR()
		if err != nil {
			return nil, err
		}
		m.Answers = append(m.Answers, *rr)
	}
	for i := 0; i < ns+ar; i++ {
		rr, err := readRR()
		if err != nil {
			break
		}
		if rr.Type == TypeOPT {
			// class field held UDP size; re-read from raw is lost, approximate
			m.EDNSSize = 1232
		}
	}
	return m, nil
}
