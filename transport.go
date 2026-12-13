package shabnameh

import (
	"errors"
	"math/rand"
	"net"
	"sync"
	"time"
)

// PacketTransport exchanges one DNS packet with a resolver/server.
type PacketTransport interface {
	RoundTrip(resolver string, packet []byte, timeout time.Duration) ([]byte, error)
}

// UDPTransport is the real network path.
type UDPTransport struct{}

func (UDPTransport) RoundTrip(resolver string, packet []byte, timeout time.Duration) ([]byte, error) {
	conn, err := net.DialTimeout("udp", resolver, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(packet); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// InProcessTransport simulates resolver recursion + national filter:
// only DNS packets reach the server handler; optional loss/duplication/delay.
// Used for tests where outbound UDP is unavailable.
type InProcessTransport struct {
	Handler  func(packet []byte) []byte
	LossRate float64
	Delay    time.Duration
	mu       sync.Mutex
	rng      *rand.Rand
	Queries  int
	TXTAns   int
	Dead     map[string]bool // resolvers that never answer (failover tests)
}

func NewInProcess(handler func([]byte) []byte, loss float64, delay time.Duration) *InProcessTransport {
	return &InProcessTransport{Handler: handler, LossRate: loss, Delay: delay,
		rng: rand.New(rand.NewSource(42)), Dead: map[string]bool{}}
}

func (t *InProcessTransport) RoundTrip(resolver string, packet []byte, timeout time.Duration) ([]byte, error) {
	t.mu.Lock()
	t.Queries++
	dead := t.Dead[resolver]
	lost := t.rng.Float64() < t.LossRate
	t.mu.Unlock()
	if dead {
		time.Sleep(minDur(timeout, 50*time.Millisecond))
		return nil, errors.New("resolver timeout")
	}
	if t.Delay > 0 {
		time.Sleep(t.Delay)
	}
	resp := t.Handler(packet)
	if resp == nil || lost {
		return nil, errors.New("packet lost")
	}
	if m, err := Unmarshal(resp); err == nil {
		for _, rr := range m.Answers {
			if rr.Type == TypeTXT {
				t.mu.Lock()
				t.TXTAns++
				t.mu.Unlock()
			}
		}
	}
	return resp, nil
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
