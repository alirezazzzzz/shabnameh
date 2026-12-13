package shabnameh

import (
	"sync"
	"time"
)

// pacer: adaptive token-bucket rate budget for client queries.
// Rate adapts to observed success ratio (AIMD-like, evaluated every 100ms):
// clean network -> ramp up fast; heavy drops (rate-limit/filter) -> collapse
// rate so the client stops hammering (~390 qps before) and stops wasting
// the resolver's rate budget on dropped queries. Random loss up to ~30%
// only mildly reduces rate, since throttling cannot fix random loss.
type pacer struct {
	mu        sync.Mutex
	rate      float64 // queries/sec, aggregate
	maxRate   float64
	tokens    float64
	last      time.Time
	winStart  time.Time
	winSent   int
	winOK     int
	lastOK    time.Time
	consecBad int
}

func newPacer(maxRate float64) *pacer {
	if maxRate <= 0 {
		maxRate = 2000
	}
	now := time.Now()
	return &pacer{rate: 400, maxRate: maxRate, tokens: 8, last: now, winStart: now, lastOK: now}
}

// wait blocks until a token is available or done closes. Returns false if done.
func (p *pacer) wait(done <-chan struct{}) bool {
	for {
		p.mu.Lock()
		now := time.Now()
		p.tokens += now.Sub(p.last).Seconds() * p.rate
		burst := p.rate * 0.05
		if burst < 8 {
			burst = 8
		}
		if p.tokens > burst {
			p.tokens = burst
		}
		p.last = now
		if p.tokens >= 1 {
			p.tokens--
			p.mu.Unlock()
			return true
		}
		deficit := (1 - p.tokens) / p.rate
		p.mu.Unlock()
		wait := time.Duration(deficit * float64(time.Second))
		if wait < time.Millisecond {
			wait = time.Millisecond
		}
		if wait > 100*time.Millisecond {
			wait = 100 * time.Millisecond
		}
		select {
		case <-done:
			return false
		case <-time.After(wait):
		}
	}
}

func (p *pacer) record(ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.winSent++
	if ok {
		p.winOK++
		p.lastOK = time.Now()
		p.consecBad = 0
		if p.rate < 64 {
			p.rate++ // slow-start: fast recovery from collapsed rate
		}
	} else {
		p.consecBad++
	}
	now := time.Now()
	elapsed := now.Sub(p.winStart)
	if elapsed < 100*time.Millisecond || (p.winSent < 6 && elapsed < 300*time.Millisecond) {
		// long silence with few samples: still collapse
		if now.Sub(p.lastOK) > 2*time.Second && p.rate > 4 {
			p.rate = 4
		}
		return
	}
	r := float64(p.winOK) / float64(p.winSent)
	switch {
	case r > 0.95:
		p.rate *= 2.0
	case r > 0.85:
		p.rate *= 1.1
	case r > 0.65:
		p.rate *= 0.98
	case r > 0.45:
		p.rate *= 0.85
	case r > 0.25:
		p.rate *= 0.6
	default:
		p.rate *= 0.25
	}
	if p.rate > p.maxRate {
		p.rate = p.maxRate
	}
	if p.rate < 8 {
		p.rate = 8
	}
	p.winStart = now
	p.winSent = 0
	p.winOK = 0
}

func (p *pacer) Rate() float64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rate
}
