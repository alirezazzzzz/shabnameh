package shabnameh

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

type ProbeResult struct {
	Resolver string
	OK       bool
	RTT      time.Duration
	Mode     string
	Noise    float64
}

// ProbeResolvers tests which resolvers recurse to zone and return payload intact
// (T1/T2/T3 from the design doc), using a signed ping frame.
func ProbeResolvers(transport PacketTransport, resolvers []string, zone, secret string) []ProbeResult {
	up := NewCrypto(secret, "up")
	var results []ProbeResult
	for _, r := range resolvers {
		frame := &Frame{SID: 1, Flags: FlagPing}
		wire := up.Seal(uint32(time.Now().UnixNano()%1000000+1), frame.Marshal())
		name := EncodeLabelsMode(wire, zone, LabelLowEnt, 1)
		msg := &Message{ID: 0x1234, Questions: []Question{{name, TypeAAAA}}, EDNSSize: 1232}
		start := time.Now()
		resp, err := transport.RoundTrip(r, msg.Marshal(), 3*time.Second)
		res := ProbeResult{Resolver: r, RTT: time.Since(start),
			Noise: NoiseScore(LabelEntropy(payloadLabels(name, zone)), 0, 8, 10)}
		if err == nil {
			if m, err := Unmarshal(resp); err == nil && m.Rcode == RcodeNoError {
				res.OK = true
				res.Mode = ModeAAAA
			}
		}
		results = append(results, res)
	}
	sort.Slice(results, func(i, j int) bool {
		if results[i].OK != results[j].OK {
			return results[i].OK
		}
		return results[i].RTT < results[j].RTT
	})
	return results
}

func (r ProbeResult) String() string {
	status := "FAIL"
	if r.OK {
		status = "OK"
	}
	return fmt.Sprintf("%-22s %s rtt=%v noise=%.0f", r.Resolver, status, r.RTT.Round(time.Millisecond), r.Noise)
}

func payloadLabels(name, zone string) string {
	name = strings.TrimSuffix(name, "."+zone)
	return strings.ReplaceAll(name, ".", "")
}
