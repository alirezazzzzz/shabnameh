package shabnameh

import (
	"errors"
	"strings"
)

// Label encodings for the upstream payload carried in query-name labels.
//
//   - "lowent" (default, v3): base-10 over the most frequent English letters,
//     shaped into <=32-char labels with hyphenated segments and a CDN-like
//     prefix word. A uniform 10-symbol alphabet has naive per-char entropy
//     log2(10)=3.32 bits/char (measured ~3.4-3.5 with prefix/hyphens), inside
//     the 2.5-3.5 range of natural hostnames and below entropy-policing
//     thresholds that killed the old base32 labels (~4.89 bits/char, 60-char
//     labels). For a fixed naive-entropy cap a uniform small alphabet is
//     capacity-optimal: a word dictionary at the same entropy carries
//     ~40% fewer bits/char, so base-10 is the survival/speed sweet spot.
//   - "base32" (legacy v2): kept for backward compatibility; the server
//     auto-detects both (AEAD verification disambiguates).
const (
	LabelLowEnt = "lowent"
	LabelBase32 = "base32"
)

const lowEntAlphabet = "aeionrstlu" // 10 most frequent letters
const lowEntBase = 10
const lowEntLabelMax = 32

var labelPrefixes = []string{
	"cdn", "img", "api", "edge", "node", "data", "cache", "media",
	"static", "assets", "files", "web",
}

// segment lengths (digits) cycle for hyphen shaping inside a label
var segPattern = []int{11, 13, 10, 14, 12, 11, 13}

// encodeBase10 converts bytes to base-11 digits. A sentinel byte 0x01 and a
// length byte are prepended so leading zeros and exact length survive.
func encodeBase10(data []byte) string {
	if len(data) > 255 {
		data = data[:255]
	}
	// value = [0x01][len][data...] as a big-endian integer
	val := make([]byte, 0, len(data)+2)
	val = append(val, 1, byte(len(data)))
	val = append(val, data...)
	// repeated division by 10
	var digits []byte
	for len(val) > 0 {
		rem := 0
		var next []byte
		for _, b := range val {
			cur := rem*256 + int(b)
			q := cur / lowEntBase
			rem = cur % lowEntBase
			if len(next) > 0 || q > 0 {
				next = append(next, byte(q))
			}
		}
		digits = append(digits, lowEntAlphabet[rem])
		val = next
	}
	// digits are little-endian; reverse
	for i, j := 0, len(digits)-1; i < j; i, j = i+1, j-1 {
		digits[i], digits[j] = digits[j], digits[i]
	}
	return string(digits)
}

func decodeBase10(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty")
	}
	// accumulate value = value*10 + digit, big-endian byte slice
	var val []byte
	for i := 0; i < len(s); i++ {
		d := strings.IndexByte(lowEntAlphabet, s[i])
		if d < 0 {
			return nil, errors.New("bad digit")
		}
		carry := d
		for j := len(val) - 1; j >= 0; j-- {
			cur := int(val[j])*lowEntBase + carry
			val[j] = byte(cur & 0xFF)
			carry = cur >> 8
		}
		for carry > 0 {
			val = append([]byte{byte(carry & 0xFF)}, val...)
			carry >>= 8
		}
	}
	if len(val) < 2 || val[0] != 1 {
		return nil, errors.New("bad sentinel")
	}
	n := int(val[1])
	if len(val)-2 < n {
		return nil, errors.New("short payload")
	}
	return append([]byte(nil), val[2:2+n]...), nil
}

// EncodeLabelsMode encodes data into DNS labels under zone using mode.
// counter rotates the CDN-like prefix so consecutive queries differ.
func EncodeLabelsMode(data []byte, zone, mode string, counter uint32) string {
	if mode == LabelBase32 {
		return EncodeLabels(data, zone)
	}
	digits := encodeBase10(data)
	prefix := labelPrefixes[counter%uint32(len(labelPrefixes))]
	// shape digits into hyphenated segments, labels <=32 chars; the first
	// label starts with the prefix word.
	var labels []string
	cur := prefix
	segIdx := 0
	for len(digits) > 0 {
		segLen := segPattern[segIdx%len(segPattern)]
		segIdx++
		if segLen > len(digits) {
			segLen = len(digits)
		}
		seg := digits[:segLen]
		digits = digits[segLen:]
		if len(cur)+1+len(seg) > lowEntLabelMax {
			labels = append(labels, cur)
			cur = seg
		} else {
			cur = cur + "-" + seg
		}
	}
	labels = append(labels, cur)
	return strings.Join(append(labels, zone), ".")
}

// DecodeLabelsMode decodes a query name. mode "" = auto-detect: returns all
// plausible decodings (lowent first, then legacy base32); the caller tries
// each against AEAD, which is the real authenticator.
func DecodeLabelsMode(name, zone, mode string) [][]byte {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	zone = strings.TrimSuffix(strings.ToLower(zone), ".")
	if name == zone || !strings.HasSuffix(name, "."+zone) {
		return nil
	}
	prefixPart := strings.TrimSuffix(name, "."+zone)
	var out [][]byte
	if mode != LabelBase32 {
		labels := strings.Split(prefixPart, ".")
		// strip CDN-like prefix word from first label if present
		if i := strings.IndexByte(labels[0], '-'); i > 0 {
			for _, p := range labelPrefixes {
				if labels[0][:i] == p {
					labels[0] = labels[0][i+1:]
					break
				}
			}
		}
		joined := strings.ReplaceAll(strings.Join(labels, ""), "-", "")
		if b, err := decodeBase10(joined); err == nil {
			out = append(out, b)
		}
	}
	if mode != LabelLowEnt {
		if b, err := DecodeLabels(name, zone); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// MaxUpstreamBytesMode: wire bytes that fit in a name of nameBudget chars.
func MaxUpstreamBytesMode(zone string, nameBudget int, mode string) int {
	if mode == LabelBase32 {
		return MaxUpstreamBytes(zone, nameBudget)
	}
	avail := nameBudget - len(zone) - 1 // chars for payload labels + dots
	if avail <= 0 {
		return 0
	}
	// simulate shaping: prefix (~5 avg) + segments with hyphens, labels<=32
	// digits that fit: iterate digit count until shaped length exceeds avail
	// closed-form approximation is fine (conservative by a few chars):
	// shaped length ≈ digits + digits/7 (hyphens) + labels (dots) + prefix 6
	// labels ≈ shaped/33
	digits := avail * 11 / 12 // first guess
	for digits > 0 {
		shaped := digits + digits/12 + 5
		labels := (shaped + lowEntLabelMax) / (lowEntLabelMax + 1)
		if shaped+labels-1 <= avail {
			break
		}
		digits--
	}
	// digits * log2(10)/8 bytes, minus sentinel+length overhead (~2B)
	return digits*415/1000 - 2
}
