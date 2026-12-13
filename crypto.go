package shabnameh

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync"
)

// AEAD stream crypto: AES-256-GCM (stdlib), counter nonces, anti-replay window.
// Wire: counter(3) || ciphertext+tag. Counter is 24-bit; rotate session before wrap. Key derived per direction+purpose.
type Crypto struct {
	aead cipher.AEAD
}

func deriveKey(secret, purpose string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("shabnameh/v2/" + purpose))
	return mac.Sum(nil)
}

func NewCrypto(secret, purpose string) *Crypto {
	block, _ := aes.NewCipher(deriveKey(secret, purpose))
	aead, _ := cipher.NewGCMWithTagSize(block, 12) // 96-bit tag: saves 4B/query
	return &Crypto{aead}
}

func nonce(counter uint32) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[8:12], counter)
	return n
}

func (c *Crypto) Seal(counter uint32, plaintext []byte) []byte {
	out := []byte{byte(counter >> 16), byte(counter >> 8), byte(counter)}
	return c.aead.Seal(out, nonce(counter), plaintext, out)
}

func (c *Crypto) Open(wire []byte) (uint32, []byte, error) {
	if len(wire) < 3+12 {
		return 0, nil, errors.New("short frame")
	}
	counter := uint32(wire[0])<<16 | uint32(wire[1])<<8 | uint32(wire[2])
	pt, err := c.aead.Open(nil, nonce(counter), wire[3:], wire[:3])
	return counter, pt, err
}

// ReplayWindow accepts each counter once within a sliding window.
type ReplayWindow struct {
	mu   sync.Mutex
	max  int64
	seen map[uint32]bool
}

func NewReplayWindow() *ReplayWindow { return &ReplayWindow{max: -1, seen: map[uint32]bool{}} }

func (w *ReplayWindow) Check(counter uint32) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[counter] {
		return false
	}
	if int64(counter) < w.max-4096 {
		return false
	}
	w.seen[counter] = true
	if int64(counter) > w.max {
		w.max = int64(counter)
		for k := range w.seen {
			if int64(k) < w.max-4096 {
				delete(w.seen, k)
			}
		}
	}
	return true
}
