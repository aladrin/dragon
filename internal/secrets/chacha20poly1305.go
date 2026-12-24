// Package secrets implements dragon's keeper-only factotum secret unsealer,
// defaulting to hybrid post-quantum age-encryption.org/v1 (ML-KEM-768 + X25519,
// age1pq1...) with transparent fallback to classical X25519 (age1...) across
// standalone .age and SOPS v3 AES256_GCM encrypted YAML, JSON, and dotenv files
// completely in memory with zero CGO or external module dependencies.
package secrets

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/bits"

	"github.com/aladrin/dragon/internal/sandbox"
)

const (
	chachaKeySize   = 32
	chachaNonceSize = 12
	polyTagSize     = 16
)

var errAEADOpen = errors.New("secrets: chacha20-poly1305 authentication failed")

func chacha20QuarterRound(a, b, c, d *uint32) {
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 16)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 12)
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 8)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 7)
}

func chacha20Block(key *[32]byte, counter uint32, nonce *[12]byte, out *[64]byte) {
	var s [16]uint32
	s[0] = 0x61707865
	s[1] = 0x3320646e
	s[2] = 0x79622d32
	s[3] = 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i : 4*i+4])
	}
	s[12] = counter
	s[13] = binary.LittleEndian.Uint32(nonce[0:4])
	s[14] = binary.LittleEndian.Uint32(nonce[4:8])
	s[15] = binary.LittleEndian.Uint32(nonce[8:12])

	w := s
	for i := 0; i < 10; i++ {
		chacha20QuarterRound(&w[0], &w[4], &w[8], &w[12])
		chacha20QuarterRound(&w[1], &w[5], &w[9], &w[13])
		chacha20QuarterRound(&w[2], &w[6], &w[10], &w[14])
		chacha20QuarterRound(&w[3], &w[7], &w[11], &w[15])

		chacha20QuarterRound(&w[0], &w[5], &w[10], &w[15])
		chacha20QuarterRound(&w[1], &w[6], &w[11], &w[12])
		chacha20QuarterRound(&w[2], &w[7], &w[8], &w[13])
		chacha20QuarterRound(&w[3], &w[4], &w[9], &w[14])
	}
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(out[4*i:4*i+4], w[i]+s[i])
	}
}

func chacha20XOR(dst, src []byte, key *[32]byte, initialCounter uint32, nonce *[12]byte) {
	var block [64]byte
	defer sandbox.ZeroBytes(block[:])

	counter := initialCounter
	for off := 0; off < len(src); off += 64 {
		chacha20Block(key, counter, nonce, &block)
		counter++
		n := len(src) - off
		if n > 64 {
			n = 64
		}
		for i := 0; i < n; i++ {
			dst[off+i] = src[off+i] ^ block[i]
		}
	}
}

type poly1305State struct {
	r0, r1     uint64
	s0, s1     uint64
	h0, h1, h2 uint64
}

func newPoly1305(key *[32]byte) poly1305State {
	var r [16]byte
	copy(r[:], key[0:16])
	r[3] &= 15
	r[7] &= 15
	r[11] &= 15
	r[15] &= 15
	r[4] &= 252
	r[8] &= 252
	r[12] &= 252

	return poly1305State{
		r0: binary.LittleEndian.Uint64(r[0:8]),
		r1: binary.LittleEndian.Uint64(r[8:16]),
		s0: binary.LittleEndian.Uint64(key[16:24]),
		s1: binary.LittleEndian.Uint64(key[24:32]),
	}
}

func (p *poly1305State) blocks(msg []byte) {
	for len(msg) > 0 {
		var m0, m1, hibit uint64
		if len(msg) >= 16 {
			m0 = binary.LittleEndian.Uint64(msg[0:8])
			m1 = binary.LittleEndian.Uint64(msg[8:16])
			hibit = 1
			msg = msg[16:]
		} else {
			var buf [16]byte
			copy(buf[:], msg)
			buf[len(msg)] = 1
			m0 = binary.LittleEndian.Uint64(buf[0:8])
			m1 = binary.LittleEndian.Uint64(buf[8:16])
			hibit = 0
			msg = nil
		}

		var c uint64
		p.h0, c = bits.Add64(p.h0, m0, 0)
		p.h1, c = bits.Add64(p.h1, m1, c)
		p.h2 += hibit + c

		t0Hi, t0Lo := bits.Mul64(p.h0, p.r0)
		t1aHi, t1aLo := bits.Mul64(p.h0, p.r1)
		t1bHi, t1bLo := bits.Mul64(p.h1, p.r0)
		t2aHi, t2aLo := bits.Mul64(p.h1, p.r1)
		_, t2bLo := bits.Mul64(p.h2, p.r0)
		_, t3Lo := bits.Mul64(p.h2, p.r1)

		p0 := t0Lo
		p1, c1 := bits.Add64(t0Hi, t1aLo, 0)
		p1, c2 := bits.Add64(p1, t1bLo, 0)
		carry1 := c1 + c2

		p2, c1 := bits.Add64(t1aHi, t1bHi, 0)
		p2, c2 = bits.Add64(p2, t2aLo, 0)
		p2, c3 := bits.Add64(p2, t2bLo, 0)
		p2, c4 := bits.Add64(p2, carry1, 0)
		carry2 := c1 + c2 + c3 + c4

		p3 := t2aHi + t3Lo + carry2

		low2 := p2 & 3
		u0 := (p2 >> 2) | (p3 << 62)
		u1 := p3 >> 2

		m5Hi, m5Lo := bits.Mul64(u0, 5)
		u15 := u1*5 + m5Hi

		p.h0, c = bits.Add64(p0, m5Lo, 0)
		p.h1, c = bits.Add64(p1, u15, c)
		p.h2 = low2 + c
	}
}

func (p *poly1305State) sum() [16]byte {
	var c uint64
	wrap := (p.h2 >> 2) * 5
	p.h2 &= 3
	p.h0, c = bits.Add64(p.h0, wrap, 0)
	p.h1, c = bits.Add64(p.h1, 0, c)
	p.h2 += c

	g0, c := bits.Add64(p.h0, 5, 0)
	g1, c := bits.Add64(p.h1, 0, c)
	g2 := p.h2 + c

	mask := -uint64(g2 >> 2)
	h0 := (p.h0 & ^mask) | (g0 & mask)
	h1 := (p.h1 & ^mask) | (g1 & mask)

	h0, c = bits.Add64(h0, p.s0, 0)
	h1, _ = bits.Add64(h1, p.s1, c)

	var tag [16]byte
	binary.LittleEndian.PutUint64(tag[0:8], h0)
	binary.LittleEndian.PutUint64(tag[8:16], h1)
	return tag
}

func poly1305Sum(msg []byte, key *[32]byte) [16]byte {
	st := newPoly1305(key)
	st.blocks(msg)
	return st.sum()
}

func aeadPoly1305Tag(otk *[32]byte, aad, ciphertext []byte) [16]byte {
	var pad [16]byte
	st := newPoly1305(otk)

	if len(aad) > 0 {
		if rem := len(aad) % 16; rem == 0 {
			st.blocks(aad)
		} else {
			full := len(aad) - rem
			if full > 0 {
				st.blocks(aad[:full])
			}
			var tail [16]byte
			copy(tail[:], aad[full:])
			st.blocks(tail[:])
		}
	}
	if len(ciphertext) > 0 {
		if rem := len(ciphertext) % 16; rem == 0 {
			st.blocks(ciphertext)
		} else {
			full := len(ciphertext) - rem
			if full > 0 {
				st.blocks(ciphertext[:full])
			}
			var tail [16]byte
			copy(tail[:], ciphertext[full:])
			st.blocks(tail[:])
		}
	}
	_ = pad
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[0:8], uint64(len(aad)))
	binary.LittleEndian.PutUint64(lens[8:16], uint64(len(ciphertext)))
	st.blocks(lens[:])
	return st.sum()
}

func chacha20Poly1305Seal(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(key) != chachaKeySize || len(nonce) != chachaNonceSize {
		return nil, errors.New("secrets: invalid chacha20-poly1305 key or nonce length")
	}
	var k [32]byte
	var n [12]byte
	copy(k[:], key)
	copy(n[:], nonce)
	defer sandbox.ZeroBytes(k[:])

	var blk0 [64]byte
	var otk [32]byte
	chacha20Block(&k, 0, &n, &blk0)
	copy(otk[:], blk0[:32])
	sandbox.ZeroBytes(blk0[:])
	defer sandbox.ZeroBytes(otk[:])

	out := make([]byte, len(plaintext)+polyTagSize)
	chacha20XOR(out[:len(plaintext)], plaintext, &k, 1, &n)
	tag := aeadPoly1305Tag(&otk, aad, out[:len(plaintext)])
	copy(out[len(plaintext):], tag[:])
	return out, nil
}

func chacha20Poly1305Open(key, nonce, ciphertextWithTag, aad []byte) ([]byte, error) {
	if len(key) != chachaKeySize || len(nonce) != chachaNonceSize {
		return nil, errors.New("secrets: invalid chacha20-poly1305 key or nonce length")
	}
	if len(ciphertextWithTag) < polyTagSize {
		return nil, errAEADOpen
	}
	var k [32]byte
	var n [12]byte
	copy(k[:], key)
	copy(n[:], nonce)
	defer sandbox.ZeroBytes(k[:])

	var blk0 [64]byte
	var otk [32]byte
	chacha20Block(&k, 0, &n, &blk0)
	copy(otk[:], blk0[:32])
	sandbox.ZeroBytes(blk0[:])
	defer sandbox.ZeroBytes(otk[:])

	ctLen := len(ciphertextWithTag) - polyTagSize
	ct := ciphertextWithTag[:ctLen]
	gotTag := ciphertextWithTag[ctLen:]
	wantTag := aeadPoly1305Tag(&otk, aad, ct)
	if subtle.ConstantTimeCompare(gotTag, wantTag[:]) != 1 {
		return nil, errAEADOpen
	}

	plain := make([]byte, ctLen)
	chacha20XOR(plain, ct, &k, 1, &n)
	return plain, nil
}
