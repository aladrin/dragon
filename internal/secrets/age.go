package secrets

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aladrin/dragon/internal/sandbox"
)

const (
	ageHeaderV1      = "age-encryption.org/v1"
	ageX25519Info    = "age-encryption.org/v1/X25519"
	ageStreamChunkSz = 64 << 10
	bech32Charset    = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
)

var (
	ageSecretHRP = "age-secret" + "-key-"
	agePublicHRP = "age"
	ageArmorBeg  = "-----BEGIN AGE " + "ENCRYPTED FILE-----"
	ageArmorEnd  = "-----END AGE " + "ENCRYPTED FILE-----"
	ageB64       = base64.RawStdEncoding.Strict()

	// ErrNoMatchingIdentity indicates none of the loaded X25519 age identities matched the file's recipients.
	ErrNoMatchingIdentity = errors.New("secrets: no matching age X25519 identity for encrypted payload")
)

// AgeIdentity holds an X25519 age private key in memory.
type AgeIdentity struct {
	scalar [32]byte
	priv   *ecdh.PrivateKey
	pub    [32]byte
}

// GenerateAgeIdentity creates a fresh random X25519 age identity.
func GenerateAgeIdentity() (*AgeIdentity, error) {
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return nil, err
	}
	defer sandbox.ZeroBytes(raw[:])
	return newAgeIdentityFromScalar(raw[:])
}

func newAgeIdentityFromScalar(raw []byte) (*AgeIdentity, error) {
	if len(raw) != 32 {
		return nil, fmt.Errorf("secrets: invalid X25519 scalar length %d", len(raw))
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("secrets: invalid X25519 key: %w", err)
	}
	id := &AgeIdentity{priv: priv}
	copy(id.scalar[:], raw)
	copy(id.pub[:], priv.PublicKey().Bytes())
	return id, nil
}

// Zero wipes the raw scalar buffer inside id.
func (id *AgeIdentity) Zero() {
	if id != nil {
		sandbox.ZeroBytes(id.scalar[:])
	}
}

// Recipient formats the public recipient Bech32 string for id.
func (id *AgeIdentity) Recipient() string {
	s, _ := bech32Encode(agePublicHRP, id.pub[:], false)
	return s
}

// EncodeString formats the secret identity Bech32 string for id.
func (id *AgeIdentity) EncodeString() string {
	s, _ := bech32Encode(ageSecretHRP, id.scalar[:], true)
	return s
}

// ParseAgeRecipient decodes an age1... Bech32 X25519 recipient public key.
func ParseAgeRecipient(s string) (*ecdh.PublicKey, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("secrets: invalid age recipient: %w", err)
	}
	if hrp != agePublicHRP || len(data) != 32 {
		return nil, fmt.Errorf("secrets: unexpected recipient hrp %q or length %d", hrp, len(data))
	}
	return ecdh.X25519().NewPublicKey(data)
}

// ParseAgeIdentity decodes a single X25519 secret key line.
func ParseAgeIdentity(s string) (*AgeIdentity, error) {
	hrp, data, err := bech32Decode(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("secrets: invalid age identity: %w", err)
	}
	defer sandbox.ZeroBytes(data)
	if hrp != ageSecretHRP || len(data) != 32 {
		return nil, fmt.Errorf("secrets: unexpected identity hrp %q or length %d", hrp, len(data))
	}
	return newAgeIdentityFromScalar(data)
}

// ParseAgeIdentities parses an age key file stream (ignoring blank lines and `#` comments).
func ParseAgeIdentities(r io.Reader) ([]*AgeIdentity, error) {
	var out []*AgeIdentity
	sc := bufio.NewScanner(r)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, err := ParseAgeIdentity(line)
		if err != nil {
			for _, prev := range out {
				prev.Zero()
			}
			return nil, fmt.Errorf("line %d: %w", lineNo, err)
		}
		out = append(out, id)
	}
	if err := sc.Err(); err != nil {
		for _, prev := range out {
			prev.Zero()
		}
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("secrets: age key file contains zero identities")
	}
	return out, nil
}

// LoadAgeIdentitiesFile loads one or more X25519 identities from path.
func LoadAgeIdentitiesFile(path string) ([]*AgeIdentity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ParseAgeIdentities(f)
}

// EncryptAge encrypts plaintext to one or more X25519 recipients using age-encryption.org/v1.
func EncryptAge(plaintext []byte, recipients []*ecdh.PublicKey, armor bool) ([]byte, error) {
	if len(recipients) == 0 {
		return nil, errors.New("secrets: at least one recipient required")
	}
	var fileKey [16]byte
	if _, err := io.ReadFull(rand.Reader, fileKey[:]); err != nil {
		return nil, err
	}
	defer sandbox.ZeroBytes(fileKey[:])

	var hdr bytes.Buffer
	hdr.WriteString(ageHeaderV1 + "\n")

	var zeroNonce [12]byte
	for _, rcpt := range recipients {
		var ephScalar [32]byte
		if _, err := io.ReadFull(rand.Reader, ephScalar[:]); err != nil {
			return nil, err
		}
		ephPriv, err := ecdh.X25519().NewPrivateKey(ephScalar[:])
		sandbox.ZeroBytes(ephScalar[:])
		if err != nil {
			return nil, err
		}
		shared, err := ephPriv.ECDH(rcpt)
		if err != nil {
			return nil, err
		}
		ephPub := ephPriv.PublicKey().Bytes()
		salt := make([]byte, 64)
		copy(salt[0:32], ephPub)
		copy(salt[32:64], rcpt.Bytes())

		wrapKey := hkdfSHA256(shared, salt, ageX25519Info, 32)
		sandbox.ZeroBytes(shared)
		wrapped, err := chacha20Poly1305Seal(wrapKey, zeroNonce[:], fileKey[:], nil)
		sandbox.ZeroBytes(wrapKey)
		if err != nil {
			return nil, err
		}

		hdr.WriteString("-> X25519 ")
		hdr.WriteString(ageB64.EncodeToString(ephPub))
		hdr.WriteByte('\n')
		hdr.WriteString(ageB64.EncodeToString(wrapped))
		hdr.WriteByte('\n')
	}

	hdr.WriteString("---")
	macKey := hkdfSHA256(fileKey[:], nil, "header", 32)
	mac := hmacSHA256(macKey, hdr.Bytes())
	sandbox.ZeroBytes(macKey)

	hdr.WriteByte(' ')
	hdr.WriteString(ageB64.EncodeToString(mac))
	hdr.WriteByte('\n')

	var streamNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, streamNonce[:]); err != nil {
		return nil, err
	}
	payloadKey := hkdfSHA256(fileKey[:], streamNonce[:], "payload", 32)
	defer sandbox.ZeroBytes(payloadKey)

	var out bytes.Buffer
	out.Write(hdr.Bytes())
	out.Write(streamNonce[:])

	rem := plaintext
	var counter uint64
	for {
		isLast := len(rem) <= ageStreamChunkSz
		chunk := rem
		if !isLast {
			chunk = rem[:ageStreamChunkSz]
			rem = rem[ageStreamChunkSz:]
		}
		var cNonce [12]byte
		binary.BigEndian.PutUint64(cNonce[3:11], counter)
		if isLast {
			cNonce[11] = 0x01
		}
		ct, err := chacha20Poly1305Seal(payloadKey, cNonce[:], chunk, nil)
		if err != nil {
			return nil, err
		}
		out.Write(ct)
		if isLast {
			break
		}
		counter++
	}

	if !armor {
		return out.Bytes(), nil
	}
	return armorAgeBytes(out.Bytes()), nil
}

// DecryptAge decrypts a binary or ASCII-armored age-encryption.org/v1 payload in memory.
func DecryptAge(ciphertext []byte, identities []*AgeIdentity) ([]byte, error) {
	if len(identities) == 0 {
		return nil, errors.New("secrets: no age identities provided")
	}
	raw := ciphertext
	if trimmed := bytes.TrimSpace(ciphertext); bytes.HasPrefix(trimmed, []byte(ageArmorBeg)) {
		var err error
		raw, err = unarmorAgeBytes(trimmed)
		if err != nil {
			return nil, err
		}
	}

	hdrBytes, macB64, payload, err := splitAgeHeader(raw)
	if err != nil {
		return nil, err
	}
	stanzas, err := parseAgeStanzas(hdrBytes)
	if err != nil {
		return nil, err
	}
	gotMAC, err := ageB64.DecodeString(macB64)
	if err != nil || len(gotMAC) != 32 {
		return nil, errors.New("secrets: malformed age header MAC")
	}

	var fileKey []byte
	for _, st := range stanzas {
		if st.typ != "X25519" || len(st.args) != 1 || len(st.body) != 32 {
			continue
		}
		ephBytes, derr := ageB64.DecodeString(st.args[0])
		if derr != nil || len(ephBytes) != 32 {
			return nil, errors.New("secrets: invalid age X25519 ephemeral share")
		}
		ephPub, perr := ecdh.X25519().NewPublicKey(ephBytes)
		if perr != nil {
			return nil, fmt.Errorf("secrets: invalid age X25519 share: %w", perr)
		}
		for _, id := range identities {
			shared, cerr := id.priv.ECDH(ephPub)
			if cerr != nil {
				continue
			}
			salt := make([]byte, 64)
			copy(salt[0:32], ephBytes)
			copy(salt[32:64], id.pub[:])
			wrapKey := hkdfSHA256(shared, salt, ageX25519Info, 32)
			sandbox.ZeroBytes(shared)

			var zeroNonce [12]byte
			fk, oerr := chacha20Poly1305Open(wrapKey, zeroNonce[:], st.body, nil)
			sandbox.ZeroBytes(wrapKey)
			if oerr == nil && len(fk) == 16 {
				fileKey = fk
				break
			}
			sandbox.ZeroBytes(fk)
		}
		if fileKey != nil {
			break
		}
	}
	if fileKey == nil {
		return nil, ErrNoMatchingIdentity
	}
	defer sandbox.ZeroBytes(fileKey)

	macKey := hkdfSHA256(fileKey, nil, "header", 32)
	wantMAC := hmacSHA256(macKey, hdrBytes)
	sandbox.ZeroBytes(macKey)
	if !hmac.Equal(gotMAC, wantMAC) {
		return nil, errors.New("secrets: age header MAC verification failed")
	}

	if len(payload) < 16+polyTagSize {
		return nil, errors.New("secrets: truncated age STREAM payload")
	}
	streamNonce := payload[:16]
	rest := payload[16:]

	payloadKey := hkdfSHA256(fileKey, streamNonce, "payload", 32)
	defer sandbox.ZeroBytes(payloadKey)

	var plain bytes.Buffer
	const maxCTChunk = ageStreamChunkSz + polyTagSize
	var counter uint64
	for {
		isLast := len(rest) <= maxCTChunk
		ctChunk := rest
		if !isLast {
			ctChunk = rest[:maxCTChunk]
			rest = rest[maxCTChunk:]
		}
		if isLast && counter > 0 && len(ctChunk) == polyTagSize {
			return nil, errors.New("secrets: invalid empty trailing age STREAM chunk")
		}
		var cNonce [12]byte
		binary.BigEndian.PutUint64(cNonce[3:11], counter)
		if isLast {
			cNonce[11] = 0x01
		}
		pt, oerr := chacha20Poly1305Open(payloadKey, cNonce[:], ctChunk, nil)
		if oerr != nil {
			sandbox.ZeroBytes(plain.Bytes())
			return nil, fmt.Errorf("secrets: age STREAM chunk %d authentication failed", counter)
		}
		plain.Write(pt)
		sandbox.ZeroBytes(pt)
		if isLast {
			break
		}
		counter++
	}

	out := make([]byte, plain.Len())
	copy(out, plain.Bytes())
	sandbox.ZeroBytes(plain.Bytes())
	return out, nil
}

type ageStanza struct {
	typ  string
	args []string
	body []byte
}

func splitAgeHeader(raw []byte) (hdrThroughDashes []byte, macB64 string, payload []byte, err error) {
	if !bytes.HasPrefix(raw, []byte(ageHeaderV1+"\n")) {
		return nil, "", nil, errors.New("secrets: missing age-encryption.org/v1 header")
	}
	pos := 0
	for pos < len(raw) {
		nl := bytes.IndexByte(raw[pos:], '\n')
		if nl < 0 {
			return nil, "", nil, errors.New("secrets: unterminated age header")
		}
		line := raw[pos : pos+nl]
		if bytes.HasPrefix(line, []byte("--- ")) {
			hdr := raw[:pos+3]
			mac := string(line[4:])
			return hdr, mac, raw[pos+nl+1:], nil
		}
		pos += nl + 1
	}
	return nil, "", nil, errors.New("secrets: missing age header MAC line")
}

func parseAgeStanzas(hdrThroughDashes []byte) ([]ageStanza, error) {
	lines := strings.Split(string(hdrThroughDashes), "\n")
	if len(lines) < 3 || lines[0] != ageHeaderV1 || lines[len(lines)-1] != "---" {
		return nil, errors.New("secrets: malformed age header framing")
	}
	var out []ageStanza
	i := 1
	end := len(lines) - 1
	for i < end {
		hline := lines[i]
		i++
		if !strings.HasPrefix(hline, "-> ") {
			return nil, fmt.Errorf("secrets: expected age stanza '-> ', got %q", hline)
		}
		parts := strings.Split(hline[3:], " ")
		if len(parts) == 0 || parts[0] == "" {
			return nil, errors.New("secrets: empty age stanza type")
		}
		var b64Buf strings.Builder
		closed := false
		for i < end {
			bline := lines[i]
			i++
			if len(bline) > 64 {
				return nil, errors.New("secrets: age stanza body line exceeds 64 columns")
			}
			b64Buf.WriteString(bline)
			if len(bline) < 64 {
				closed = true
				break
			}
		}
		if !closed {
			return nil, errors.New("secrets: unterminated age stanza body")
		}
		body, err := ageB64.DecodeString(b64Buf.String())
		if err != nil {
			return nil, fmt.Errorf("secrets: invalid age stanza base64: %w", err)
		}
		out = append(out, ageStanza{
			typ:  parts[0],
			args: parts[1:],
			body: body,
		})
	}
	if len(out) == 0 {
		return nil, errors.New("secrets: age header contains zero recipient stanzas")
	}
	return out, nil
}

func armorAgeBytes(raw []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b bytes.Buffer
	b.WriteString(ageArmorBeg + "\n")
	for len(enc) > 64 {
		b.WriteString(enc[:64])
		b.WriteByte('\n')
		enc = enc[64:]
	}
	if len(enc) > 0 {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	b.WriteString(ageArmorEnd + "\n")
	return b.Bytes()
}

func unarmorAgeBytes(armored []byte) ([]byte, error) {
	text := strings.ReplaceAll(string(armored), "\r\n", "\n")
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) < 3 || lines[0] != ageArmorBeg || lines[len(lines)-1] != ageArmorEnd {
		return nil, errors.New("secrets: invalid age ASCII armor framing")
	}
	var b64 strings.Builder
	for _, l := range lines[1 : len(lines)-1] {
		if len(l) > 64 {
			return nil, errors.New("secrets: armored age line exceeds 64 columns")
		}
		b64.WriteString(l)
	}
	return base64.StdEncoding.Strict().DecodeString(b64.String())
}

func hkdfSHA256(ikm, salt []byte, info string, outLen int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	prk := hmacSHA256(salt, ikm)
	defer sandbox.ZeroBytes(prk)

	out := make([]byte, 0, outLen)
	var prev []byte
	var ctr byte = 1
	for len(out) < outLen {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write([]byte(info))
		mac.Write([]byte{ctr})
		prev = mac.Sum(prev[:0])
		out = append(out, prev...)
		ctr++
	}
	sandbox.ZeroBytes(prev)
	return out[:outLen]
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 != 0 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Encode(hrp string, data8 []byte, upper bool) (string, error) {
	hrpLower := strings.ToLower(hrp)
	data5, err := convertBits(data8, 8, 5, true)
	if err != nil {
		return "", err
	}
	defer sandbox.ZeroBytes(data5)

	values := append(bech32HRPExpand(hrpLower), data5...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(values) ^ 1

	var b strings.Builder
	b.WriteString(hrpLower)
	b.WriteByte('1')
	for _, v := range data5 {
		b.WriteByte(bech32Charset[v])
	}
	for i := 0; i < 6; i++ {
		b.WriteByte(bech32Charset[(mod>>uint(5*(5-i)))&31])
	}
	res := b.String()
	if upper {
		return strings.ToUpper(res), nil
	}
	return res, nil
}

func bech32Decode(s string) (string, []byte, error) {
	if s == "" {
		return "", nil, errors.New("empty bech32 string")
	}
	hasLower, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, errors.New("bech32 character out of range")
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, errors.New("mixed-case bech32 string")
	}
	lower := strings.ToLower(s)
	pos := strings.LastIndexByte(lower, '1')
	if pos < 1 || pos+7 > len(lower) {
		return "", nil, errors.New("invalid bech32 separator position")
	}
	hrp := lower[:pos]
	part := lower[pos+1:]
	data5 := make([]byte, len(part))
	defer sandbox.ZeroBytes(data5)
	for i := 0; i < len(part); i++ {
		idx := strings.IndexByte(bech32Charset, part[i])
		if idx < 0 {
			return "", nil, fmt.Errorf("invalid bech32 character %q", part[i])
		}
		data5[i] = byte(idx)
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), data5...)) != 1 {
		return "", nil, errors.New("bech32 checksum mismatch")
	}
	data8, err := convertBits(data5[:len(data5)-6], 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, data8, nil
}

func convertBits(in []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	var acc uint32
	var bitsCount uint
	maxv := uint32((1 << toBits) - 1)
	var out []byte
	for _, value := range in {
		if uint32(value)>>fromBits != 0 {
			return nil, errors.New("bit group out of range")
		}
		acc = (acc << fromBits) | uint32(value)
		bitsCount += fromBits
		for bitsCount >= toBits {
			bitsCount -= toBits
			out = append(out, byte((acc>>bitsCount)&maxv))
		}
	}
	if pad {
		if bitsCount > 0 {
			out = append(out, byte((acc<<(toBits-bitsCount))&maxv))
		}
	} else if bitsCount >= fromBits || ((acc<<(toBits-bitsCount))&maxv) != 0 {
		return nil, errors.New("non-zero bech32 padding bits")
	}
	return out, nil
}
