package secrets

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aladrin/dragon/internal/jobfile"
)

func TestRFC8439Poly1305AndChaCha20Poly1305Vectors(t *testing.T) {
	// RFC 8439 Section 2.5.2 Poly1305 test vector.
	polyKeyHex := "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"
	polyKeyBytes, err := hex.DecodeString(polyKeyHex)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	var polyKey [32]byte
	copy(polyKey[:], polyKeyBytes)
	tag := poly1305Sum([]byte("Cryptographic Forum Research Group"), &polyKey)
	if got, want := hex.EncodeToString(tag[:]), "a8061dc1305136c6c22b8baf0c0127a9"; got != want {
		t.Fatalf("RFC 8439 Poly1305 tag = %s, want %s", got, want)
	}

	// RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 test vector.
	aeadKey, _ := hex.DecodeString("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	aeadNonce, _ := hex.DecodeString("070000004041424344454647")
	aad, _ := hex.DecodeString("50515253c0c1c2c3c4c5c6c7")
	plain := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")

	sealed, err := chacha20Poly1305Seal(aeadKey, aeadNonce, plain, aad)
	if err != nil {
		t.Fatalf("chacha20Poly1305Seal: %v", err)
	}
	const rfcCipherAndTag = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6" +
		"3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36" +
		"92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc" +
		"3ff4def08e4b7a9de576d26586cec64b6116" +
		"1ae10b594f09e26a7e902ecbd0600691"
	if got := hex.EncodeToString(sealed); got != rfcCipherAndTag {
		t.Fatalf("RFC 8439 AEAD mismatch:\ngot:  %s\nwant: %s", got, rfcCipherAndTag)
	}

	opened, err := chacha20Poly1305Open(aeadKey, aeadNonce, sealed, aad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("chacha20Poly1305Open = (%q, %v)", string(opened), err)
	}

	// Tampering with AAD or ciphertext must fail authentication.
	if _, err := chacha20Poly1305Open(aeadKey, aeadNonce, sealed, []byte("wrong-aad")); err == nil {
		t.Fatal("expected tampered AAD to fail AEAD authentication")
	}
	sealed[0] ^= 0x01
	if _, err := chacha20Poly1305Open(aeadKey, aeadNonce, sealed, aad); err == nil {
		t.Fatal("expected tampered ciphertext to fail AEAD authentication")
	}
}

func TestAgeHybridPQDefaultAndClassicalX25519Fallback(t *testing.T) {
	pq1, err := GenerateAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateAgeIdentity(1): %v", err)
	}
	defer pq1.Zero()
	if !pq1.IsPostQuantum() || !strings.HasPrefix(pq1.Recipient(), "age1pq1") {
		t.Fatalf("expected default identity to be post-quantum age1pq1..., got %q", pq1.Recipient())
	}
	if !strings.HasPrefix(pq1.EncodeString(), "AGE-SECRET"+"-KEY-PQ-1") {
		t.Fatalf("unexpected PQ secret key HRP")
	}

	pq2, err := GenerateAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateAgeIdentity(2): %v", err)
	}
	defer pq2.Zero()

	classic, err := GenerateClassicalAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateClassicalAgeIdentity: %v", err)
	}
	defer classic.Zero()
	if classic.IsPostQuantum() || !strings.HasPrefix(classic.Recipient(), "age1") || strings.HasPrefix(classic.Recipient(), "age1pq1") {
		t.Fatalf("unexpected classical recipient %q", classic.Recipient())
	}
	if !strings.HasPrefix(classic.EncodeString(), "AGE-SECRET"+"-KEY-1") {
		t.Fatalf("unexpected classical secret key HRP")
	}

	// Combined keyfile holding both hybrid PQ and legacy classical identities.
	keyFileText := FormatAgeKeyFile(pq2, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)) +
		"\n" + FormatAgeKeyFile(classic, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	parsedIDs, err := ParseAgeIdentities(strings.NewReader(keyFileText))
	if err != nil || len(parsedIDs) != 2 {
		t.Fatalf("ParseAgeIdentities = (%v, %v), want 2 identities", parsedIDs, err)
	}
	defer func() {
		for _, id := range parsedIDs {
			id.Zero()
		}
	}()

	pqPub1, err := ParseAgeRecipient(pq1.Recipient())
	if err != nil || !pqPub1.IsPostQuantum() {
		t.Fatalf("ParseAgeRecipient(pq1) = (%v, %v)", pqPub1, err)
	}
	pqPub2, err := ParseAgeRecipient(pq2.Recipient())
	if err != nil || !pqPub2.IsPostQuantum() {
		t.Fatalf("ParseAgeRecipient(pq2) = (%v, %v)", pqPub2, err)
	}
	classicPub, err := ParseAgeRecipient(classic.Recipient())
	if err != nil || classicPub.IsPostQuantum() {
		t.Fatalf("ParseAgeRecipient(classic) = (%v, %v)", classicPub, err)
	}

	// Mixing post-quantum and classical recipients on the same ciphertext must be rejected.
	if _, err := EncryptAge([]byte("secret"), []*AgeRecipient{pqPub1, classicPub}, false); !errors.Is(err, ErrMixedRecipientQuantumClass) {
		t.Fatalf("expected ErrMixedRecipientQuantumClass, got %v", err)
	}

	// 150 KiB spans 3 STREAM 64 KiB chunks; also test empty 0-byte payload.
	multiChunk := make([]byte, 150*1024+37)
	for i := range multiChunk {
		multiChunk[i] = byte((i*19 + 5) & 0xff)
	}

	for _, tc := range []struct {
		name       string
		recipients []*AgeRecipient
		wantStanza string
		data       []byte
		armor      bool
	}{
		{"PQEmptyBinary", []*AgeRecipient{pqPub1, pqPub2}, "-> mlkem768x25519 ", nil, false},
		{"PQMultiChunkBinary", []*AgeRecipient{pqPub1, pqPub2}, "-> mlkem768x25519 ", multiChunk, false},
		{"PQMultiChunkArmored", []*AgeRecipient{pqPub1, pqPub2}, "-> mlkem768x25519 ", multiChunk, true},
		{"ClassicalFallbackBinary", []*AgeRecipient{classicPub}, "-> X25519 ", multiChunk, false},
		{"ClassicalFallbackArmored", []*AgeRecipient{classicPub}, "-> X25519 ", []byte("legacy-sops-dek-32-bytes-ok!!!!!"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ct, err := EncryptAge(tc.data, tc.recipients, tc.armor)
			if err != nil {
				t.Fatalf("EncryptAge: %v", err)
			}
			if !tc.armor && !bytes.Contains(ct, []byte(tc.wantStanza)) {
				t.Fatalf("binary header missing expected stanza %q", tc.wantStanza)
			}
			got, err := DecryptAge(ct, parsedIDs)
			if err != nil {
				t.Fatalf("DecryptAge: %v", err)
			}
			if !bytes.Equal(got, tc.data) {
				t.Fatalf("decrypted length = %d, want %d", len(got), len(tc.data))
			}

			unmatchedPQ, _ := GenerateAgeIdentity()
			defer unmatchedPQ.Zero()
			unmatchedClassic, _ := GenerateClassicalAgeIdentity()
			defer unmatchedClassic.Zero()
			if _, err := DecryptAge(ct, []*AgeIdentity{unmatchedPQ, unmatchedClassic}); !errors.Is(err, ErrNoMatchingIdentity) {
				t.Fatalf("expected ErrNoMatchingIdentity, got %v", err)
			}
		})
	}
}

func sealTestSOPSLeaf(t *testing.T, dek []byte, path []string, plaintext string) string {
	t.Helper()
	// SOPS v3 uses 32-byte random IVs and colon-suffixed tree path AAD.
	iv := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		t.Fatalf("rand iv: %v", err)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatalf("NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCMWithNonceSize(block, len(iv))
	if err != nil {
		t.Fatalf("NewGCMWithNonceSize: %v", err)
	}
	aad := []byte(strings.Join(path, ":") + ":")
	sealed := gcm.Seal(nil, iv, []byte(plaintext), aad)
	ct := sealed[:len(sealed)-16]
	tag := sealed[len(sealed)-16:]
	return fmt.Sprintf("%sdata:%s,iv:%s,tag:%s,type:str]",
		sopsLeafPrefix,
		base64.StdEncoding.EncodeToString(ct),
		base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(tag),
	)
}

func TestSOPSUnsealerYAMLJSONDotenvAndContainment(t *testing.T) {
	baseDir := t.TempDir()
	secDir := filepath.Join(baseDir, "secrets")
	if err := os.MkdirAll(secDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	pqID, err := GenerateAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateAgeIdentity: %v", err)
	}
	defer pqID.Zero()

	classicID, err := GenerateClassicalAgeIdentity()
	if err != nil {
		t.Fatalf("GenerateClassicalAgeIdentity: %v", err)
	}
	defer classicID.Zero()

	keyPath := filepath.Join(t.TempDir(), "keys.txt")
	keyBody := pqID.EncodeString() + "\n" + classicID.EncodeString() + "\n"
	if err := os.WriteFile(keyPath, []byte(keyBody), 0o600); err != nil {
		t.Fatalf("WriteFile key: %v", err)
	}
	pqRcpt, err := ParseAgeRecipient(pqID.Recipient())
	if err != nil {
		t.Fatalf("ParseAgeRecipient(pq): %v", err)
	}
	classicRcpt, err := ParseAgeRecipient(classicID.Recipient())
	if err != nil {
		t.Fatalf("ParseAgeRecipient(classic): %v", err)
	}

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		t.Fatalf("rand dek: %v", err)
	}
	armoredPQDEK, err := EncryptAge(dek, []*AgeRecipient{pqRcpt}, true)
	if err != nil {
		t.Fatalf("EncryptAge(pq dek): %v", err)
	}
	armoredClassicDEK, err := EncryptAge(dek, []*AgeRecipient{classicRcpt}, true)
	if err != nil {
		t.Fatalf("EncryptAge(classic dek): %v", err)
	}

	encSession := sealTestSOPSLeaf(t, dek, []string{"session_key"}, "sops-yaml-session-secret")
	encDBPass := sealTestSOPSLeaf(t, dek, []string{"db", "password"}, "postgres-rdma-pw-99")

	// 1. Write SOPS v3 YAML file wrapped with default hybrid post-quantum mlkem768x25519.
	var indentedArmor strings.Builder
	for _, line := range strings.Split(strings.TrimRight(string(armoredPQDEK), "\n"), "\n") {
		indentedArmor.WriteString("                " + line + "\n")
	}
	yamlDoc := fmt.Sprintf(
		"session_key: %s\ndb:\n    password: %s\nsops:\n    kms: []\n    age:\n        - recipient: %s\n          enc: |\n%s    version: 3.9.0\n",
		encSession,
		encDBPass,
		pqID.Recipient(),
		indentedArmor.String(),
	)
	if err := os.WriteFile(filepath.Join(secDir, "web.sops.yaml"), []byte(yamlDoc), 0o600); err != nil {
		t.Fatalf("WriteFile yaml: %v", err)
	}

	// 2. Write SOPS v3 JSON file wrapped with classical X25519 fallback recipient.
	jsonObj := map[string]any{
		"api_token": sealTestSOPSLeaf(t, dek, []string{"api_token"}, "json-token-value"),
		"sops": map[string]any{
			"age": []any{
				map[string]any{
					"recipient": classicID.Recipient(),
					"enc":       string(armoredClassicDEK),
				},
			},
		},
	}
	jsonBytes, _ := json.MarshalIndent(jsonObj, "", "  ")
	if err := os.WriteFile(filepath.Join(secDir, "api.sops.json"), jsonBytes, 0o600); err != nil {
		t.Fatalf("WriteFile json: %v", err)
	}

	// 3. Write SOPS v3 dotenv file and standalone PQ .age file.
	envEscapedDEK := strings.ReplaceAll(strings.TrimRight(string(armoredPQDEK), "\n"), "\n", `\n`)
	envDoc := fmt.Sprintf(
		"CLUSTER_COOKIE=%s\nsops_age__list_0__map_recipient=%s\nsops_age__list_0__map_enc=%s\n",
		sealTestSOPSLeaf(t, dek, []string{"CLUSTER_COOKIE"}, "dotenv-cookie-42"),
		pqID.Recipient(),
		envEscapedDEK,
	)
	if err := os.WriteFile(filepath.Join(secDir, "cluster.sops.env"), []byte(envDoc), 0o600); err != nil {
		t.Fatalf("WriteFile env: %v", err)
	}

	rawAgeCT, err := EncryptAge([]byte("raw-tls-key-material"), []*AgeRecipient{pqRcpt}, false)
	if err != nil {
		t.Fatalf("EncryptAge raw: %v", err)
	}
	if err := os.WriteFile(filepath.Join(secDir, "tls.key.age"), rawAgeCT, 0o600); err != nil {
		t.Fatalf("WriteFile age: %v", err)
	}

	unsealer, err := NewUnsealer(Config{
		BaseDir:    baseDir,
		AgeKeyFile: keyPath,
	})
	if err != nil {
		t.Fatalf("NewUnsealer: %v", err)
	}
	defer func() { _ = unsealer.Close() }()

	cases := []struct {
		file string
		key  string
		want string
	}{
		{"secrets/web.sops.yaml", "session_key", "sops-yaml-session-secret"},
		{"secrets/web.sops.yaml", "db.password", "postgres-rdma-pw-99"},
		{"secrets/api.sops.json", "api_token", "json-token-value"},
		{"secrets/cluster.sops.env", "CLUSTER_COOKIE", "dotenv-cookie-42"},
		{"secrets/tls.key.age", "raw", "raw-tls-key-material"},
	}
	for _, tc := range cases {
		got, err := unsealer.ResolveMount(jobfile.SecretMount{
			SourceFile: tc.file,
			Key:        tc.key,
		})
		if err != nil {
			t.Fatalf("ResolveMount(%s:%s): %v", tc.file, tc.key, err)
		}
		if string(got) != tc.want {
			t.Fatalf("ResolveMount(%s:%s) = %q, want %q", tc.file, tc.key, string(got), tc.want)
		}
	}

	// Moving an encrypted value under a different YAML key must fail SOPS path AAD authentication!
	swappedYAML := strings.Replace(yamlDoc, "session_key:", "renamed_key:", 1)
	if _, err := UnsealSOPSBytes([]byte(swappedYAML), ".yaml", "renamed_key", []*AgeIdentity{pqID}); err == nil {
		t.Fatal("expected SOPS path-rename AAD mismatch to fail authentication")
	}

	// Directory traversal outside BaseDir must be rejected.
	if _, err := unsealer.UnsealFileKey("../outside.sops.yaml", "k"); err == nil || !strings.Contains(err.Error(), "escapes base directory") {
		t.Fatalf("expected BaseDir escape rejection, got %v", err)
	}
}
