package enrollinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func keyPair(seed byte) (string, string) {
	pub := strings.Repeat(hex.EncodeToString([]byte{seed}), 32)
	raw, _ := hex.DecodeString(pub)
	sum := sha256.Sum256(raw)
	return "ed25519:" + hex.EncodeToString(sum[:])[:32], pub
}

func full() string {
	id, pub := keyPair(7)
	return `{"controller_url":"https://enroll.example.test:9444","controller_ca_sha256":"` + strings.Repeat("a", 64) + `",
"gateway_address":"gw.example.test:8443","gateway_server_name":"gw.example.test","gateway_ca_sha256":"` + strings.Repeat("b", 64) + `",
"trust_keys":[{"key_id":"` + id + `","public_key":"` + pub + `"}],"release_key_id":"rel-ed25519:` + strings.Repeat("c", 32) + `",
"verifier_sha256":"` + strings.Repeat("d", 64) + `","min_version":"0.2.0"}`
}

func TestFullDocumentHasNothingMissing(t *testing.T) {
	i, err := Parse(strings.NewReader(full()))
	if err != nil {
		t.Fatal(err)
	}
	if m := i.Missing(); len(m) != 0 {
		t.Fatalf("missing %v", m)
	}
}

func TestEmptyDocumentSaysEverythingIsMissingAndInventsNothing(t *testing.T) {
	i, err := Parse(strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(i.Missing(), ","); got != "controller_url,gateway_address,gateway_server_name,trust_keys,min_version" {
		t.Fatalf("missing %q", got)
	}
	if i.ReleaseKeyID != "" || i.VerifierSHA != "" {
		t.Fatal("a release key or verifier pin appeared from nowhere")
	}
}

func TestRefusals(t *testing.T) {
	id, pub := keyPair(7)
	_, pub2 := keyPair(9)
	for name, doc := range map[string]string{
		"unknown member":      `{"password":"x"}`,
		"trailing":            `{} {}`,
		"not json":            `nope`,
		"http":                `{"controller_url":"http://enroll.example.test"}`,
		"shell in controller": `{"controller_url":"https://a.example.test;rm"}`,
		"quote in server":     `{"gateway_server_name":"a'b"}`,
		"space in address":    `{"gateway_address":"a b:1"}`,
		"port zero":           `{"gateway_address":"gw.example.test:0"}`,
		"port range":          `{"gateway_address":"gw.example.test:70000"}`,
		"url port range":      `{"controller_url":"https://enroll.example.test:70000"}`,
		"ipv6 port range":     `{"controller_url":"https://[2001:db8::1]:99999"}`,
		"ipv6 port zero":      `{"controller_url":"https://[::1]:0"}`,
		"short ca digest":     `{"controller_ca_sha256":"abcd"}`,
		"upper ca digest":     `{"gateway_ca_sha256":"` + strings.Repeat("A", 64) + `"}`,
		"release key shape":   `{"release_key_id":"rel-ed25519:xyz"}`,
		"version shape":       `{"min_version":"v1"}`,
		"key mismatch":        `{"trust_keys":[{"key_id":"` + id + `","public_key":"` + pub2 + `"}]}`,
		"key repeated":        `{"trust_keys":[{"key_id":"` + id + `","public_key":"` + pub + `"},{"key_id":"` + id + `","public_key":"` + pub + `"}]}`,
		"key bad hex":         `{"trust_keys":[{"key_id":"` + id + `","public_key":"zz"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(strings.NewReader(doc)); err == nil {
				t.Fatalf("accepted %s", doc)
			}
		})
	}
}

func TestBracketedIPv6ControllerPort(t *testing.T) {
	for _, u := range []string{"https://[2001:db8::1]", "https://[2001:db8::1]:8443", "https://[::1]:65535"} {
		if _, err := Parse(strings.NewReader(`{"controller_url":"` + u + `"}`)); err != nil {
			t.Fatalf("refused %s: %v", u, err)
		}
	}
}

func TestErrorsNeverEchoTheValue(t *testing.T) {
	_, err := Parse(strings.NewReader(`{"controller_url":"https://SECRET-VALUE;x"}`))
	if err == nil || strings.Contains(err.Error(), "SECRET-VALUE") {
		t.Fatalf("error %v", err)
	}
}

func TestTooLarge(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{"min_version":"` + strings.Repeat("1", MaxFileBytes) + `"}`)); err == nil {
		t.Fatal("accepted a huge file")
	}
}

func TestLoadRefusesLinksAndDirectories(t *testing.T) {
	d := t.TempDir()
	real := filepath.Join(d, "info.json")
	if err := os.WriteFile(real, []byte(full()), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(real); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(link); err == nil {
		t.Fatal("followed a symbolic link")
	}
	if _, err := Load(d); err == nil {
		t.Fatal("read a directory")
	}
	if _, err := Load(filepath.Join(d, "missing.json")); err == nil {
		t.Fatal("a missing file is a configuration error when it was asked for")
	}
}
