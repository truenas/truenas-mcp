package tools

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/truenas/truenas-mcp/truenas"
)

func generateTestCertPEM(t *testing.T) (pemStr string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "nas.example.test"},
		DNSNames:     []string{"nas.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("192.0.2.10")},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return string(block), der
}

func TestGetUICertificateFromPEMAndStripsPrivateKey(t *testing.T) {
	pemStr, der := generateTestCertPEM(t)
	wantFP := truenas.Fingerprint(der)

	client, _ := newFakeClientWith(t, map[string]interface{}{
		"system.general.config": map[string]interface{}{
			"ui_httpsport": 443.0,
			"ui_certificate": map[string]interface{}{
				"id":          1.0,
				"name":        "truenas_default",
				"certificate": pemStr,
				"privatekey":  "-----BEGIN PRIVATE KEY-----\nSECRET-MUST-NOT-LEAK\n-----END PRIVATE KEY-----",
				"expired":     false,
			},
		},
	}, nil)
	r := NewRegistry(client, nil)
	r.readOnly = true

	out, err := r.CallTool(t.Context(), "get_ui_certificate", map[string]interface{}{})
	if err != nil {
		t.Fatalf("get_ui_certificate failed: %v", err)
	}
	if strings.Contains(out, "SECRET-MUST-NOT-LEAK") || strings.Contains(out, "privatekey") || strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Fatalf("output leaked private key or raw PEM:\n%s", out)
	}

	var got map[string]interface{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["fingerprint"] != wantFP {
		t.Errorf("fingerprint = %v, want %s", got["fingerprint"], wantFP)
	}
	if got["name"] != "truenas_default" {
		t.Errorf("name = %v", got["name"])
	}
	if got["common"] != "nas.example.test" {
		t.Errorf("common = %v", got["common"])
	}
	if got["https_port"] != 443.0 {
		t.Errorf("https_port = %v", got["https_port"])
	}
	if got["expired"] != false {
		t.Errorf("expired = %v", got["expired"])
	}
}

func TestGetUICertificateFallbackToCertificateQuery(t *testing.T) {
	rawHex := strings.Repeat("ab", 32)
	wantFP, err := truenas.ParsePin(rawHex)
	if err != nil {
		t.Fatalf("ParsePin: %v", err)
	}

	client, fake := newFakeClientWith(t, map[string]interface{}{
		"system.general.config": map[string]interface{}{
			"ui_httpsport":   8443.0,
			"ui_certificate": 7.0,
		},
		"certificate.query": []interface{}{
			map[string]interface{}{
				"id":          7.0,
				"name":        "custom-ui",
				"common":      "nas.example.test",
				"san":         []interface{}{"DNS:nas.example.test", "IP:192.0.2.20"},
				"issuer":      "self-signed",
				"from":        "Thu Jan  1 00:00:00 2026",
				"until":       "Sat Jan  1 00:00:00 2028",
				"expired":     false,
				"fingerprint": rawHex,
			},
		},
	}, nil)
	r := NewRegistry(client, nil)

	out, err := r.CallTool(t.Context(), "get_ui_certificate", nil)
	if err != nil {
		t.Fatalf("get_ui_certificate fallback failed: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["fingerprint"] != wantFP {
		t.Errorf("fingerprint = %v, want %s", got["fingerprint"], wantFP)
	}
	if got["id"] != 7.0 || got["name"] != "custom-ui" {
		t.Errorf("got = %v", got)
	}
	// Ensure certificate.query never asked for privatekey.
	for _, c := range fake.calls {
		if c.Method == "certificate.query" && strings.Contains(string(c.Params), "privatekey") {
			t.Errorf("certificate.query requested privatekey: %s", string(c.Params))
		}
	}
}

func TestGetUICertificateErrors(t *testing.T) {
	t.Run("missing ui_certificate", func(t *testing.T) {
		client, _ := newFakeClientWith(t, map[string]interface{}{
			"system.general.config": map[string]interface{}{"ui_certificate": nil},
		}, nil)
		r := NewRegistry(client, nil)
		if _, err := r.CallTool(t.Context(), "get_ui_certificate", nil); err == nil || !strings.Contains(err.Error(), "no UI TLS certificate") {
			t.Errorf("err = %v, want missing certificate error", err)
		}
	})
	t.Run("invalid fingerprint without PEM", func(t *testing.T) {
		client, _ := newFakeClientWith(t, map[string]interface{}{
			"system.general.config": map[string]interface{}{
				"ui_certificate": map[string]interface{}{
					"id":          1.0,
					"name":        "broken",
					"fingerprint": "not-hex",
				},
			},
		}, nil)
		r := NewRegistry(client, nil)
		if _, err := r.CallTool(t.Context(), "get_ui_certificate", nil); err == nil || !strings.Contains(err.Error(), "not a valid SHA-256 fingerprint") {
			t.Errorf("err = %v, want invalid fingerprint error", err)
		}
	})
}
