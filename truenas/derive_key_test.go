package truenas

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestDeriveKey(t *testing.T) {
	a := &Client{apiKey: "1-examplekeyA"}
	b := &Client{apiKey: "1-examplekeyB"}
	k1 := a.DeriveKey("label one")
	if len(k1) != 32 {
		t.Fatalf("len = %d, want 32", len(k1))
	}
	// Pin HKDF-SHA256 output (nil salt) so cross-version token handoffs
	// cannot silently break from an accidental salt/parameter change.
	const wantHex = "72f73d38830d29d72107f91a23b8a0fa701f63731c8d499c39cf55e542da3e40"
	if got := hex.EncodeToString(k1); got != wantHex {
		t.Fatalf("DeriveKey known answer = %s, want %s", got, wantHex)
	}
	if !bytes.Equal(k1, (&Client{apiKey: "1-examplekeyA"}).DeriveKey("label one")) {
		t.Error("same key and label gave different keys")
	}
	if bytes.Equal(k1, a.DeriveKey("label two")) {
		t.Error("different labels gave the same key")
	}
	if bytes.Equal(k1, b.DeriveKey("label one")) {
		t.Error("different API keys gave the same key")
	}
	if bytes.Contains(k1, []byte("examplekeyA")) {
		t.Error("derived key contains the API key")
	}
	if (&Client{}).DeriveKey("label one") != nil || (*Client)(nil).DeriveKey("x") != nil {
		t.Error("no API key should give a nil key")
	}
}
