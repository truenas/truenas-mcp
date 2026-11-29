package truenas

import (
	"crypto/hkdf"
	"crypto/sha256"
)

// deriveKeySalt is a fixed domain-separation salt for HKDF-SHA256.
const deriveKeySalt = "truenas-mcp-hkdf-v1"

// DeriveKey returns a 32-byte key derived from the API key with HKDF-SHA256
// and the given label (the HKDF info), for signing values that only a server
// holding the same API key can verify. The API key itself cannot be
// recovered from the result. It returns nil when no API key is set.
func (c *Client) DeriveKey(label string) []byte {
	if c == nil || c.apiKey == "" {
		return nil
	}
	key, err := hkdf.Key(sha256.New, []byte(c.apiKey), []byte(deriveKeySalt), label, sha256.Size)
	if err != nil {
		return nil
	}
	return key
}
