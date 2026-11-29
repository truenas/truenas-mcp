package tools

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

func (r *Registry) registerUICertificateTools() {
	r.tools["get_ui_certificate"] = Tool{
		Definition: mcp.Tool{
			Name: "get_ui_certificate",
			Description: "Get the active TrueNAS web UI TLS certificate metadata and its SHA-256 fingerprint in canonical SHA256:AA:BB:... format " +
				"(matching truenas-mcp setup and TRUENAS_TLS_PIN). Read-only; never returns private keys. Compare the fingerprint out-of-band " +
				"(for example against Credentials > Certificates in the TrueNAS web UI or openssl s_client) to confirm a trust-on-first-use pin.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties":           map[string]interface{}{},
			},
		},
		Handler: handleGetUICertificate,
	}
}

func handleGetUICertificate(ctx context.Context, client *truenas.Client, _ map[string]interface{}) (string, error) {
	raw, err := client.Call(ctx, "system.general.config")
	if err != nil {
		return "", fmt.Errorf("failed to read system.general.config: %w", err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return "", fmt.Errorf("failed to parse system.general.config: %w", err)
	}

	// ui_certificate is the certificate row, or only its id on some versions.
	cert, _ := cfg["ui_certificate"].(map[string]interface{})
	id, _ := extractZFSInt64(cfg["ui_certificate"])
	if cert != nil {
		id, _ = extractZFSInt64(cert["id"])
	}
	if cert == nil && id <= 0 {
		return "", fmt.Errorf("no UI TLS certificate is configured in system.general.config")
	}
	if pemStr, _ := cert["certificate"].(string); pemStr == "" && id > 0 {
		// Public fields only; never select privatekey.
		qRaw, err := client.Call(ctx, "certificate.query",
			[]interface{}{[]interface{}{"id", "=", id}},
			map[string]interface{}{"select": []string{"id", "name", "certificate"}},
		)
		if err != nil {
			return "", fmt.Errorf("failed to query UI certificate id %d: %w", id, err)
		}
		var rows []map[string]interface{}
		if err := json.Unmarshal(qRaw, &rows); err != nil || len(rows) == 0 {
			return "", fmt.Errorf("UI TLS certificate (id %d) not found", id)
		}
		cert = rows[0]
	}

	pemStr, _ := cert["certificate"].(string)
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return "", fmt.Errorf("UI TLS certificate (id %d) has no PEM certificate to fingerprint", id)
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("failed to parse UI TLS certificate (id %d): %w", id, err)
	}

	san := append([]string{}, parsed.DNSNames...)
	for _, ip := range parsed.IPAddresses {
		san = append(san, ip.String())
	}
	out := map[string]interface{}{
		"id":          id,
		"fingerprint": truenas.Fingerprint(parsed.Raw),
		"common":      parsed.Subject.CommonName,
		"san":         san,
		"issuer":      parsed.Issuer.String(),
		"valid_from":  parsed.NotBefore.UTC().Format(time.RFC3339),
		"valid_until": parsed.NotAfter.UTC().Format(time.RFC3339),
		"expired":     time.Now().After(parsed.NotAfter),
		"note":        "This fingerprint was read over the current TrueNAS connection. To confirm against a man-in-the-middle on first connect, compare it with the active UI certificate in the TrueNAS web UI (Credentials > Certificates) or with openssl s_client from a trusted network path.",
	}
	if name, _ := cert["name"].(string); name != "" {
		out["name"] = name
	}
	if port, ok := extractZFSInt64(cfg["ui_httpsport"]); ok && port > 0 {
		out["https_port"] = port
	}
	return marshalJSON(out)
}
