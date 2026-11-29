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

	uiCert := cfg["ui_certificate"]
	if uiCert == nil {
		return "", fmt.Errorf("no UI TLS certificate is configured in system.general.config")
	}

	var cert map[string]interface{}
	var lookupID int
	switch v := uiCert.(type) {
	case map[string]interface{}:
		cert = v
		if idf, ok := v["id"].(float64); ok && idf > 0 {
			lookupID = int(idf)
		}
	case float64:
		if v > 0 {
			lookupID = int(v)
		}
	default:
		return "", fmt.Errorf("unexpected ui_certificate value in system.general.config")
	}

	// If system.general.config returned only an ID or omitted both PEM and
	// fingerprint, fetch the public fields from certificate.query (never privatekey).
	needsQuery := cert == nil || (firstNonEmptyString(cert["certificate"], cert["fingerprint"]) == "" && lookupID > 0)
	if needsQuery && lookupID > 0 {
		qRaw, qErr := client.Call(ctx, "certificate.query",
			[]interface{}{[]interface{}{"id", "=", lookupID}},
			map[string]interface{}{
				"select": []string{"id", "name", "common", "san", "issuer", "from", "until", "expired", "fingerprint", "certificate"},
			},
		)
		if qErr != nil {
			if cert == nil {
				return "", fmt.Errorf("failed to query UI certificate id %d: %w", lookupID, qErr)
			}
		} else {
			var rows []map[string]interface{}
			if err := json.Unmarshal(qRaw, &rows); err == nil && len(rows) > 0 {
				cert = rows[0]
			}
		}
	}
	if cert == nil {
		return "", fmt.Errorf("UI TLS certificate (id %d) not found", lookupID)
	}

	var parsed *x509.Certificate
	if pemStr, ok := cert["certificate"].(string); ok && pemStr != "" {
		if block, _ := pem.Decode([]byte(pemStr)); block != nil {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				parsed = c
			}
		}
	}

	var fingerprint string
	if parsed != nil {
		fingerprint = truenas.Fingerprint(parsed.Raw)
	} else if fpStr, ok := cert["fingerprint"].(string); ok && fpStr != "" {
		canon, err := truenas.ParsePin(fpStr)
		if err != nil {
			return "", fmt.Errorf("UI certificate fingerprint from TrueNAS is not a valid SHA-256 fingerprint: %w", err)
		}
		fingerprint = canon
	} else {
		return "", fmt.Errorf("could not determine SHA-256 fingerprint for UI certificate")
	}

	out := map[string]interface{}{
		"fingerprint": fingerprint,
	}
	if idf, ok := cert["id"].(float64); ok && idf > 0 {
		out["id"] = int(idf)
	} else if lookupID > 0 {
		out["id"] = lookupID
	}
	if name, ok := cert["name"].(string); ok && name != "" {
		out["name"] = name
	}
	if common, ok := cert["common"].(string); ok && common != "" {
		out["common"] = common
	} else if parsed != nil && parsed.Subject.CommonName != "" {
		out["common"] = parsed.Subject.CommonName
	}
	if san := extractCertSANs(cert["san"], parsed); len(san) > 0 {
		out["san"] = san
	}
	if issuer := extractCertIssuer(cert["issuer"], parsed); issuer != "" {
		out["issuer"] = issuer
	}
	if validFrom, ok := cert["from"].(string); ok && validFrom != "" {
		out["valid_from"] = validFrom
	} else if parsed != nil {
		out["valid_from"] = parsed.NotBefore.UTC().Format(time.RFC3339)
	}
	if validUntil, ok := cert["until"].(string); ok && validUntil != "" {
		out["valid_until"] = validUntil
	} else if parsed != nil {
		out["valid_until"] = parsed.NotAfter.UTC().Format(time.RFC3339)
	}
	if expired, ok := cert["expired"].(bool); ok {
		out["expired"] = expired
	} else if parsed != nil {
		out["expired"] = time.Now().After(parsed.NotAfter)
	}
	if port, ok := cfg["ui_httpsport"].(float64); ok && port > 0 {
		out["https_port"] = int(port)
	}
	out["note"] = "This fingerprint was read over the current TrueNAS connection. To confirm against a man-in-the-middle on first connect, compare it with the active UI certificate in the TrueNAS web UI (Credentials > Certificates) or with openssl s_client from a trusted network path."

	return marshalJSON(out)
}

func extractCertSANs(raw interface{}, parsed *x509.Certificate) []string {
	if list, ok := raw.([]interface{}); ok && len(list) > 0 {
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if parsed == nil {
		return nil
	}
	out := make([]string, 0, len(parsed.DNSNames)+len(parsed.IPAddresses))
	out = append(out, parsed.DNSNames...)
	for _, ip := range parsed.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

func extractCertIssuer(raw interface{}, parsed *x509.Certificate) string {
	switch v := raw.(type) {
	case string:
		if v != "" {
			return v
		}
	case map[string]interface{}:
		if name, ok := v["name"].(string); ok && name != "" {
			return name
		}
	}
	if parsed != nil {
		return parsed.Issuer.String()
	}
	return ""
}
