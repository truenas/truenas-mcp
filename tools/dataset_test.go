package tools

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/truenas/truenas-mcp/truenas"
)

func TestCreateDatasetSendsReadonlyAsString(t *testing.T) {
	values := []string{"ON", "OFF", "INHERIT"}
	want := values[rand.IntN(len(values))]
	client, fake := newFakeClientWith(t, encFakeResults(), nil)
	if _, err := handleCreateDataset(context.Background(), client, map[string]interface{}{"name": "tank/secure", "readonly": want}); err != nil {
		t.Fatal(err)
	}
	if got := createPayload(t, fake)["readonly"]; got != want {
		t.Errorf("readonly = %#v, want %q", got, want)
	}
}

func TestCreateDatasetOmitsUnsetReadonly(t *testing.T) {
	client, fake := newFakeClientWith(t, encFakeResults(), nil)
	if _, err := handleCreateDataset(context.Background(), client, map[string]interface{}{"name": "tank/secure"}); err != nil {
		t.Fatal(err)
	}
	if got, ok := createPayload(t, fake)["readonly"]; ok {
		t.Errorf("readonly = %#v, want it left out", got)
	}
}

func TestValidateDatasetName(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
		errMsg  string
	}{
		// Valid cases
		{
			name:    "valid dataset name",
			input:   "tank/shares/data",
			wantErr: false,
		},
		{
			name:    "valid with underscores",
			input:   "pool/my_dataset",
			wantErr: false,
		},
		{
			name:    "valid with hyphens",
			input:   "pool/my-dataset",
			wantErr: false,
		},
		{
			name:    "valid with dots",
			input:   "pool/my.dataset",
			wantErr: false,
		},
		{
			name:    "valid nested dataset",
			input:   "tank/shares/documents/2024",
			wantErr: false,
		},

		// Invalid cases - empty
		{
			name:    "empty name",
			input:   "",
			wantErr: true,
			errMsg:  "dataset name cannot be empty",
		},

		// Invalid cases - missing pool
		{
			name:    "missing pool separator",
			input:   "justpool",
			wantErr: true,
			errMsg:  "dataset name must include pool name (e.g., 'pool/dataset')",
		},

		// Invalid cases - leading/trailing slashes
		{
			name:    "leading slash",
			input:   "/tank/shares",
			wantErr: true,
			errMsg:  "dataset name cannot start or end with /",
		},
		{
			name:    "trailing slash",
			input:   "tank/shares/",
			wantErr: true,
			errMsg:  "dataset name cannot start or end with /",
		},

		// Invalid cases - consecutive slashes
		{
			name:    "consecutive slashes",
			input:   "tank//shares",
			wantErr: true,
			errMsg:  "dataset name cannot contain consecutive slashes",
		},

		// Invalid cases - invalid characters
		{
			name:    "space in name",
			input:   "tank/my dataset",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},
		{
			name:    "special character @",
			input:   "tank/shares@snapshot",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},
		{
			name:    "special character #",
			input:   "tank/shares#test",
			wantErr: true,
			errMsg:  "dataset name contains invalid characters (only alphanumeric, /, _, ., - allowed)",
		},

		{
			name:    "dot component",
			input:   "tank/../x/y",
			wantErr: true,
			errMsg:  "dataset name cannot contain '.' or '..' path components",
		},
		{
			name:    "bare dot component",
			input:   "tank/./child",
			wantErr: true,
			errMsg:  "dataset name cannot contain '.' or '..' path components",
		},
		{
			name:    "too long",
			input:   "tank/" + strings.Repeat("a", 251),
			wantErr: true,
			errMsg:  "dataset name is too long (maximum 255 characters)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateDatasetName(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("validateDatasetName() expected error, got nil")
					return
				}
				if tt.errMsg != "" && err.Error() != tt.errMsg {
					t.Errorf("validateDatasetName() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateDatasetName() unexpected error = %v", err)
				}
			}
		})
	}
}

func TestValidateEncryptionOptions(t *testing.T) {
	tests := []struct {
		name    string
		input   map[string]interface{}
		wantErr bool
		errMsg  string
	}{
		// Valid cases
		{
			name: "valid with generate_key",
			input: map[string]interface{}{
				"generate_key": true,
			},
			wantErr: false,
		},
		{
			name: "valid with passphrase",
			input: map[string]interface{}{
				"passphrase": "mysecurepassword123",
			},
			wantErr: false,
		},
		{
			name: "valid with key",
			input: map[string]interface{}{
				"key": strings.Repeat("ab", 32),
			},
			wantErr: false,
		},
		{
			name: "valid with passphrase and pbkdf2iters",
			input: map[string]interface{}{
				"passphrase":  "mysecurepassword123",
				"pbkdf2iters": float64(1300000),
			},
			wantErr: false,
		},
		{
			name: "algorithm is not supported",
			input: map[string]interface{}{
				"passphrase": "mysecurepassword123",
				"algorithm":  "AES-256-GCM",
			},
			wantErr: true,
			errMsg:  "encryption_options.algorithm is not configurable through this tool; new encrypted datasets use AES-256-GCM",
		},

		// Invalid cases - both methods specified
		{
			name: "both generate_key and passphrase",
			input: map[string]interface{}{
				"generate_key": true,
				"passphrase":   "password123",
			},
			wantErr: true,
			errMsg:  "encryption_options accepts only one of generate_key=true, passphrase or key, not several",
		},

		// Invalid cases - no method specified
		{
			name:    "empty options",
			input:   map[string]interface{}{},
			wantErr: true,
			errMsg:  "encryption_options requires exactly one of generate_key=true, passphrase or key",
		},
		{
			name: "only algorithm specified",
			input: map[string]interface{}{
				"algorithm": "AES-256-GCM",
			},
			wantErr: true,
			errMsg:  "encryption_options.algorithm is not configurable through this tool; new encrypted datasets use AES-256-GCM",
		},

		// Invalid cases - passphrase too short
		{
			name: "passphrase too short",
			input: map[string]interface{}{
				"passphrase": "short",
			},
			wantErr: true,
			errMsg:  "passphrase must be at least 8 characters",
		},
		{
			name: "passphrase exactly 7 chars",
			input: map[string]interface{}{
				"passphrase": "1234567",
			},
			wantErr: true,
			errMsg:  "passphrase must be at least 8 characters",
		},

		// Edge cases
		{
			name: "passphrase exactly 8 chars",
			input: map[string]interface{}{
				"passphrase": "12345678",
			},
			wantErr: false,
		},
		{
			name: "generate_key false with passphrase",
			input: map[string]interface{}{
				"generate_key": false,
				"passphrase":   "mysecurepass",
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateEncryptionOptions(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Errorf("validateEncryptionOptions() expected error, got nil")
					return
				}
				if tt.errMsg != "" && err.Error() != tt.errMsg {
					t.Errorf("validateEncryptionOptions() error = %v, want %v", err.Error(), tt.errMsg)
				}
			} else {
				if err != nil {
					t.Errorf("validateEncryptionOptions() unexpected error = %v", err)
				}
			}
		})
	}
}

func TestCreateDatasetZvol80PercentLimit(t *testing.T) {
	const availBytes = int64(100) * (1 << 30) // 100 GiB
	const maxBytes = int64(80) * (1 << 30)    // 80 GiB

	makeClient := func(t *testing.T, datasets map[string]int64, createErr map[string]interface{}) (*truenas.Client, *fakeMiddleware) {
		t.Helper()
		fake := &fakeMiddleware{
			results: map[string]interface{}{
				"pool.query": []interface{}{map[string]interface{}{"name": "tank", "status": "ONLINE"}},
			},
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				switch method {
				case "pool.dataset.query":
					var p []interface{}
					_ = json.Unmarshal(params, &p)
					var want string
					if len(p) > 0 {
						if filters, ok := p[0].([]interface{}); ok && len(filters) > 0 {
							if cond, ok := filters[0].([]interface{}); ok && len(cond) == 3 {
								want, _ = cond[2].(string)
							}
						}
					}
					if avail, ok := datasets[want]; ok {
						return []interface{}{map[string]interface{}{
							"id":        want,
							"name":      want,
							"available": map[string]interface{}{"parsed": float64(avail)},
						}}, nil, true
					}
					return []interface{}{}, nil, true
				case "pool.dataset.create":
					if createErr != nil {
						return nil, createErr, true
					}
					return map[string]interface{}{"id": "tank/vol", "name": "tank/vol", "type": "VOLUME", "pool": "tank"}, nil, true
				}
				return nil, nil, false
			},
		}
		return newFakeClientFrom(t, fake)
	}

	t.Run("dry run refuses zvol larger than 80 percent of parent available space", func(t *testing.T) {
		client, fake := makeClient(t, map[string]int64{"tank": availBytes}, nil)
		_, err := handleCreateDataset(context.Background(), client, map[string]interface{}{
			"name":    "tank/bigvol",
			"type":    "VOLUME",
			"volsize": float64(maxBytes + 1),
			"dry_run": true,
		})
		if err == nil {
			t.Fatal("expected dry_run error for oversized zvol")
		}
		for _, want := range []string{"80%", "exceeds", "tank"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error missing %q: %v", want, err)
			}
		}
		for _, c := range fake.calls {
			if c.Method == "pool.dataset.create" {
				t.Fatal("pool.dataset.create should not have been called")
			}
		}
	})

	t.Run("dry run allows zvol at exactly 80 percent of available space", func(t *testing.T) {
		client, _ := makeClient(t, map[string]int64{"tank": availBytes}, nil)
		out, err := handleCreateDataset(context.Background(), client, map[string]interface{}{
			"name":    "tank/okvol",
			"type":    "VOLUME",
			"volsize": float64(maxBytes),
			"dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error at 80%% boundary: %v", err)
		}
		if !strings.Contains(out, `"dry_run": true`) {
			t.Errorf("expected dry_run preview, got: %s", out)
		}
	})

	t.Run("missing intermediate ancestor checks nearest existing ancestor", func(t *testing.T) {
		client, _ := makeClient(t, map[string]int64{"tank": availBytes}, nil)
		_, err := handleCreateDataset(context.Background(), client, map[string]interface{}{
			"name":    "tank/newparent/bigvol",
			"type":    "VOLUME",
			"volsize": float64(90 * (1 << 30)),
			"dry_run": true,
		})
		if err == nil {
			t.Fatal("expected dry_run refusal when nearest existing ancestor lacks space")
		}
		if !strings.Contains(err.Error(), "80%") || !strings.Contains(err.Error(), "tank") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("real call API error omits Request and Params block", func(t *testing.T) {
		client, _ := makeClient(t, map[string]int64{}, map[string]interface{}{
			"code":    -32001,
			"message": "Validation error",
			"data": map[string]interface{}{
				"error":   22,
				"errname": "EINVAL",
				"reason":  "[EINVAL] pool_dataset_create.volsize: Volume size cannot be larger than 80% of available space.",
				"extra": []interface{}{
					[]interface{}{"pool_dataset_create.volsize", "Volume size cannot be larger than 80% of available space.", 22},
				},
			},
		})
		_, err := handleCreateDataset(context.Background(), client, map[string]interface{}{
			"name":    "tank/bigvol",
			"type":    "VOLUME",
			"volsize": float64(90 * (1 << 30)),
		})
		if err == nil {
			t.Fatal("expected API error")
		}
		msg := err.Error()
		if !strings.Contains(msg, "Volume size cannot be larger than 80% of available space.") {
			t.Errorf("missing server reason in error: %s", msg)
		}
		for _, bad := range []string{"Request:", "Method:", "Params:", "Details:", "Trace:"} {
			if strings.Contains(msg, bad) {
				t.Errorf("error still contains raw %q block:\n%s", bad, msg)
			}
		}
	})
}
