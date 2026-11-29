package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestConsoleScreenDialogPasswordBox(t *testing.T) {
	emptyDialog := strings.Join([]string{
		"┌──────────────── Web UI Password ────────────────┐",
		"│ Enter a password for the administrative user:   │",
		"│                                                 │",
		"│ Password:                                       │",
		"│ Confirm Password:                               │",
		"│                                                 │",
		"│                    <  OK  >                     │",
		"└─────────────────────────────────────────────────┘",
	}, "\n")

	if got := ConsoleScreen(emptyDialog); got != emptyDialog {
		t.Errorf("empty password dialog was altered:\ngot:\n%s\nwant:\n%s", got, emptyDialog)
	}

	maskedDialog := strings.Join([]string{
		"┌──────────────── Web UI Password ────────────────┐",
		"│ Password:         ********                      │",
		"│ Confirm Password: ••••••••                      │",
		"│ Passphrase:       [          ]                  │",
		"│ Recovery Key:     [**********]                  │",
		"└─────────────────────────────────────────────────┘",
	}, "\n")

	if got := ConsoleScreen(maskedDialog); got != maskedDialog {
		t.Errorf("masked password dialog was altered:\ngot:\n%s\nwant:\n%s", got, maskedDialog)
	}
}

func TestConsoleScreenRedactsValuesPreservingBorders(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "unicode box with visible password",
			in:   "│ Password:         hunter2-secret        │",
			want: "│ Password:         [REDACTED]        │",
		},
		{
			name: "unicode box with bracketed password",
			in:   "│ Password:         [hunter2-secret]      │",
			want: "│ Password:         [[REDACTED]]      │",
		},
		{
			name: "ascii pipe border empty field",
			in:   "| Password:                               |",
			want: "| Password:                               |",
		},
		{
			name: "ascii pipe border with secret",
			in:   "| Password:         hunter2-secret        |",
			want: "| Password:         [REDACTED]        |",
		},
		{
			name: "secret containing pipe without leading space is fully redacted",
			in:   "Password: part1|part2|",
			want: "Password: [REDACTED]",
		},
		{
			name: "plain empty prompt",
			in:   "Password:   ",
			want: "Password:   ",
		},
		{
			name: "plain prompt with secret",
			in:   "Password: my-secret-value",
			want: "Password: [REDACTED]",
		},
		{
			name: "quoted secret inside unicode box",
			in:   `│ Password: "my-secret"                   │`,
			want: `│ Password: "[REDACTED]"                   │`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ConsoleScreen(tc.in); got != tc.want {
				t.Errorf("ConsoleScreen(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestConsoleToolOutput(t *testing.T) {
	raw, err := json.Marshal(map[string]interface{}{
		"console_id": "vmcon_abcdef123456",
		"screen": strings.Join([]string{
			"┌──────────────┐",
			"│ Password:    │",
			"│ Token: abc99 │",
			"└──────────────┘",
		}, "\n"),
		"scrollback":   "│ Password:    │\n│ Password: oldsecret │",
		"close_reason": "ended with token=leak123",
	})
	if err != nil {
		t.Fatal(err)
	}

	out := ConsoleToolOutput(string(raw), map[string]func(string) bool{
		"console_id": func(v string) bool { return strings.HasPrefix(v, "vmcon_") },
	})

	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	if decoded["console_id"] != "vmcon_abcdef123456" {
		t.Errorf("console_id = %v, want preserved", decoded["console_id"])
	}
	screen, _ := decoded["screen"].(string)
	if !strings.Contains(screen, "│ Password:    │") {
		t.Errorf("empty Password: line in screen was mangled:\n%s", screen)
	}
	if strings.Contains(screen, "abc99") || !strings.Contains(screen, "│ Token: [REDACTED] │") {
		t.Errorf("Token value in screen not redacted cleanly:\n%s", screen)
	}
	scrollback, _ := decoded["scrollback"].(string)
	if !strings.Contains(scrollback, "│ Password:    │") {
		t.Errorf("empty Password: line in scrollback was mangled:\n%s", scrollback)
	}
	if strings.Contains(scrollback, "oldsecret") || !strings.Contains(scrollback, "│ Password: [REDACTED] │") {
		t.Errorf("secret in scrollback not redacted cleanly:\n%s", scrollback)
	}
	if reason, _ := decoded["close_reason"].(string); strings.Contains(reason, "leak123") {
		t.Errorf("close_reason leaked secret: %q", reason)
	}
}
