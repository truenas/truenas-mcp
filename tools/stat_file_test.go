package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStatFileSuccess(t *testing.T) {
	statOverrides := map[string]map[string]interface{}{
		"/mnt/tank/isos/debian.iso": {
			"realpath":        "/mnt/tank/isos/debian.iso",
			"type":            "FILE",
			"size":            734003200.0,
			"allocation_size": 734003200.0,
			"mode":            float64(0o100644),
			"uid":             1000.0,
			"gid":             1000.0,
			"user":            "alice",
			"group":           "staff",
			"mtime":           1700000000.0,
			"atime":           1700000100.0,
			"ctime":           1700000200.0,
			"btime":           1699999000.0,
			"inode":           4242.0,
			"nlink":           1.0,
			"acl":             false,
			"is_mountpoint":   false,
			"is_ctldir":       false,
			"attributes":      []interface{}{"ARCHIVE"},
			"unexpected_raw":  "must-not-leak",
		},
	}
	r, fake := newACLFake(t, nil, statOverrides)
	r.readOnly = true

	out, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{
		"path": "/mnt/tank/isos/debian.iso",
	})
	if err != nil {
		t.Fatalf("stat_file failed: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["path"] != "/mnt/tank/isos/debian.iso" {
		t.Errorf("path = %v", got["path"])
	}
	if _, hasResolved := got["resolved_path"]; hasResolved {
		t.Errorf("unexpected resolved_path for non-symlink: %v", got["resolved_path"])
	}
	if got["type"] != "FILE" {
		t.Errorf("type = %v, want FILE", got["type"])
	}
	if got["size"] != 734003200.0 {
		t.Errorf("size = %v, want 734003200", got["size"])
	}
	if got["size_human"] != "700.00 MiB" {
		t.Errorf("size_human = %v, want 700.00 MiB", got["size_human"])
	}
	if got["mode"] != "0644" {
		t.Errorf("mode = %v, want 0644", got["mode"])
	}
	if got["mtime"] != "2023-11-14T22:13:20Z" {
		t.Errorf("mtime = %v, want 2023-11-14T22:13:20Z", got["mtime"])
	}
	owner, _ := got["owner"].(map[string]interface{})
	if owner["uid"] != 1000.0 || owner["name"] != "alice" {
		t.Errorf("owner = %v", owner)
	}
	group, _ := got["group"].(map[string]interface{})
	if group["gid"] != 1000.0 || group["name"] != "staff" {
		t.Errorf("group = %v", group)
	}
	if _, leaked := got["unexpected_raw"]; leaked {
		t.Errorf("unexpected_raw field leaked into output")
	}
	// Verify only read-only filesystem.stat calls were sent.
	for _, c := range fake.calls {
		if c.Method != "filesystem.stat" && c.Method != "auth.login_ex" {
			t.Errorf("unexpected method called: %s", c.Method)
		}
	}
}

func TestStatFileSymlinkWithinPoolReportsResolvedPath(t *testing.T) {
	statOverrides := map[string]map[string]interface{}{
		"/mnt/tank/isos/latest.iso": {
			"realpath": "/mnt/tank/isos/debian-13.iso",
			"type":     "SYMLINK",
			"size":     13.0,
			"mode":     float64(0o120777),
			"uid":      0.0,
			"gid":      0.0,
		},
		"/mnt/tank/isos/debian-13.iso": {
			"realpath": "/mnt/tank/isos/debian-13.iso",
			"type":     "FILE",
			"size":     1048576.0,
			"mode":     float64(0o100644),
			"uid":      0.0,
			"gid":      0.0,
			"user":     "root",
			"group":    "root",
			"mtime":    1700000000.0,
		},
	}
	r, _ := newACLFake(t, nil, statOverrides)

	out, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{
		"path": "/mnt/tank/isos/latest.iso",
	})
	if err != nil {
		t.Fatalf("stat_file symlink failed: %v", err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got["path"] != "/mnt/tank/isos/latest.iso" {
		t.Errorf("path = %v", got["path"])
	}
	if got["resolved_path"] != "/mnt/tank/isos/debian-13.iso" {
		t.Errorf("resolved_path = %v, want /mnt/tank/isos/debian-13.iso", got["resolved_path"])
	}
	if got["type"] != "FILE" || got["size"] != 1048576.0 {
		t.Errorf("got target stat = %v", got)
	}
}

func TestStatFileRefusesUnsafePaths(t *testing.T) {
	statOverrides := map[string]map[string]interface{}{
		"/mnt/tank/escape": {
			"realpath": "/etc/shadow",
			"type":     "SYMLINK",
		},
		"/mnt/notpool": {
			"realpath":      "/mnt/notpool",
			"type":          "DIRECTORY",
			"is_mountpoint": false,
		},
	}
	r, fake := newACLFake(t, nil, statOverrides)

	cases := []struct {
		name    string
		path    string
		wantSub string
	}{
		{"outside mnt", "/etc/passwd", "/mnt/<pool>"},
		{"mnt root", "/mnt", "/mnt/<pool>"},
		{"hidden mnt entry", "/mnt/.ix-apps/app", "system path"},
		{"dotdot traversal", "/mnt/tank/../etc/passwd", "must not contain '..'"},
		{"relative path", "tank/file", "/mnt/<pool>"},
		{"escaping symlink", "/mnt/tank/escape", "outside"},
		{"non-mountpoint top dir", "/mnt/notpool/file", "not a pool mountpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{"path": tc.path})
			if err == nil {
				t.Fatalf("expected error for %q", tc.path)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err = %v, want substring %q", err, tc.wantSub)
			}
		})
	}
	for _, c := range fake.calls {
		if c.Method != "filesystem.stat" && c.Method != "auth.login_ex" {
			t.Errorf("unexpected method called: %s", c.Method)
		}
	}
}

func TestStatFileNotFoundShortAndTruncated(t *testing.T) {
	t.Run("not found omits raw API request details", func(t *testing.T) {
		fake := &fakeMiddleware{
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method != "filesystem.stat" {
					return nil, nil, false
				}
				var args []string
				_ = json.Unmarshal(params, &args)
				if len(args) == 1 && args[0] == "/mnt/tank" {
					return mountStat("/mnt/tank"), nil, true
				}
				return nil, map[string]interface{}{
					"code":    -32001,
					"message": "[ENOENT] Path " + args[0] + " not found",
				}, true
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)

		_, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{"path": "/mnt/tank/missing"})
		if err == nil {
			t.Fatal("expected error for missing path")
		}
		msg := err.Error()
		if msg != `path "/mnt/tank/missing" not found` {
			t.Errorf("err = %q, want concise not-found error", msg)
		}
		for _, bad := range []string{"Request:", "Method:", "Params:", "Trace:", "(code "} {
			if strings.Contains(msg, bad) {
				t.Errorf("error contains raw API detail %q: %s", bad, msg)
			}
		}
		if !isENOENT(err) {
			t.Error("pathNotFoundError should preserve isENOENT unwrap")
		}
	})

	t.Run("very long missing path is truncated", func(t *testing.T) {
		fake := &fakeMiddleware{
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method != "filesystem.stat" {
					return nil, nil, false
				}
				var args []string
				_ = json.Unmarshal(params, &args)
				if len(args) == 1 && args[0] == "/mnt/tank" {
					return mountStat("/mnt/tank"), nil, true
				}
				return nil, map[string]interface{}{
					"code":    -32001,
					"message": "[ENOENT] Path " + args[0] + " not found",
				}, true
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)

		longPath := "/mnt/tank/" + strings.Repeat("a", 3000)
		_, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{"path": longPath})
		if err == nil {
			t.Fatal("expected error for long missing path")
		}
		msg := err.Error()
		if len(msg) > maxErrValueBytes+64 {
			t.Errorf("error too long (%d bytes): %s", len(msg), msg)
		}
		if !strings.Contains(msg, "...") || !strings.Contains(msg, "not found") {
			t.Errorf("expected truncated not-found error, got: %q", msg)
		}
		for _, bad := range []string{"Request:", "Method:", "Params:"} {
			if strings.Contains(msg, bad) {
				t.Errorf("error contains raw API detail %q: %s", bad, msg)
			}
		}
	})

	t.Run("non-ENOENT stat error omits Request block and truncates long path", func(t *testing.T) {
		fake := &fakeMiddleware{
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method != "filesystem.stat" {
					return nil, nil, false
				}
				var args []string
				_ = json.Unmarshal(params, &args)
				if len(args) == 1 && args[0] == "/mnt/tank" {
					return mountStat("/mnt/tank"), nil, true
				}
				return nil, map[string]interface{}{
					"code":    -32001,
					"message": "[EACCES] Permission denied on " + args[0],
				}, true
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)

		longPath := "/mnt/tank/" + strings.Repeat("b", 2000)
		_, err := r.CallTool(t.Context(), "stat_file", map[string]interface{}{"path": longPath})
		if err == nil {
			t.Fatal("expected error")
		}
		msg := err.Error()
		if len(msg) > 2*maxErrValueBytes+64 {
			t.Errorf("error too long (%d bytes): %s", len(msg), msg)
		}
		for _, bad := range []string{"Request:", "Method:", "Params:"} {
			if strings.Contains(msg, bad) {
				t.Errorf("error contains raw API detail %q: %s", bad, msg)
			}
		}
	})
}
