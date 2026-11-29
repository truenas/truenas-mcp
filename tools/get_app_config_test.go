package tools

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/truenas/truenas-mcp/truenas"
)

func assertCleanAppNotFoundError(t *testing.T, err error, out, appName string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected an error for missing app %q, got output: %s", appName, out)
	}
	msg := err.Error()
	want := `app "` + appName + `" not found (use query_apps to see installed apps)`
	if !strings.Contains(msg, want) {
		t.Errorf("error = %q, want it to contain %q", msg, want)
	}
	for _, leak := range []string{"Request", "Method:", "Params", "Traceback", "Trace:", "(code ", "\n"} {
		if strings.Contains(msg, leak) {
			t.Errorf("error leaked raw middleware detail %q: %q", leak, msg)
		}
	}
}

func TestGetAppConfigMissingAppReturnsCleanError(t *testing.T) {
	fake := &fakeMiddleware{
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			switch method {
			case "app.query":
				return []interface{}{}, nil, true
			case "app.config":
				return nil, middlewareError("ENOENT", "Unable to locate 'nosuch' app"), true
			}
			return nil, nil, false
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	r := NewRegistry(client, nil)

	out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "nosuch"})
	assertCleanAppNotFoundError(t, err, out, "nosuch")
	if n := len(fake.called("app.config")); n != 0 {
		t.Errorf("app.config called %d times for a missing app, want 0", n)
	}
	queryCalls := fake.called("app.query")
	if len(queryCalls) != 1 {
		t.Fatalf("app.query called %d times, want 1", len(queryCalls))
	}
	wantParams, _ := json.Marshal([]interface{}{[]interface{}{[]interface{}{"name", "=", "nosuch"}}})
	if !jsonBytesEqual(t, queryCalls[0].Params, wantParams) {
		t.Errorf("app.query params = %s, want %s", queryCalls[0].Params, wantParams)
	}
}

func TestGetAppConfigExistingAppSucceeds(t *testing.T) {
	cfg := map[string]interface{}{
		"TZ": "Etc/UTC",
		"network": map[string]interface{}{
			"web_port": float64(32400),
		},
	}
	client, fake := newFakeClientWith(t, map[string]interface{}{
		"app.query":  []interface{}{appEntry("plex", "RUNNING")},
		"app.config": cfg,
	}, nil)
	r := NewRegistry(client, nil)

	out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
	if err != nil {
		t.Fatalf("get_app_config failed for installed app: %v", err)
	}
	resp := decode(t, out)
	if resp["app_name"] != "plex" {
		t.Errorf("app_name = %v, want plex", resp["app_name"])
	}
	gotCfg, _ := resp["config"].(map[string]interface{})
	if gotCfg["TZ"] != "Etc/UTC" {
		t.Errorf("config.TZ = %v, want Etc/UTC", gotCfg["TZ"])
	}
	if n := len(fake.called("app.config")); n != 1 {
		t.Errorf("app.config called %d times, want 1", n)
	}
}

func TestGetAppConfigMiddlewareNotFoundRaceReturnsCleanError(t *testing.T) {
	cases := []struct {
		name    string
		errname string
		reason  string
	}{
		{"ENOENT match not found", "ENOENT", "Match not found"},
		{"ENOENT unable to locate", "ENOENT", "Unable to locate 'plex' app"},
		{"EINVAL unable to locate", "EINVAL", "Unable to locate 'plex' app"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeMiddleware{
				handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
					switch method {
					case "app.query":
						return []interface{}{appEntry("plex", "RUNNING")}, nil, true
					case "app.config":
						return nil, middlewareError(tc.errname, tc.reason), true
					}
					return nil, nil, false
				},
			}
			client, _ := newFakeClientFrom(t, fake)
			r := NewRegistry(client, nil)

			out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
			assertCleanAppNotFoundError(t, err, out, "plex")
		})
	}
}

func TestGetAppConfigNonNotFoundErrorsAreNotMasked(t *testing.T) {
	t.Run("app.config middleware error", func(t *testing.T) {
		fake := &fakeMiddleware{
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				switch method {
				case "app.query":
					return []interface{}{appEntry("plex", "RUNNING")}, nil, true
				case "app.config":
					return nil, middlewareError("EPERM", "Permission denied"), true
				}
				return nil, nil, false
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)

		out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
		if err == nil {
			t.Fatalf("expected error, got output: %s", out)
		}
		if strings.Contains(err.Error(), "not found") {
			t.Errorf("EPERM error misreported as not found: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "Permission denied") {
			t.Errorf("error should preserve permission reason, got %q", err.Error())
		}
	})

	t.Run("app.query failure", func(t *testing.T) {
		fake := &fakeMiddleware{
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method == "app.query" {
					return nil, middlewareError("EFAULT", "Docker service unavailable"), true
				}
				return nil, nil, false
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)

		out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
		if err == nil {
			t.Fatalf("expected error, got output: %s", out)
		}
		if strings.Contains(err.Error(), "not found") {
			t.Errorf("app.query error misreported as not found: %q", err.Error())
		}
		if n := len(fake.called("app.config")); n != 0 {
			t.Errorf("app.config called %d times after app.query failed, want 0", n)
		}
	})

	t.Run("app.query null result is parse error", func(t *testing.T) {
		client, fake := newFakeClientWith(t, map[string]interface{}{
			"app.query": nil,
		}, nil)
		r := NewRegistry(client, nil)

		out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
		if err == nil {
			t.Fatalf("expected parse error, got output: %s", out)
		}
		if strings.Contains(err.Error(), "not found") {
			t.Errorf("null app.query misreported as not found: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "failed to parse") {
			t.Errorf("error should mention parse failure, got %q", err.Error())
		}
		if n := len(fake.called("app.config")); n != 0 {
			t.Errorf("app.config called %d times after null app.query, want 0", n)
		}
	})

	t.Run("app.query array with null element is parse error", func(t *testing.T) {
		client, fake := newFakeClientWith(t, map[string]interface{}{
			"app.query": []interface{}{nil},
		}, nil)
		r := NewRegistry(client, nil)

		out, err := r.CallTool(t.Context(), "get_app_config", map[string]interface{}{"app_name": "plex"})
		if err == nil {
			t.Fatalf("expected parse error, got output: %s", out)
		}
		if strings.Contains(err.Error(), "not found") {
			t.Errorf("null app entry misreported as not found: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "failed to parse") {
			t.Errorf("error should mention parse failure, got %q", err.Error())
		}
		if n := len(fake.called("app.config")); n != 0 {
			t.Errorf("app.config called %d times after null app entry, want 0", n)
		}
	})
}

func TestAppLifecycleToolsMissingAppUseSharedNotFoundError(t *testing.T) {
	cases := []struct {
		tool   string
		args   map[string]interface{}
		method string
	}{
		{"start_app", map[string]interface{}{"app_name": "nosuch"}, "app.start"},
		{"start_app", map[string]interface{}{"app_name": "nosuch", "dry_run": true}, "app.start"},
		{"stop_app", map[string]interface{}{"app_name": "nosuch"}, "app.stop"},
		{"stop_app", map[string]interface{}{"app_name": "nosuch", "dry_run": true}, "app.stop"},
		{"delete_app", map[string]interface{}{"app_name": "nosuch"}, "app.delete"},
		{"delete_app", map[string]interface{}{"app_name": "nosuch", "dry_run": true}, "app.delete"},
		{"upgrade_app", map[string]interface{}{"app_name": "nosuch"}, "app.upgrade"},
		{"upgrade_app", map[string]interface{}{"app_name": "nosuch", "dry_run": true}, "app.upgrade"},
		{"update_app", map[string]interface{}{"app_name": "nosuch", "values": map[string]interface{}{"TZ": "UTC"}}, "app.update"},
		{"update_app", map[string]interface{}{"app_name": "nosuch", "values": map[string]interface{}{"TZ": "UTC"}, "dry_run": true}, "app.update"},
	}

	for _, tc := range cases {
		mode := "execute"
		if dry, _ := tc.args["dry_run"].(bool); dry {
			mode = "dry_run"
		}
		t.Run(tc.tool+"/"+mode, func(t *testing.T) {
			client, fake := newFakeClientWith(t, map[string]interface{}{
				"app.query": []interface{}{},
			}, nil)
			r := NewRegistry(client, nil)

			out, err := r.CallTool(t.Context(), tc.tool, tc.args)
			assertCleanAppNotFoundError(t, err, out, "nosuch")
			if n := len(fake.called(tc.method)); n != 0 {
				t.Errorf("%s called %s %d times for a missing app, want 0", tc.tool, tc.method, n)
			}
			if n := len(fake.called("app.config")); n != 0 {
				t.Errorf("%s called app.config %d times for a missing app, want 0", tc.tool, n)
			}
		})
	}
}

func TestIsAppNotFoundErr(t *testing.T) {
	if isAppNotFoundErr(nil) {
		t.Error("nil classified as app not found")
	}
	if isAppNotFoundErr(errors.New("[ENOENT] Match not found")) {
		t.Error("plain error must not be classified as app not found")
	}
	for _, msg := range []string{
		"[ENOENT] Match not found",
		"[ENOENT] Unable to locate 'plex' app",
		"[EINVAL] Unable to locate 'plex' app",
		"Match not found",
	} {
		if !isAppNotFoundErr(&truenas.APICallError{Message: msg}) {
			t.Errorf("%q was not classified as app not found", msg)
		}
	}
	for _, msg := range []string{
		"[EPERM] Permission denied",
		"[EINVAL] Invalid configuration value",
		"[EFAULT] Docker daemon unreachable",
		"app not found",
	} {
		if isAppNotFoundErr(&truenas.APICallError{Message: msg}) {
			t.Errorf("%q was wrongly classified as app not found", msg)
		}
	}
}
