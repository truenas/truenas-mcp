package tools

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/truenas/truenas-mcp/mcp"
)

func TestAlertActionsUnknownUUID(t *testing.T) {
	const (
		existingUUID = "11111111-1111-1111-1111-111111111111"
		zeroUUID     = "00000000-0000-0000-0000-000000000000"
		otherUUID    = "99999999-9999-9999-9999-999999999999"
	)

	cases := []struct {
		name   string
		alerts []interface{}
		uuid   string
	}{
		{"all-zero uuid", []interface{}{fakeAlert(existingUUID, "WARNING", false)}, zeroUUID},
		{"unknown uuid", []interface{}{fakeAlert(existingUUID, "WARNING", false)}, otherUUID},
		{"empty alert list", []interface{}{}, otherUUID},
	}

	for _, tc := range cases {
		for _, op := range []struct{ tool, method string }{
			{"dismiss_alert", "alert.dismiss"},
			{"restore_alert", "alert.restore"},
		} {
			for _, dryRun := range []bool{true, false} {
				mode := "real"
				if dryRun {
					mode = "dry_run"
				}
				t.Run(tc.name+"/"+op.tool+"/"+mode, func(t *testing.T) {
					client, fake := newFakeClientWith(t, map[string]interface{}{
						"alert.list":    tc.alerts,
						"alert.dismiss": nil,
						"alert.restore": nil,
					}, nil)
					r := NewRegistry(client, nil)

					args := map[string]interface{}{"uuid": tc.uuid}
					if dryRun {
						args["dry_run"] = true
					}
					out, err := r.CallTool(t.Context(), op.tool, args)
					if err == nil {
						t.Fatalf("expected not-found error, got output: %s", out)
					}
					if !strings.Contains(err.Error(), "not found") || !strings.Contains(err.Error(), tc.uuid) {
						t.Errorf("err = %q, want not-found error naming %s", err.Error(), tc.uuid)
					}
					for _, want := range []string{"NEVER policy", "already deleted", "nothing was executed"} {
						if !strings.Contains(err.Error(), want) {
							t.Errorf("err = %q, want %q", err.Error(), want)
						}
					}
					if strings.Contains(out, "null") || strings.Contains(err.Error(), "null") {
						t.Errorf("unexpected null in result/error: out=%q err=%q", out, err.Error())
					}
					if n := len(fake.called(op.method)); n != 0 {
						t.Errorf("%s called %d times, want 0", op.method, n)
					}
				})
			}
		}
	}
}

func TestAlertActionsAlreadyInTargetState(t *testing.T) {
	const (
		activeUUID    = "11111111-1111-1111-1111-111111111111"
		dismissedUUID = "22222222-2222-2222-2222-222222222222"
	)

	cases := []struct {
		name     string
		tool     string
		method   string
		uuid     string
		wantText string
	}{
		{
			name:     "dismiss already dismissed alert",
			tool:     "dismiss_alert",
			method:   "alert.dismiss",
			uuid:     dismissedUUID,
			wantText: "already dismissed",
		},
		{
			name:     "restore already active alert",
			tool:     "restore_alert",
			method:   "alert.restore",
			uuid:     activeUUID,
			wantText: "already active",
		},
	}

	for _, tc := range cases {
		for _, dryRun := range []bool{true, false} {
			mode := "real"
			if dryRun {
				mode = "dry_run"
			}
			t.Run(tc.name+"/"+mode, func(t *testing.T) {
				client, fake := newFakeClientWith(t, map[string]interface{}{
					"alert.list": []interface{}{
						fakeAlert(activeUUID, "WARNING", false),
						fakeAlert(dismissedUUID, "CRITICAL", true),
					},
					"alert.dismiss": nil,
					"alert.restore": nil,
				}, nil)
				r := NewRegistry(client, nil)

				args := map[string]interface{}{"uuid": tc.uuid}
				if dryRun {
					args["dry_run"] = true
				}
				out, err := r.CallTool(t.Context(), tc.tool, args)
				if err == nil {
					t.Fatalf("expected blocked error, got output: %s", out)
				}
				if !strings.Contains(err.Error(), tc.wantText) || !strings.Contains(err.Error(), tc.uuid) {
					t.Errorf("err = %q, want %q and %q", err.Error(), tc.wantText, tc.uuid)
				}
				var replyErr *mcp.ReplyError
				if !errors.As(err, &replyErr) {
					t.Fatalf("want *mcp.ReplyError, got %T (%v)", err, err)
				}
				var preview DryRunResult
				if err := json.Unmarshal([]byte(replyErr.Reply), &preview); err != nil {
					t.Fatalf("parse blocked preview: %v\n%s", err, replyErr.Reply)
				}
				if preview.Status != "blocked" {
					t.Errorf("preview.Status = %q, want blocked", preview.Status)
				}
				if preview.Executed == nil || *preview.Executed {
					t.Errorf("preview.Executed = %v, want false", preview.Executed)
				}
				if len(preview.PlannedActions) != 0 {
					t.Errorf("preview.PlannedActions = %v, want empty", preview.PlannedActions)
				}
				if len(preview.Blocked) == 0 || !strings.Contains(preview.Blocked[0], tc.wantText) {
					t.Errorf("preview.Blocked = %v, want %q", preview.Blocked, tc.wantText)
				}
				if n := len(fake.called(tc.method)); n != 0 {
					t.Errorf("%s called %d times, want 0", tc.method, n)
				}
			})
		}
	}
}

func TestAlertActionsNormalSuccess(t *testing.T) {
	const (
		activeUUID    = "11111111-1111-1111-1111-111111111111"
		dismissedUUID = "22222222-2222-2222-2222-222222222222"
	)

	cases := []struct {
		tool   string
		method string
		uuid   string
		verb   string
	}{
		{"dismiss_alert", "alert.dismiss", activeUUID, "dismissed"},
		{"restore_alert", "alert.restore", dismissedUUID, "restored"},
	}

	for _, tc := range cases {
		t.Run(tc.tool, func(t *testing.T) {
			client, fake := newFakeClientWith(t, map[string]interface{}{
				"alert.list": []interface{}{
					fakeAlert(activeUUID, "WARNING", false),
					fakeAlert(dismissedUUID, "CRITICAL", true),
				},
				"alert.dismiss": nil,
				"alert.restore": nil,
			}, nil)
			r := NewRegistry(client, nil)

			// Dry run previews without calling the write method.
			dryOut, err := r.CallTool(t.Context(), tc.tool, map[string]interface{}{
				"uuid":    tc.uuid,
				"dry_run": true,
			})
			if err != nil {
				t.Fatalf("dry-run: %v\n%s", err, dryOut)
			}
			var preview DryRunResult
			if err := json.Unmarshal([]byte(dryOut), &preview); err != nil {
				t.Fatalf("parse preview: %v\n%s", err, dryOut)
			}
			if preview.Status == "blocked" || len(preview.Blocked) != 0 {
				t.Errorf("unexpected blocked preview: %s", dryOut)
			}
			if preview.DryRun == nil || !*preview.DryRun || preview.Executed == nil || *preview.Executed {
				t.Errorf("dry-run flags invalid: %s", dryOut)
			}
			if len(preview.PlannedActions) != 1 || preview.PlannedActions[0].Target != tc.method {
				t.Errorf("planned_actions = %#v, want 1 action targeting %s", preview.PlannedActions, tc.method)
			}
			if n := len(fake.called(tc.method)); n != 0 {
				t.Errorf("dry-run called %s %d times, want 0", tc.method, n)
			}

			// Real call executes the middleware method and does not print raw null.
			out, err := r.CallTool(t.Context(), tc.tool, map[string]interface{}{
				"uuid": tc.uuid,
			})
			if err != nil {
				t.Fatalf("execute: %v\n%s", err, out)
			}
			if !strings.Contains(out, tc.uuid) || !strings.Contains(out, tc.verb) {
				t.Errorf("execute output = %q, want uuid %q and %q", out, tc.uuid, tc.verb)
			}
			if strings.Contains(strings.ToLower(out), "null") {
				t.Errorf("execute output printed raw null: %q", out)
			}
			params := lastCallParams(t, fake, tc.method)
			if len(params) != 1 || params[0] != tc.uuid {
				t.Errorf("%s params = %#v, want [%q]", tc.method, params, tc.uuid)
			}
		})
	}
}

func TestAlertActionsListErrorsAndBlankUUID(t *testing.T) {
	t.Run("alert.list RPC failure", func(t *testing.T) {
		client, fake := newFakeClientFrom(t, &fakeMiddleware{
			results: map[string]interface{}{
				"alert.dismiss": nil,
				"alert.restore": nil,
			},
			handle: func(method string, _ json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method == "alert.list" {
					return nil, map[string]interface{}{"code": -32001, "message": "alert service unavailable"}, true
				}
				return nil, nil, false
			},
		})
		r := NewRegistry(client, nil)

		for _, tc := range []struct{ tool, method string }{
			{"dismiss_alert", "alert.dismiss"},
			{"restore_alert", "alert.restore"},
		} {
			for _, extra := range []obj{{"dry_run": true}, {}} {
				out, err := r.CallTool(t.Context(), tc.tool, withArgs(obj{"uuid": "11111111-1111-1111-1111-111111111111"}, extra))
				if err == nil {
					t.Fatalf("%s %v: expected error, got %s", tc.tool, extra, out)
				}
				if !strings.Contains(err.Error(), "failed to list alerts") {
					t.Errorf("%s %v: err = %q, want failed to list alerts", tc.tool, extra, err.Error())
				}
			}
			if n := len(fake.called(tc.method)); n != 0 {
				t.Errorf("%s called %d times when alert.list failed", tc.method, n)
			}
		}
	})

	t.Run("alert.list parse failure is not reported as not found", func(t *testing.T) {
		client, fake := newFakeClientWith(t, map[string]interface{}{
			"alert.list":    map[string]interface{}{"unexpected": "object"},
			"alert.dismiss": nil,
			"alert.restore": nil,
		}, nil)
		r := NewRegistry(client, nil)

		for _, tc := range []struct{ tool, method string }{
			{"dismiss_alert", "alert.dismiss"},
			{"restore_alert", "alert.restore"},
		} {
			out, err := r.CallTool(t.Context(), tc.tool, map[string]interface{}{
				"uuid":    "11111111-1111-1111-1111-111111111111",
				"dry_run": true,
			})
			if err == nil {
				t.Fatalf("%s: expected parse error, got %s", tc.tool, out)
			}
			if strings.Contains(err.Error(), "not found") {
				t.Errorf("%s: parse failure misreported as not found: %q", tc.tool, err.Error())
			}
			if !strings.Contains(err.Error(), "failed to parse alerts") {
				t.Errorf("%s: err = %q, want parse error", tc.tool, err.Error())
			}
			if n := len(fake.called(tc.method)); n != 0 {
				t.Errorf("%s called %d times on parse error", tc.method, n)
			}
		}
	})

	t.Run("whitespace uuid rejected before alert.list", func(t *testing.T) {
		client, fake := newFakeClientWith(t, map[string]interface{}{
			"alert.list":    []interface{}{},
			"alert.dismiss": nil,
			"alert.restore": nil,
		}, nil)
		r := NewRegistry(client, nil)

		for _, tool := range []string{"dismiss_alert", "restore_alert"} {
			out, err := r.CallTool(t.Context(), tool, map[string]interface{}{"uuid": "   "})
			if err == nil || !strings.Contains(err.Error(), "uuid parameter is required") {
				t.Errorf("%s: out=%q err=%v, want uuid parameter is required", tool, out, err)
			}
		}
		if n := len(fake.called("alert.list")); n != 0 {
			t.Errorf("alert.list called %d times for blank uuid, want 0", n)
		}
	})
}
