package tools

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

// fakeMiddleware is a minimal TrueNAS JSON-RPC 2.0 server that records the
// methods and params it receives and answers from a canned result table.
type fakeMiddleware struct {
	mu    sync.Mutex
	calls []fakeCall
	// results overrides fakeResults per method; fallback answers methods
	// found in neither (nil means a JSON null result).
	results  map[string]interface{}
	fallback interface{}
	// handle, when set, answers a call first: a non-nil rpcErr is sent as
	// the JSON-RPC error; ok=false falls through to the tables above.
	handle func(method string, params json.RawMessage) (result interface{}, rpcErr map[string]interface{}, ok bool)
	// holdMethod, when set, delays the reply to that method until hold is
	// closed. Login is never held. held, if non-nil, is closed when the
	// first held call has been recorded, so a test can cancel at that point.
	holdMethod string
	hold       <-chan struct{}
	held       chan struct{}
	heldOnce   sync.Once
	// drop, when it returns true for a call, closes the connection
	// without replying (after handle has run), like a link going down.
	drop func(method string) bool
	// refuse rejects new connections while set.
	refuse atomic.Bool
}

type fakeCall struct {
	Method string
	Params json.RawMessage
}

var fakeResults = map[string]interface{}{
	"auth.login_ex": map[string]interface{}{"response_type": "SUCCESS"},
	"system.info":   map[string]interface{}{"hostname": "nas", "version": "25.10.0", "uptime_seconds": 100},
	// Network tools: one SLAAC interface, no pending interface changes.
	"network.configuration.config":  networkConfigFixture("", ""),
	"interface.has_pending_changes": false,
	"interface.checkin_waiting":     nil,
	"interface.query":               []interface{}{netIfaceFixture("eth0", true, nil, nil)},
	// Account write tools: the local users and groups of account_actions_test.go.
	"user.query":  localAccountUserRows(),
	"group.query": accountGroupRows(),
	// Share write tools: the shares and share ACL of share_actions_test.go.
	"sharing.smb.query":  shareFixtureSMBRows(),
	"sharing.nfs.query":  shareFixtureNFSRows(),
	"sharing.smb.getacl": shareFixtureACL(),
	// delete_user reads the SMB guest account.
	"smb.config": map[string]interface{}{"guest": "nobody"},
	// delete_dataset, update_dataset and export_pool: nothing attached.
	"pool.attachments":         []interface{}{},
	"pool.dataset.attachments": []interface{}{},
	// install_app checks that Apps has a pool selected.
	"docker.config": map[string]interface{}{"pool": "tank"},
}

func (f *fakeMiddleware) serve(w http.ResponseWriter, r *http.Request) {
	if f.refuse.Load() {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	for {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := conn.ReadJSON(&req); err != nil {
			return
		}
		f.mu.Lock()
		f.calls = append(f.calls, fakeCall{req.Method, req.Params})
		var result interface{}
		var rpcErr map[string]interface{}
		ok := false
		if f.handle != nil {
			result, rpcErr, ok = f.handle(req.Method, req.Params)
		}
		if !ok {
			result, ok = f.results[req.Method]
		}
		if !ok {
			result, ok = fakeResults[req.Method]
		}
		if !ok {
			result = f.fallback
		}
		hold := f.holdMethod != "" && req.Method == f.holdMethod && req.Method != "auth.login_ex"
		heldCh, holdCh := f.held, f.hold
		drop := f.drop != nil && f.drop(req.Method)
		f.mu.Unlock()
		if drop {
			return
		}
		if hold {
			if heldCh != nil {
				f.heldOnce.Do(func() { close(heldCh) })
			}
			if holdCh != nil {
				<-holdCh
			}
		}
		resp := map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": result}
		if rpcErr != nil {
			resp = map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "error": rpcErr}
		}
		if err := conn.WriteJSON(resp); err != nil {
			return
		}
	}
}

func (f *fakeMiddleware) called(method string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeCall
	for _, c := range f.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func newFakeClient(t *testing.T) (*truenas.Client, *fakeMiddleware) {
	return newFakeClientWith(t, nil, nil)
}

func newFakeClientWith(t *testing.T, results map[string]interface{}, fallback interface{}) (*truenas.Client, *fakeMiddleware) {
	t.Helper()
	return newFakeClientFrom(t, &fakeMiddleware{results: results, fallback: fallback})
}

// newFakeClientFrom serves fake (configured before any call) to a client.
func newFakeClientFrom(t *testing.T, fake *fakeMiddleware) (*truenas.Client, *fakeMiddleware) {
	t.Helper()
	return newFakeClientFromKey(t, fake, "1-testkey")
}

// newFakeClientFromKey is newFakeClientFrom with the given API key.
func newFakeClientFromKey(t *testing.T, fake *fakeMiddleware, apiKey string) (*truenas.Client, *fakeMiddleware) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	endpoint := "wss" + strings.TrimPrefix(srv.URL, "https") + "/api/current"
	client, err := truenas.NewClientWithOptions(endpoint, apiKey, &tls.Config{RootCAs: roots}, truenas.Options{APIUser: "svc"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return client, fake
}

// stubPlanMethod is a stand-in *Method value for handler stubs. Tests are
// not scanned by the middleware contract, so a raw string is fine here.
const stubPlanMethod = "stub.plan"

func stubToolPlan(name string) func(context.Context, *truenas.Client, map[string]interface{}) (*writePlan, error) {
	return func(_ context.Context, _ *truenas.Client, args map[string]interface{}) (*writePlan, error) {
		callArgs := withoutKeys(args, "confirm", "confirmation_token", "dry_run")
		return &writePlan{
			Tool:           name,
			Method:         stubPlanMethod,
			CallParams:     []interface{}{callArgs},
			TargetName:     identityTarget(callArgs),
			ConfirmSummary: newConfirmSummary("Confirm "+name, confirmFact("tool", name)),
		}, nil
	}
}

// stubHandlers replaces every handler with one that records its arguments
// and touches no client. Plan-backed tools get a matching stub Plan so
// confirmation tokens can be issued without a live client.
func stubHandlers(r *Registry) map[string][]map[string]interface{} {
	seen := map[string][]map[string]interface{}{}
	for name, tool := range r.tools {
		name := name
		handler := func(_ context.Context, _ *truenas.Client, args map[string]interface{}) (string, error) {
			seen[name] = append(seen[name], args)
			return `{"ok":true}`, nil
		}
		tool.Handler = handler
		if tool.Plan != nil {
			tool.Plan = stubToolPlan(name)
		}
		if tool.Execute != nil {
			tool.Execute = func(ctx context.Context, client *truenas.Client, args map[string]interface{}, _ *writePlan) (string, error) {
				return handler(ctx, client, args)
			}
		}
		r.tools[name] = tool
	}
	return seen
}

func listed(r *Registry) map[string]bool {
	names := map[string]bool{}
	for _, tool := range r.ListTools() {
		names[tool.Name] = true
	}
	return names
}

func TestEveryToolIsClassified(t *testing.T) {
	r := NewRegistry(nil, nil)
	for name := range r.tools {
		if s, ok := toolSafety[name]; !ok || s.Access == Unclassified {
			t.Errorf("tool %s has no entry in toolSafety (tools/safety.go): classify it as Read, Write or Destructive", name)
		}
	}
	for name := range toolSafety {
		if _, ok := r.tools[name]; !ok {
			t.Errorf("toolSafety lists %s, which is not registered", name)
		}
	}
}

func TestWriteToolsMatchExpectedList(t *testing.T) {
	want := map[string]Access{
		"system_reboot": Destructive, "apply_update": Destructive, "delete_boot_environment": Destructive,
		"delete_app": Destructive, "leave_directory_service": Destructive, "delete_scrub_schedule": Destructive,
		"stop_app": Destructive, "upgrade_app": Destructive, "configure_directory_service": Destructive,
		"update_app": Destructive, "run_snapshot_task": Destructive, "run_replication": Destructive,
		"download_update": Write, "install_app": Write,
		"start_app": Write, "refresh_directory_cache": Write,
		"create_dataset": Destructive, "update_dataset": Destructive, "delete_dataset": Destructive,
		"create_pool": Destructive, "export_pool": Destructive, "create_smb_share": Write, "create_nfs_share": Write,
		"create_scrub_schedule": Write, "run_scrub": Write, "dismiss_alert": Write, "restore_alert": Write,
		"create_snapshot": Write, "clone_snapshot": Write, "hold_snapshot": Write, "release_snapshot": Destructive,
		"rollback_snapshot": Destructive, "delete_snapshot": Destructive,
		"control_service": Destructive, "set_service_enabled": Write,
		"update_network_config": Destructive, "update_network_interface": Destructive,
		"checkin_network_changes": Write, "rollback_network_changes": Write,
		"create_user": Destructive, "update_user": Destructive,
		"create_group": Destructive, "update_group": Destructive,
		"delete_user": Destructive, "delete_group": Destructive,
		"update_smb_share": Destructive, "delete_smb_share": Destructive,
		"update_nfs_share": Destructive, "delete_nfs_share": Destructive,
		"set_share_acl": Destructive, "set_filesystem_acl": Destructive,
		"offline_disk": Destructive, "online_disk": Destructive, "replace_disk": Destructive,
		"upload_file": Destructive,
		"create_vm":   Destructive, "start_vm": Destructive, "stop_vm": Destructive,
		"poweroff_vm": Destructive, "restart_vm": Destructive, "reset_vm": Destructive,
		"update_vm_device": Destructive, "delete_vm_device": Destructive, "delete_vm": Destructive,
		"open_vm_console": Destructive, "send_vm_console_keys": Write, "close_vm_console": Write,
	}
	for name, s := range toolSafety {
		if got, exp := s.Access, want[name]; exp != 0 && got != exp || exp == 0 && got != Read {
			t.Errorf("%s classified %v", name, got)
		}
	}
	destructive := 0
	for _, s := range toolSafety {
		if s.Access == Destructive {
			destructive++
		}
	}
	if destructive != 49 {
		t.Errorf("%d destructive tools, want 49; update docs/safety.md and docs/full-features.md too", destructive)
	}
	for name, s := range toolSafety {
		if s.Overwrites {
			t.Errorf("%s Overwrites = true: a tool that replaces state in place is destructive (needs a confirmation token)", name)
		}
	}
}

func TestReadOnlyHidesAndRefusesWrites(t *testing.T) {
	r := NewRegistry(nil, nil)
	seen := stubHandlers(r)
	if err := r.SetPolicy(Policy{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	names := listed(r)
	for name := range r.tools {
		if readOnlyDryRunTools[name] {
			continue // listed for dry runs only: see readonly_dryrun_test.go
		}
		readOnly := safetyOf(name).Access == Read
		if names[name] != readOnly {
			t.Errorf("read-only: %s listed=%v, want %v", name, names[name], readOnly)
		}
		if readOnly {
			continue
		}
		for _, args := range []map[string]interface{}{{}, {"confirm": true}, {"confirmation_token": "x"}, {"dry_run": true}} {
			_, err := r.CallTool(t.Context(), name, args)
			if err == nil || !strings.Contains(err.Error(), "read-only mode") {
				t.Errorf("read-only: CallTool(%s, %v) err = %v, want read-only refusal", name, args, err)
			}
		}
		if len(seen[name]) > 0 {
			t.Errorf("read-only: handler for %s ran", name)
		}
	}
	if _, err := r.CallTool(t.Context(), "query_pools", nil); err != nil {
		t.Errorf("read-only: read tool refused: %v", err)
	}
}

func TestAllowAndDenyLists(t *testing.T) {
	r := NewRegistry(nil, nil)
	stubHandlers(r)
	if err := r.SetPolicy(Policy{Allow: []string{"query_pools", "create_dataset"}}); err != nil {
		t.Fatal(err)
	}
	if names := listed(r); len(names) != 2 || !names["query_pools"] || !names["create_dataset"] {
		t.Errorf("allowlist exposed %v", names)
	}
	if _, err := r.CallTool(t.Context(), "create_dataset", map[string]interface{}{"name": "tank/x"}); err != nil {
		t.Errorf("allowed tool refused: %v", err)
	}
	if _, err := r.CallTool(t.Context(), "query_apps", nil); err == nil || !strings.Contains(err.Error(), "--allow-tools") {
		t.Errorf("unlisted tool: err = %v", err)
	}

	if err := r.SetPolicy(Policy{Deny: []string{"system_reboot"}}); err != nil {
		t.Fatal(err)
	}
	if listed(r)["system_reboot"] || !listed(r)["query_pools"] {
		t.Error("deny list not applied to tools/list")
	}
	if _, err := r.CallTool(t.Context(), "system_reboot", map[string]interface{}{"confirm": true}); err == nil {
		t.Error("denied tool was callable")
	}

	for _, p := range []Policy{
		{Allow: []string{"query_pools", "no_such_tool"}},
		{Deny: []string{"bogus"}},
		{ReadOnly: true, Allow: []string{"delete_app"}},
	} {
		if err := r.SetPolicy(p); err == nil {
			t.Errorf("SetPolicy(%+v) accepted", p)
		}
	}
}

func TestDestructiveToolsRequireToken(t *testing.T) {
	r := NewRegistry(nil, nil)
	seen := stubHandlers(r)
	for name := range r.tools {
		if safetyOf(name).Access != Destructive {
			continue
		}
		args := minimalArgs(r.tools[name])
		if hasParam(r.tools[name], "app_name") {
			args["app_name"] = "plex"
		}
		out, err := r.CallTool(t.Context(), name, args)
		if err != nil {
			t.Fatalf("%s without confirm: %v", name, err)
		}
		var reply map[string]interface{}
		if err := json.Unmarshal([]byte(out), &reply); err != nil || reply["status"] != "confirmation_required" || reply["preview"] == nil {
			t.Errorf("%s without confirm returned %s", name, out)
		}
		if calls := seen[name]; len(calls) != 1 || calls[0]["dry_run"] != true {
			t.Errorf("%s without confirm: handler calls %v, want one dry run", name, calls)
		}
		if _, ok := args["dry_run"]; ok {
			t.Errorf("%s: preview mutated the caller's arguments", name)
		}

		withFlag := func(flag string) map[string]interface{} {
			a := minimalArgs(r.tools[name])
			a[flag] = true
			return a
		}
		if _, err := r.CallTool(t.Context(), name, withFlag("dry_run")); err != nil {
			t.Errorf("%s dry run: %v", name, err)
		}
		// The legacy confirm flag only previews.
		if _, err := r.CallTool(t.Context(), name, withFlag("confirm")); err != nil {
			t.Errorf("%s with confirm: %v", name, err)
		}
		if _, err := r.CallTool(t.Context(), name, approve(t, r, name, minimalArgs(r.tools[name]))); err != nil {
			t.Errorf("%s with a token: %v", name, err)
		}
		calls := seen[name]
		if len(calls) != 4 || calls[1]["dry_run"] != true || calls[2]["dry_run"] != true || calls[3]["dry_run"] != nil ||
			calls[3]["confirm"] != nil || calls[3]["confirmation_token"] != nil {
			t.Errorf("%s: handler calls %v", name, calls)
		}
	}
	// Write tools that are not destructive run without a token.
	if _, err := r.CallTool(t.Context(), "create_smb_share", map[string]interface{}{"name": "docs", "path": "/mnt/tank/docs"}); err != nil || len(seen["create_smb_share"]) != 1 {
		t.Errorf("create_smb_share gated: %v", err)
	}
}

func TestSystemRebootAgainstFakeTrueNAS(t *testing.T) {
	client, fake := newFakeClient(t)
	r := NewRegistry(client, nil)

	out, err := r.CallTool(t.Context(), "system_reboot", map[string]interface{}{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "confirmation_required") || !strings.Contains(out, `"hostname": "nas"`) {
		t.Errorf("unconfirmed reboot reply: %s", out)
	}
	if _, err := r.CallTool(t.Context(), "system_reboot", map[string]interface{}{"dry_run": true}); err != nil {
		t.Fatal(err)
	}
	if calls := fake.called("system.reboot"); len(calls) != 0 {
		t.Fatalf("system.reboot sent without confirm: %v", calls)
	}

	if _, err := r.CallTool(t.Context(), "system_reboot", approve(t, r, "system_reboot", map[string]interface{}{"delay": float64(30)})); err != nil {
		t.Fatal(err)
	}
	calls := fake.called("system.reboot")
	if len(calls) != 1 {
		t.Fatalf("system.reboot calls = %d, want 1", len(calls))
	}
	var params []interface{}
	if err := json.Unmarshal(calls[0].Params, &params); err != nil || len(params) != 2 {
		t.Fatalf("system.reboot params = %s", calls[0].Params)
	}
	if opts, _ := params[1].(map[string]interface{}); opts["delay"] != float64(30) {
		t.Errorf("system.reboot options = %v, want delay 30", params[1])
	}

	for _, d := range []interface{}{-1.0, 86401.0, 1e12, 1.5, "60", true} {
		if _, err := r.CallTool(t.Context(), "system_reboot", map[string]interface{}{"confirm": true, "delay": d}); err == nil {
			t.Errorf("delay %v accepted", d)
		}
	}
	if n := len(fake.called("system.reboot")); n != 1 {
		t.Errorf("system.reboot calls = %d after invalid delays, want 1", n)
	}
	if props := r.tools["system_reboot"].Definition.InputSchema["properties"].(map[string]interface{}); props["delay"].(map[string]interface{})["maximum"] != maxRebootDelay {
		t.Error("delay schema has no maximum")
	}
}

func TestAnnotationsPresent(t *testing.T) {
	r := NewRegistry(nil, nil)
	for _, tool := range r.ListTools() {
		a := tool.Annotations
		if a == nil {
			t.Errorf("%s has no annotations", tool.Name)
			continue
		}
		s := safetyOf(tool.Name)
		if a.ReadOnlyHint != (s.Access == Read) || a.DestructiveHint != (s.Access == Destructive || s.Overwrites) || a.OpenWorldHint != s.OpenWorld || a.OpenWorldHint != (tool.Name == "upload_file") {
			t.Errorf("%s annotations %+v do not match %v", tool.Name, *a, s.Access)
		}
		props := tool.InputSchema["properties"].(map[string]interface{})
		if _, ok := props["confirmation_token"]; ok != (s.Access == Destructive || confirmWhen[tool.Name] != nil) {
			t.Errorf("%s: confirmation_token parameter present=%v", tool.Name, ok)
		}
		if _, ok := props["confirm"]; ok {
			t.Errorf("%s still declares confirm", tool.Name)
		}
		if s.Access == Destructive {
			if _, ok := props["dry_run"]; !ok {
				t.Errorf("destructive tool %s has no dry_run", tool.Name)
			}
		}
	}

	// update_app replaces config in place and restarts the app: destructive.
	if a := r.tools["update_app"].Definition.Annotations; !a.DestructiveHint || safetyOf("update_app").Access != Destructive {
		t.Error("update_app: not destructive")
	}

	// destructiveHint defaults to true in the spec, so false must be sent.
	data, _ := json.Marshal(r.tools["create_smb_share"].Definition)
	if !strings.Contains(string(data), `"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}`) {
		t.Errorf("create_smb_share JSON: %s", data)
	}
}

func TestConfirmAndDryRunMustBeBooleans(t *testing.T) {
	r := NewRegistry(nil, nil)
	seen := stubHandlers(r)
	for _, v := range []interface{}{"true", 1.0, nil, []interface{}{true}, map[string]interface{}{"x": true}} {
		for _, key := range []string{"confirm", "dry_run"} {
			out, err := r.CallTool(t.Context(), "delete_app", map[string]interface{}{"app_name": "plex", key: v})
			if err == nil || !strings.Contains(err.Error(), key+" must be a JSON boolean") || !strings.Contains(err.Error(), "nothing was executed") {
				t.Errorf("%s=%#v: out=%s err=%v, want invalid %s", key, v, out, err, key)
			}
		}
	}
	if len(seen["delete_app"]) != 0 {
		t.Errorf("delete_app handler ran: %v", seen["delete_app"])
	}
}

func TestDryRunOnlyCountsWhereDeclared(t *testing.T) {
	r := NewRegistry(nil, nil)
	ran := 0
	// Unclassified, so treated as destructive, and without a dry_run param.
	// The schema is permissive so that argument validation lets dry_run
	// through and the confirmation gate itself is what is tested.
	r.tools["test_unclassified"] = Tool{
		Definition: mcp.Tool{Name: "test_unclassified", InputSchema: map[string]interface{}{"type": "object", "additionalProperties": true}},
		Handler: func(context.Context, *truenas.Client, map[string]interface{}) (string, error) {
			ran++
			return "done", nil
		},
	}
	out, err := r.CallTool(t.Context(), "test_unclassified", map[string]interface{}{"dry_run": true})
	if err != nil || !strings.Contains(out, "confirmation_required") || ran != 0 {
		t.Errorf("dry_run bypassed the gate: out=%s err=%v ran=%d", out, err, ran)
	}
	if out, err := r.CallTool(t.Context(), "test_unclassified", map[string]interface{}{"confirm": true}); err != nil || ran != 0 || !strings.Contains(out, "confirmation_required") {
		t.Errorf("confirm: out=%s err=%v ran=%d", out, err, ran)
	}
	if _, err := r.CallTool(t.Context(), "test_unclassified", approve(t, r, "test_unclassified", nil)); err != nil || ran != 1 {
		t.Errorf("token: err=%v ran=%d", err, ran)
	}
}

func TestPreviewFailureDoesNotInviteConfirm(t *testing.T) {
	r := NewRegistry(nil, nil)
	tool := r.tools["delete_app"]
	tool.Handler = func(context.Context, *truenas.Client, map[string]interface{}) (string, error) {
		return "", fmt.Errorf("app not found: plex")
	}
	tool.Plan = stubToolPlan("delete_app")
	r.tools["delete_app"] = tool
	_, err := r.CallTool(t.Context(), "delete_app", map[string]interface{}{"app_name": "plex"})
	if err == nil || !strings.Contains(err.Error(), "Preview failed: app not found: plex. Resolve this before confirming") ||
		!strings.Contains(err.Error(), "NOT executed") {
		t.Errorf("preview failure error = %v", err)
	}
}

func TestCallToolRecoversFromPanics(t *testing.T) {
	r := NewRegistry(nil, nil)
	tool := r.tools["query_pools"]
	tool.Handler = func(context.Context, *truenas.Client, map[string]interface{}) (string, error) {
		var m map[string]interface{}
		return m["x"].(string), nil
	}
	r.tools["query_pools"] = tool
	_, err := r.CallTool(t.Context(), "query_pools", nil)
	if err == nil || !strings.Contains(err.Error(), "internal error in tool query_pools") {
		t.Errorf("err = %v", err)
	}
}

// TestDestructiveDryRunsAgainstFakeTrueNAS runs every destructive tool's real
// preview (no stubs) with missing, malformed and plausible arguments against
// a fake middleware that returns well-formed, null and malformed results.
// Nothing may panic, and only query methods may reach the middleware.
func TestDestructiveDryRunsAgainstFakeTrueNAS(t *testing.T) {
	valid := map[string]map[string]interface{}{
		"system_reboot":           {"delay": 60.0},
		"apply_update":            {"reboot": true},
		"delete_boot_environment": {"id": "25.04.1"},
		"delete_app":              {"app_name": "plex", "remove_images": true},
		"stop_app":                {"app_name": "plex"},
		"upgrade_app":             {"app_name": "plex", "version": "2.0.0", "snapshot_hostpaths": false},
		"leave_directory_service": {
			"credential": map[string]interface{}{"credential_type": "KERBEROS_USER", "username": "admin", "password": "pw"},
		},
		"delete_scrub_schedule": {"id": 1.0},
		"configure_directory_service": {
			"service_type": "ACTIVEDIRECTORY", "enable": true,
			"credential":    map[string]interface{}{"credential_type": "KERBEROS_USER", "username": "admin", "password": "pw"},
			"configuration": map[string]interface{}{"domain": "example.com", "hostname": "nas"},
		},
		"open_vm_console": {"id": 1.0},
		"delete_dataset":  {"name": "tank/data"},
		"update_dataset":  {"name": "tank/data", "compression": "LZ4"},
		"export_pool":     {"pool": "tank"},
	}
	modes := []struct {
		name     string
		results  map[string]interface{}
		fallback interface{}
	}{
		{"null results", nil, nil},
		// An enabled directory service, so leave_directory_service and
		// configure_directory_service previews run past their pre-checks.
		{"directory service enabled", map[string]interface{}{
			"directoryservices.status": map[string]interface{}{"type": "ACTIVEDIRECTORY", "status": "HEALTHY", "status_msg": nil},
		}, nil},
		{"null version", map[string]interface{}{"system.info": map[string]interface{}{"hostname": "nas", "version": nil}}, nil},
		{"missing version", map[string]interface{}{"system.info": map[string]interface{}{}}, nil},
		{"numeric version", map[string]interface{}{"system.info": map[string]interface{}{"version": 42}}, nil},
		{"object version", map[string]interface{}{"system.info": map[string]interface{}{"version": map[string]interface{}{"a": 1}}}, nil},
		{"string system.info", map[string]interface{}{"system.info": "garbage"}, "garbage"},
		{"list of numbers", nil, []interface{}{42, nil}},
		{"list of empty objects", nil, []interface{}{map[string]interface{}{}}},
		{"empty list", nil, []interface{}{}},
		{"empty object", nil, map[string]interface{}{}},
		// A well-formed boot environment list, so delete_boot_environment's
		// preview gets past its lookup instead of stopping at "not found".
		// If its handler stopped honouring dry_run, boot.environment.destroy
		// would reach the fake and the query-only check below would fail.
		{"plausible boot environments", map[string]interface{}{
			"boot.environment.query": []interface{}{map[string]interface{}{"id": "25.04.1", "active": false, "activated": false, "keep": false}},
		}, nil},
		{"object of wrong types", nil, map[string]interface{}{
			"config": 1, "schedule": "x", "state": 3, "name": 4, "version": nil, "enable": "yes",
			"service_type": 5, "status": []interface{}{1}, "active": "no", "activated": 1,
		}},
	}
	allowed := func(method string) bool {
		for _, suffix := range []string{".query", ".info", ".status", ".config", ".list", ".login_ex", ".get_instance", "upgrade_summary", ".pool_choices", ".available", ".get_app_details", ".get_state", ".details", ".get_jobs", ".me"} {
			if strings.HasSuffix(method, suffix) {
				return true
			}
		}
		return false
	}
	for _, mode := range modes {
		mode := mode
		t.Run(mode.name, func(t *testing.T) {
			client, fake := newFakeClientWith(t, mode.results, mode.fallback)
			r := NewRegistry(client, nil)
			for name, tool := range r.tools {
				if safetyOf(name).Access != Destructive {
					continue
				}
				argSets := []map[string]interface{}{nil, {}, valid[name]}
				if name == "configure_directory_service" {
					// Schema-conformant LDAP, and arguments in the old (handler-only) names.
					argSets = append(argSets,
						map[string]interface{}{
							"service_type": "LDAP", "enable": false,
							"credential":    map[string]interface{}{"credential_type": "LDAP_PLAIN", "binddn": "cn=a,dc=x", "bindpw": "pw"},
							"configuration": map[string]interface{}{"server_urls": []interface{}{"ldaps://ldap"}, "basedn": "dc=x"},
						},
						map[string]interface{}{"type": "activedirectory", "domain": "example.com", "enable": false})
				}
				props, _ := tool.Definition.InputSchema["properties"].(map[string]interface{})
				for _, bad := range []interface{}{nil, "x", -1.5, true, []interface{}{1}, map[string]interface{}{"a": 1}} {
					args := map[string]interface{}{}
					for p := range props {
						if p != "confirm" && p != "dry_run" {
							args[p] = bad
						}
					}
					argSets = append(argSets, args)
				}
				for _, args := range argSets {
					for _, extra := range []map[string]interface{}{{}, {"dry_run": true}} {
						call := map[string]interface{}{}
						for k, v := range args {
							call[k] = v
						}
						for k, v := range extra {
							call[k] = v
						}
						out, err := r.CallTool(t.Context(), name, call)
						if err != nil && strings.Contains(err.Error(), "internal error") {
							t.Errorf("%s(%v) panicked", name, call)
						}
						if err == nil && len(extra) == 0 && !strings.Contains(out, "confirmation_required") {
							t.Errorf("%s(%v) without confirm returned %s", name, call, out)
						}
					}
				}
			}
			fake.mu.Lock()
			defer fake.mu.Unlock()
			for _, c := range fake.calls {
				if !allowed(c.Method) {
					t.Errorf("preview sent non-query method %s", c.Method)
				}
			}
		})
	}
}

// TestDeleteBootEnvironmentDryRunAgainstFakeTrueNAS drives delete_boot_environment
// past its lookup, so the dry-run path itself is exercised: a preview (explicit
// dry_run or no confirm) never sends boot.environment.destroy, while a
// confirmed call does.
func TestDeleteBootEnvironmentDryRunAgainstFakeTrueNAS(t *testing.T) {
	bootEnvs := []interface{}{
		map[string]interface{}{"id": "25.04.1", "active": false, "activated": false, "keep": false, "used_bytes": 1048576.0},
		map[string]interface{}{"id": "running", "active": true, "activated": false, "keep": false},
		map[string]interface{}{"id": "protected", "active": false, "activated": false, "keep": true},
	}
	client, fake := newFakeClientWith(t, map[string]interface{}{"boot.environment.query": bootEnvs}, nil)
	r := NewRegistry(client, nil)

	// Previews: explicit dry_run and the default unconfirmed call.
	for _, args := range []map[string]interface{}{
		{"id": "25.04.1", "dry_run": true},
		{"id": "25.04.1"},
	} {
		out, err := r.CallTool(t.Context(), "delete_boot_environment", args)
		if err != nil {
			t.Fatalf("delete_boot_environment(%v): %v", args, err)
		}
		for _, want := range []string{`"tool": "delete_boot_environment"`, "Delete boot environment '25.04.1'", "PERMANENT", `"deletion_allowed": true`} {
			if !strings.Contains(out, want) {
				t.Errorf("delete_boot_environment(%v) preview lacks %q:\n%s", args, want, out)
			}
		}
	}
	if calls := fake.called("boot.environment.destroy"); len(calls) != 0 {
		t.Fatalf("a preview sent boot.environment.destroy: %v", calls)
	}

	// Boot environments that cannot be deleted are reported as blocked in
	// the preview, with no planned action.
	for id, want := range map[string]string{"running": "currently running", "protected": "keep flag is set"} {
		out, err := r.CallTool(t.Context(), "delete_boot_environment", map[string]interface{}{"id": id, "dry_run": true})
		if err == nil {
			t.Fatalf("delete_boot_environment(%s) blocked dry run returned no error:\n%s", id, out)
		}
		var reply *mcp.ReplyError
		if !errors.As(err, &reply) {
			t.Fatalf("delete_boot_environment(%s): want a ReplyError, got %T %v", id, err, err)
		}
		body := reply.Reply
		var env struct {
			Status  string `json:"status"`
			Preview struct {
				Status  string   `json:"status"`
				Blocked []string `json:"blocked"`
			} `json:"preview"`
		}
		if err := json.Unmarshal([]byte(body), &env); err != nil {
			t.Fatalf("delete_boot_environment(%s) preview is not JSON: %v\n%s", id, err, body)
		}
		found := false
		for _, b := range env.Preview.Blocked {
			if strings.Contains(b, want) {
				found = true
			}
		}
		if env.Status != "blocked" || env.Preview.Status != "blocked" || !found || !strings.Contains(body, `"deletion_allowed": false`) || strings.Contains(body, "Delete boot environment") {
			t.Errorf("delete_boot_environment(%s) preview:\n%s", id, body)
		}
	}
	if calls := fake.called("boot.environment.destroy"); len(calls) != 0 {
		t.Fatalf("a preview sent boot.environment.destroy: %v", calls)
	}

	// Confirmed: the real handler runs and destroys exactly that environment.
	if _, err := r.CallTool(t.Context(), "delete_boot_environment", approve(t, r, "delete_boot_environment", map[string]interface{}{"id": "25.04.1"})); err != nil {
		t.Fatal(err)
	}
	calls := fake.called("boot.environment.destroy")
	if len(calls) != 1 || !strings.Contains(string(calls[0].Params), `"25.04.1"`) {
		t.Fatalf("boot.environment.destroy calls = %v, want one for 25.04.1", calls)
	}
}

// TestDeleteBootEnvironmentConfirmedRefusesProtected checks that a confirmed
// delete_boot_environment (one carrying a valid token) still refuses the
// running, the next-boot and the protected boot environment, and never sends
// boot.environment.destroy.
func TestDeleteBootEnvironmentConfirmedRefusesProtected(t *testing.T) {
	bootEnvs := []interface{}{
		map[string]interface{}{"id": "running", "active": true, "activated": false, "keep": false},
		map[string]interface{}{"id": "next-boot", "active": false, "activated": true, "keep": false},
		map[string]interface{}{"id": "protected", "active": false, "activated": false, "keep": true},
		map[string]interface{}{"id": "running-minimal", "active": true},
	}
	client, fake := newFakeClientWith(t, map[string]interface{}{"boot.environment.query": bootEnvs}, nil)
	r := NewRegistry(client, nil)

	for id, want := range map[string]string{
		"running":         "currently running",
		"next-boot":       "will boot on next restart",
		"protected":       "keep flag is set",
		"running-minimal": "currently running",
	} {
		_, err := r.CallTool(t.Context(), "delete_boot_environment", approve(t, r, "delete_boot_environment", map[string]interface{}{"id": id}))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("confirmed delete of %q: err = %v, want an error containing %q", id, err, want)
		}
	}
	if calls := fake.called("boot.environment.destroy"); len(calls) != 0 {
		t.Fatalf("a refused delete sent boot.environment.destroy: %v", calls)
	}
}

func TestConfirmationTokenPathRequiresConfirmSummary(t *testing.T) {
	client, _ := newFakeClient(t)
	r := NewRegistry(client, nil)
	args := map[string]interface{}{"delay": float64(30)}
	callArgs := withoutKeys(args, "confirm", "confirmation_token", "dry_run")
	plan := &writePlan{
		Tool:       "system_reboot",
		Method:     stubPlanMethod,
		CallParams: []interface{}{callArgs},
		TargetName: identityTarget(callArgs),
	}
	executed := false
	tool := r.tools["system_reboot"]
	tool.Plan = func(context.Context, *truenas.Client, map[string]interface{}) (*writePlan, error) {
		return plan, nil
	}
	tool.Handler = func(context.Context, *truenas.Client, map[string]interface{}) (string, error) {
		return `{"ok":true}`, nil
	}
	tool.Execute = func(context.Context, *truenas.Client, map[string]interface{}, *writePlan) (string, error) {
		executed = true
		return `{"ok":true}`, nil
	}
	r.tools["system_reboot"] = tool

	t.Run("preview issues no token", func(t *testing.T) {
		out, err := r.CallTool(t.Context(), "system_reboot", args)
		if err == nil {
			t.Fatalf("missing ConfirmSummary issued a preview: %s", out)
		}
		if !strings.Contains(err.Error(), "missing confirmation summary") || !strings.Contains(err.Error(), "nothing was executed") {
			t.Errorf("error %q, want missing confirmation summary and nothing was executed", err)
		}
		combined := out
		if err != nil {
			combined += err.Error()
		}
		if tok := replyToken(t, out); tok != "" {
			t.Errorf("issued confirmation_token %q with a missing summary", tok)
		}
		if strings.Contains(combined, "confirmation_token") {
			t.Errorf("reply mentioned a confirmation_token with a missing summary: %s", combined)
		}
		if executed {
			t.Error("executed the tool without a confirmation summary")
		}
	})

	t.Run("redeemed token does not execute", func(t *testing.T) {
		executed = false
		argsHash, err := confirmationArgsHash(args)
		if err != nil {
			t.Fatal(err)
		}
		planHash, err := plan.planHash()
		if err != nil {
			t.Fatal(err)
		}
		tok, err := r.confirmTokens.issueWithPlan("system_reboot", argsHash, planHash)
		if err != nil {
			t.Fatal(err)
		}
		out, err := r.CallTool(t.Context(), "system_reboot", tokenArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil {
			t.Fatalf("missing ConfirmSummary executed with a planted token: %s", out)
		}
		if !strings.Contains(err.Error(), "missing confirmation summary") {
			t.Errorf("error %q, want missing confirmation summary", err)
		}
		if executed {
			t.Error("token path executed without a confirmation summary")
		}
	})
}
