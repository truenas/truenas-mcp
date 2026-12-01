package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/truenas/truenas-mcp/mcp"
)

// dry_run=true never executes, even when the call also carries an accepted
// elicitation response with a valid handle from an earlier prompt for the
// same tool and arguments, in a session that does not declare form support.
func TestDryRunWithAcceptedElicitationResponseDoesNotExecute(t *testing.T) {
	r, seen, _ := clockedRegistry(t)
	args := map[string]interface{}{"app_name": "plex"}

	_, prompt, err := elicitReply(t, r, "stop_app", args, formElicit())
	if err != nil || prompt == nil || prompt.State == "" {
		t.Fatalf("prompt: prompt=%+v err=%v", prompt, err)
	}

	accepted := mcp.Elicitation{
		SupportsForm: false,
		RequestState: prompt.State,
		HasResponse:  true,
		Action:       "accept",
		Approved:     true,
	}
	dryArgs := map[string]interface{}{"app_name": "plex", "dry_run": true}
	out, prompt2, err := elicitReply(t, r, "stop_app", dryArgs, accepted)
	if err != nil || prompt2 != nil {
		t.Fatalf("dry run with an accepted response: out=%q prompt=%+v err=%v", out, prompt2, err)
	}
	if n := realCalls(seen["stop_app"]); n != 0 {
		t.Fatalf("stop_app ran %d real calls on a dry run carrying an accepted response, want 0", n)
	}
	if m := decode(t, out); m["executed"] != false || m["dry_run"] != true {
		t.Errorf("dry run reply = %s; want executed=false and dry_run=true", out)
	}

	// The same with a form-capable session: still a preview only.
	accepted.SupportsForm = true
	if _, _, err := elicitReply(t, r, "stop_app", dryArgs, accepted); err != nil {
		t.Fatalf("form-capable dry run with an accepted response: %v", err)
	}
	if n := realCalls(seen["stop_app"]); n != 0 {
		t.Fatalf("stop_app ran %d real calls, want 0", n)
	}

	// The prompt was not redeemed by the dry runs: accepting it for real
	// executes once.
	if _, _, err := elicitReply(t, r, "stop_app", args, acceptElicit(prompt.State)); err != nil {
		t.Fatalf("accept after the dry runs: %v", err)
	}
	if n := realCalls(seen["stop_app"]); n != 1 {
		t.Errorf("stop_app ran %d times after accept, want 1", n)
	}
}

// Under --require-human-confirm a dry run never mints a confirmation token,
// with or without a supplied token, and never executes.
func TestDryRunUnderRequireHumanConfirmIssuesNoToken(t *testing.T) {
	r, seen, _ := clockedRegistry(t)
	args := map[string]interface{}{"app_name": "plex"}
	valid := previewToken(t, r, "stop_app", args)
	if err := r.SetPolicy(Policy{RequireHumanConfirm: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		token interface{}
	}{
		{"no token", nil},
		{"bogus token", "bogus"},
		{"valid token", valid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			callArgs := map[string]interface{}{"app_name": "plex", "dry_run": true}
			if tc.token != nil {
				callArgs["confirmation_token"] = tc.token
			}
			for _, e := range []mcp.Elicitation{{}, formElicit()} {
				out, prompt, err := elicitReply(t, r, "stop_app", callArgs, e)
				if err != nil || prompt != nil {
					t.Fatalf("form=%v: out=%q prompt=%+v err=%v; want a preview", e.SupportsForm, out, prompt, err)
				}
				if tok := replyToken(t, out); tok != "" {
					t.Errorf("form=%v: dry run under --require-human-confirm issued a token: %s", e.SupportsForm, out)
				}
				hasNote := strings.Contains(out, "confirmation_token_note")
				if hasNote != (tc.token != nil) {
					t.Errorf("form=%v: confirmation_token_note present=%v, want %v: %s", e.SupportsForm, hasNote, tc.token != nil, out)
				}
				if hasNote {
					note, _ := decode(t, out)["confirmation_token_note"].(string)
					if strings.Contains(note, "redeemed later") || !strings.Contains(note, "never redeemed") {
						t.Errorf("form=%v: note under --require-human-confirm = %q; want it to say tokens are never redeemed, not that one can be redeemed later", e.SupportsForm, note)
					}
				}
			}
			if n := realCalls(seen["stop_app"]); n != 0 {
				t.Errorf("stop_app ran %d real calls, want 0", n)
			}
		})
	}
}

// A confirmation_token sent with dry_run=true is ignored, and the reply says
// so; the token is not consumed and still redeems afterwards.
func TestDryRunReportsIgnoredToken(t *testing.T) {
	r, seen, _ := clockedRegistry(t)
	args := map[string]interface{}{"app_name": "plex"}
	valid := previewToken(t, r, "stop_app", args)

	for _, tok := range []string{valid, "bogus"} {
		out, err := r.CallTool(t.Context(), "stop_app", map[string]interface{}{"app_name": "plex", "dry_run": true, "confirmation_token": tok})
		if err != nil {
			t.Fatalf("dry run with token: %v", err)
		}
		m := decode(t, out)
		note, _ := m["confirmation_token_note"].(string)
		if !strings.Contains(note, "not used because dry_run was set") || !strings.Contains(note, "neither checked nor consumed") ||
			!strings.Contains(note, "redeemed later") {
			t.Errorf("confirmation_token_note = %q; want it to say the token was not used because of dry_run: %s", note, out)
		}
		if m["executed"] != false || replyToken(t, out) == "" {
			t.Errorf("dry run reply = %s; want executed=false and a fresh token", out)
		}
	}
	// Without a token there is no note.
	out, err := r.CallTool(t.Context(), "stop_app", map[string]interface{}{"app_name": "plex", "dry_run": true})
	if err != nil || strings.Contains(out, "confirmation_token_note") {
		t.Errorf("dry run without a token: out=%s err=%v; want no note", out, err)
	}
	if n := realCalls(seen["stop_app"]); n != 0 {
		t.Fatalf("stop_app ran %d real calls during dry runs, want 0", n)
	}
	if _, err := r.CallTool(t.Context(), "stop_app", tokenArgs(args, map[string]interface{}{"confirmation_token": valid})); err != nil {
		t.Fatalf("token passed alongside dry_run did not redeem afterwards: %v", err)
	}
	if n := realCalls(seen["stop_app"]); n != 1 {
		t.Errorf("stop_app ran %d times, want 1", n)
	}

	// A non-JSON preview gets the note appended as text.
	if got := withDryRunTokenNote("plain preview", dryRunTokenNote); !strings.HasPrefix(got, "plain preview") || !strings.Contains(got, dryRunTokenNote) {
		t.Errorf("withDryRunTokenNote(text) = %q", got)
	}
	// Numbers in a JSON preview survive unchanged.
	if got := withDryRunTokenNote(`{"size":12345678901234567}`, dryRunTokenNote); !strings.Contains(got, "12345678901234567") {
		t.Errorf("withDryRunTokenNote changed a large number: %s", got)
	}
}

// pagingSnapshotFake serves pool.snapshot.query like the middleware: rows
// sorted by order_by, then offset and limit. count answers with the total,
// or fails when countFails is set.
func pagingSnapshotFake(t *testing.T, snaps []interface{}, countFails bool, calls *[]map[string]interface{}) *fakeMiddleware {
	return &fakeMiddleware{
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method != "pool.snapshot.query" {
				return nil, nil, false
			}
			_, opts := parseQueryParams(t, params)
			if calls != nil {
				*calls = append(*calls, opts)
			}
			if opts["count"] == true {
				if countFails {
					return nil, map[string]interface{}{"code": -32000, "message": "simulated count error"}, true
				}
				return float64(len(snaps)), nil, true
			}
			return applyQueryPage(snaps, opts), nil, true
		},
	}
}

func pagingSnapshots(n int, held func(i int) bool) []interface{} {
	snaps := make([]interface{}, 0, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("auto-2026-11-%02d", i+1)
		holds := map[string]interface{}{}
		if held != nil && held(i) {
			holds["truenas"] = 1.0
		}
		snaps = append(snaps, map[string]interface{}{
			"id": "tank/data@" + name, "name": "tank/data@" + name,
			"dataset": "tank/data", "pool": "tank", "snapshot_name": name,
			"holds": holds,
		})
	}
	return snaps
}

func pagedSnapshotNames(t *testing.T, resp map[string]interface{}) []string {
	t.Helper()
	list, _ := resp["snapshots"].([]interface{})
	names := make([]string, 0, len(list))
	for _, raw := range list {
		m, _ := raw.(map[string]interface{})
		name, _ := m["snapshot_name"].(string)
		names = append(names, name)
	}
	return names
}

func TestQuerySnapshotsPagingBoundaries(t *testing.T) {
	snaps := pagingSnapshots(5, nil) // name desc: 05, 04, 03, 02, 01

	call := func(t *testing.T, countFails bool, args map[string]interface{}) map[string]interface{} {
		t.Helper()
		client, _ := newFakeClientFrom(t, pagingSnapshotFake(t, snaps, countFails, nil))
		out, err := NewRegistry(client, nil).CallTool(t.Context(), "query_snapshots", args)
		if err != nil {
			t.Fatalf("query_snapshots %v: %v", args, err)
		}
		return decode(t, out)
	}

	t.Run("next_offset on a later truncated page", func(t *testing.T) {
		resp := call(t, false, map[string]interface{}{"offset": 1.0, "limit": 2.0})
		if resp["truncated"] != true || resp["next_offset"] != 3.0 || resp["returned_count"] != 2.0 || resp["total_count"] != 5.0 {
			t.Errorf("page = truncated:%v next:%v returned:%v total:%v, want true/3/2/5", resp["truncated"], resp["next_offset"], resp["returned_count"], resp["total_count"])
		}
		if got := fmt.Sprint(pagedSnapshotNames(t, resp)); got != "[auto-2026-11-04 auto-2026-11-03]" {
			t.Errorf("page rows = %s", got)
		}
	})

	t.Run("exact last page is not truncated", func(t *testing.T) {
		resp := call(t, false, map[string]interface{}{"offset": 3.0, "limit": 2.0})
		if resp["truncated"] != false || resp["returned_count"] != 2.0 || resp["total_count"] != 5.0 {
			t.Errorf("last page = truncated:%v returned:%v total:%v, want false/2/5", resp["truncated"], resp["returned_count"], resp["total_count"])
		}
		if _, ok := resp["next_offset"]; ok {
			t.Errorf("exact last page has next_offset %v", resp["next_offset"])
		}
	})

	t.Run("total with an offset on a short page", func(t *testing.T) {
		resp := call(t, false, map[string]interface{}{"offset": 3.0, "limit": 10.0})
		if resp["total_count"] != 5.0 || resp["total_snapshots"] != 5.0 || resp["returned_count"] != 2.0 || resp["truncated"] != false {
			t.Errorf("short page = total:%v returned:%v truncated:%v, want 5/2/false", resp["total_count"], resp["returned_count"], resp["truncated"])
		}
	})

	t.Run("failed count lookup on a full page", func(t *testing.T) {
		resp := call(t, true, map[string]interface{}{"limit": 2.0})
		if resp["truncated"] != true || resp["next_offset"] != 2.0 {
			t.Errorf("full page with unknown total = truncated:%v next:%v, want true/2", resp["truncated"], resp["next_offset"])
		}
		if _, ok := resp["total_count"]; ok {
			t.Errorf("total_count %v reported although the count failed", resp["total_count"])
		}
		if note, _ := resp["note"].(string); !strings.Contains(note, "unknown") {
			t.Errorf("note = %q, want the unknown-total note", note)
		}
	})

	t.Run("holds_only honours offset", func(t *testing.T) {
		held := pagingSnapshots(6, func(i int) bool { return i%2 == 0 }) // held: 05, 03, 01
		client, _ := newFakeClientFrom(t, pagingSnapshotFake(t, held, false, nil))
		r := NewRegistry(client, nil)
		var pages []string
		for _, off := range []float64{0, 1, 2} {
			out, err := r.CallTool(t.Context(), "query_snapshots", map[string]interface{}{"holds_only": true, "limit": 1.0, "offset": off})
			if err != nil {
				t.Fatal(err)
			}
			pages = append(pages, pagedSnapshotNames(t, decode(t, out))...)
		}
		if got := fmt.Sprint(pages); got != "[auto-2026-11-05 auto-2026-11-03 auto-2026-11-01]" {
			t.Errorf("holds_only pages = %s, want each held snapshot once, in order", got)
		}
	})
}

func TestQueryDatasetsNextOffsetOnLaterPage(t *testing.T) {
	rows := sampleDatasets()
	fake := &fakeMiddleware{handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
		if method != "pool.dataset.query" {
			return nil, nil, false
		}
		return datasetQueryLikeMiddleware(t, params, rows), nil, true
	}}
	r := queryFilterRegistry(t, fake)
	out, err := r.CallTool(t.Context(), "query_datasets", map[string]interface{}{"offset": 1.0, "limit": 1.0, "order_by": "name"})
	if err != nil {
		t.Fatal(err)
	}
	resp := decode(t, out)
	total, _ := resp["total_count"].(float64)
	if total < 3 {
		t.Fatalf("sample has %v datasets, want at least 3", total)
	}
	if resp["truncated"] != true || resp["next_offset"] != 2.0 || resp["offset"] != 1.0 {
		t.Errorf("later page = truncated:%v next:%v offset:%v, want true/2/1", resp["truncated"], resp["next_offset"], resp["offset"])
	}
}

// An offset above the maximum is rejected instead of being clamped and
// echoed back as a different value; the maximum itself is accepted as is.
func TestQueryOffsetAboveMaximumIsRejected(t *testing.T) {
	snaps := pagingSnapshots(2, nil)
	client, _ := newFakeClientFrom(t, pagingSnapshotFake(t, snaps, false, nil))
	r := NewRegistry(client, nil)
	for _, tool := range []string{"query_snapshots", "query_datasets"} {
		_, err := r.CallTool(t.Context(), tool, map[string]interface{}{"offset": float64(maxQueryOffset) + 1})
		if err == nil || !strings.Contains(err.Error(), "offset") {
			t.Errorf("%s offset=2^31: err=%v, want a rejection naming offset", tool, err)
		}
	}
	out, err := r.CallTool(t.Context(), "query_snapshots", map[string]interface{}{"offset": float64(maxQueryOffset)})
	if err != nil {
		t.Fatalf("offset=2^31-1: %v", err)
	}
	if resp := decode(t, out); resp["offset"] != float64(maxQueryOffset) || resp["returned_count"] != 0.0 {
		t.Errorf("offset=2^31-1 reply offset=%v returned=%v, want the offset echoed exactly and no rows", resp["offset"], resp["returned_count"])
	}
	// The schema declares the maximum, so clients can see the bound.
	for _, tool := range []string{"query_snapshots", "query_datasets"} {
		props, _ := r.tools[tool].Definition.InputSchema["properties"].(map[string]interface{})
		off, _ := props["offset"].(map[string]interface{})
		if max, ok := schemaNumber(off["maximum"]); !ok || max != float64(maxQueryOffset) {
			t.Errorf("%s offset schema maximum = %v, want %d", tool, off["maximum"], maxQueryOffset)
		}
	}
	// A direct handler call (no schema validation) is rejected too.
	for _, bad := range []interface{}{float64(maxQueryOffset) + 1, 1.5, -1.0, "3"} {
		if _, err := queryOffset(map[string]interface{}{"offset": bad}); err == nil {
			t.Errorf("queryOffset(%v) accepted", bad)
		}
	}
	if o, err := queryOffset(map[string]interface{}{}); err != nil || o != 0 {
		t.Errorf("queryOffset(omitted) = %d, %v", o, err)
	}
}

// Rows that tie on the primary order keep a deterministic order: the server
// order_by starts with the unique name, and the local sort breaks ties by
// the full snapshot name.
func TestPagingSortsHaveTieBreaker(t *testing.T) {
	// Exact order_by: [primary, name, primary] keeps the primary key
	// primary under both middleware ordering rules.
	for order, want := range map[string]string{
		"used":      "[-used.parsed name -used.parsed]",
		"available": "[-available.parsed name -available.parsed]",
		"name":      "[name]",
	} {
		if got := fmt.Sprint(datasetServerOrder(order)); got != want {
			t.Errorf("datasetServerOrder(%s) = %s, want %s", order, got, want)
		}
	}
	for order, want := range map[string]string{
		"name":    "[-snapshot_name name -snapshot_name]",
		"dataset": "[dataset name dataset]",
		"created": "[-properties.creation.parsed name -properties.creation.parsed]",
	} {
		if got := fmt.Sprint(snapshotServerOrder(order)); got != want {
			t.Errorf("snapshotServerOrder(%s) = %s, want %s", order, got, want)
		}
	}

	mk := func(ds, name string) map[string]interface{} {
		return map[string]interface{}{"dataset": ds, "snapshot_name": name, "created_timestamp": int64(1)}
	}
	for _, order := range []string{"name", "dataset", "created"} {
		a := []map[string]interface{}{mk("tank/b", "snap"), mk("tank/a", "snap"), mk("tank/c", "snap")}
		b := []map[string]interface{}{mk("tank/c", "snap"), mk("tank/b", "snap"), mk("tank/a", "snap")}
		sortSnapshots(a, order)
		sortSnapshots(b, order)
		var ga, gb []string
		for i := range a {
			ga = append(ga, a[i]["dataset"].(string))
			gb = append(gb, b[i]["dataset"].(string))
		}
		if fmt.Sprint(ga) != "[tank/a tank/b tank/c]" || fmt.Sprint(ga) != fmt.Sprint(gb) {
			t.Errorf("order %s: tied snapshots sorted %v and %v, want [tank/a tank/b tank/c] both times", order, ga, gb)
		}
	}

	// Server side: snapshots sharing a name across datasets come back in
	// the same order whatever the collection order, so pages are stable.
	snaps := []interface{}{
		map[string]interface{}{"name": "tank/c@daily", "dataset": "tank/c", "snapshot_name": "daily"},
		map[string]interface{}{"name": "tank/a@daily", "dataset": "tank/a", "snapshot_name": "daily"},
		map[string]interface{}{"name": "tank/b@daily", "dataset": "tank/b", "snapshot_name": "daily"},
	}
	var calls []map[string]interface{}
	client, _ := newFakeClientFrom(t, pagingSnapshotFake(t, snaps, false, &calls))
	r := NewRegistry(client, nil)
	var pages []string
	for _, off := range []float64{0, 1, 2} {
		out, err := r.CallTool(t.Context(), "query_snapshots", map[string]interface{}{"limit": 1.0, "offset": off})
		if err != nil {
			t.Fatal(err)
		}
		list, _ := decode(t, out)["snapshots"].([]interface{})
		for _, raw := range list {
			m, _ := raw.(map[string]interface{})
			pages = append(pages, m["dataset"].(string))
		}
	}
	if fmt.Sprint(pages) != "[tank/a tank/b tank/c]" {
		t.Errorf("paged tied snapshots = %v, want [tank/a tank/b tank/c]", pages)
	}
}

// Two devices of one VM with the same path are listed once, with the
// singular "device".
func TestDeleteDatasetPreviewDuplicateDevicePathOnOneVM(t *testing.T) {
	fake := &fakeMiddleware{results: map[string]interface{}{
		"vm.query": []interface{}{
			map[string]interface{}{
				"id": 9, "name": "dup-vm",
				"devices": []interface{}{
					map[string]interface{}{"dtype": "DISK", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/a"}},
					map[string]interface{}{"dtype": "CDROM", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/a"}},
				},
			},
		},
	}}
	client, _ := newFakeClientFrom(t, fake)
	users, err := stoppedStorageUsers(context.Background(), client, "tank/vms", nil)
	if err != nil {
		t.Fatal(err)
	}
	want := `VM "dup-vm" (id 9, device /dev/zvol/tank/vms/a)`
	if len(users) != 1 || users[0] != want {
		t.Errorf("users = %q, want [%q]", users, want)
	}
}

// The server-side order_by must keep the primary key primary on middleware
// that treats the FIRST order_by key as primary (truenas_pyfilter
// apply_order) as well as on 25.10/27.0, where the last key is primary.
// The paging and top-N tests run again under the first-key-primary rule.
func TestServerOrderUnderFirstKeyPrimaryRule(t *testing.T) {
	fakeOrderFirstKeyPrimary = true
	t.Cleanup(func() { fakeOrderFirstKeyPrimary = false })
	for name, fn := range map[string]func(*testing.T){
		"capacity top-N largest":       TestGetPoolCapacityDetailsTopNIsLargestByUsed,
		"capacity limited full rows":   TestGetPoolCapacityDetailsLimitsFullRowQuery,
		"datasets used/available":      TestQueryDatasetsPushesServerLimit,
		"snapshots created order":      TestQuerySnapshotsCreatedOrderDoesNotUseLexicalCreatetxg,
		"snapshots paging boundaries":  TestQuerySnapshotsPagingBoundaries,
		"tie-breaker and stable pages": TestPagingSortsHaveTieBreaker,
	} {
		t.Run(name, fn)
	}
}

// Under --read-only a dry run with a token says no token is redeemed.
func TestDryRunTokenNoteUnderReadOnly(t *testing.T) {
	r, _, _ := clockedRegistry(t)
	if err := r.SetPolicy(Policy{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	out, err := r.CallTool(t.Context(), "upgrade_app", map[string]interface{}{"app_name": "plex", "dry_run": true, "confirmation_token": "bogus"})
	if err != nil {
		t.Fatalf("read-only dry run: %v", err)
	}
	note, _ := decode(t, out)["confirmation_token_note"].(string)
	if strings.Contains(note, "redeemed later") || !strings.Contains(note, "--read-only") {
		t.Errorf("note under --read-only = %q", note)
	}
}
