package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/truenas/truenas-mcp/tasks"
)

// Fix 1: dry_run:true and omitting dry_run both return the full preview plus
// confirmation_token across write tools, with accurate labels and no execution.
func TestDryRunConsistencyAcrossWriteTools(t *testing.T) {
	fake := &fakeMiddleware{
		results: map[string]interface{}{
			"pool.query": []interface{}{
				map[string]interface{}{"id": 1, "name": "tank", "status": "ONLINE", "healthy": true},
			},
			"pool.dataset.attachments": []interface{}{},
			"pool.snapshot.query":      []interface{}{},
			"pool.snapshottask.query":  []interface{}{},
			"replication.query":        []interface{}{},
			"cloudsync.query":          []interface{}{},
			"rsynctask.query":          []interface{}{},
			"sharing.smb.query": []interface{}{
				map[string]interface{}{
					"id":      7,
					"name":    "docs",
					"path":    "/mnt/tank/docs",
					"enabled": true,
					"locked":  false,
					"comment": "documents",
					"purpose": "DEFAULT_SHARE",
				},
			},
			"sharing.nfs.query": []interface{}{},
			"vm.query": []interface{}{
				map[string]interface{}{
					"id":      3,
					"name":    "app-vm",
					"status":  map[string]interface{}{"state": "RUNNING", "pid": 1234},
					"devices": []interface{}{},
				},
			},
			"vm.status":             map[string]interface{}{"state": "RUNNING", "pid": 1234},
			"app.query":             []interface{}{},
			"iscsi.extent.query":    []interface{}{},
			"nvmet.namespace.query": []interface{}{},
			"virt.instance.query":   []interface{}{},
		},
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method == "pool.dataset.query" {
				var p []interface{}
				_ = json.Unmarshal(params, &p)
				if len(p) > 0 {
					if filters, ok := p[0].([]interface{}); ok && len(filters) == 1 {
						if clause, ok := filters[0].([]interface{}); ok && len(clause) == 3 {
							key, _ := clause[0].(string)
							val, _ := clause[2].(string)
							if (key == "id" || key == "name") && val == "tank/newds" {
								return []interface{}{}, nil, true
							}
							if (key == "id" || key == "name") && val == "tank/old" {
								return []interface{}{map[string]interface{}{
									"id":         "tank/old",
									"name":       "tank/old",
									"type":       "FILESYSTEM",
									"mountpoint": "/mnt/tank/old",
									"used":       map[string]interface{}{"parsed": int64(1 << 30)},
									"available":  map[string]interface{}{"parsed": int64(900 << 30)},
								}}, nil, true
							}
							if (key == "id" || key == "name") && val == "tank" {
								return []interface{}{map[string]interface{}{
									"id":         "tank",
									"name":       "tank",
									"type":       "FILESYSTEM",
									"mountpoint": "/mnt/tank",
									"used":       map[string]interface{}{"parsed": int64(100 << 30)},
									"available":  map[string]interface{}{"parsed": int64(900 << 30)},
								}}, nil, true
							}
						}
					}
				}
				return []interface{}{}, nil, true
			}
			return nil, nil, false
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	mgr := tasks.NewManager(client, tasks.PollerConfig{})
	r := NewRegistry(client, mgr)

	cases := []struct {
		tool string
		args map[string]interface{}
	}{
		{"create_dataset", map[string]interface{}{"name": "tank/newds"}},
		{"stop_vm", map[string]interface{}{"id": 3.0}},
		{"delete_vm", map[string]interface{}{"id": 3.0, "force": true}},
		{"delete_smb_share", map[string]interface{}{"share_id": 7.0}},
		{"update_smb_share", map[string]interface{}{"share_id": 7.0, "comment": "updated"}},
		{"delete_dataset", map[string]interface{}{"name": "tank/old"}},
	}

	writeMethods := map[string]bool{
		"pool.dataset.create": true,
		"pool.dataset.delete": true,
		"vm.stop":             true,
		"vm.delete":           true,
		"sharing.smb.delete":  true,
		"sharing.smb.update":  true,
	}

	for _, tc := range cases {
		for _, mode := range []string{"dry_run_true", "dry_run_omitted"} {
			t.Run(tc.tool+"/"+mode, func(t *testing.T) {
				args := make(map[string]interface{}, len(tc.args)+1)
				for k, v := range tc.args {
					args[k] = v
				}
				if mode == "dry_run_true" {
					args["dry_run"] = true
				}
				out, err := r.CallTool(context.Background(), tc.tool, args)
				if err != nil {
					t.Fatalf("CallTool(%s, %s) error: %v", tc.tool, mode, err)
				}
				var env map[string]interface{}
				if err := json.Unmarshal([]byte(out), &env); err != nil {
					t.Fatalf("invalid JSON: %v\n%s", err, out)
				}
				if env["status"] != "confirmation_required" {
					t.Errorf("status = %v, want confirmation_required", env["status"])
				}
				if env["executed"] != false {
					t.Errorf("executed = %v, want false", env["executed"])
				}
				if env["dry_run"] != true {
					t.Errorf("dry_run = %v, want true", env["dry_run"])
				}
				tok, _ := env["confirmation_token"].(string)
				if tok == "" {
					t.Errorf("confirmation_token missing in %s", out)
				}
				if env["preview"] == nil {
					t.Errorf("preview missing in %s", out)
				}
				// Passing dry_run:true together with the token must still NOT execute.
				if mode == "dry_run_true" && tok != "" {
					args["confirmation_token"] = tok
					out2, err := r.CallTool(context.Background(), tc.tool, args)
					if err != nil {
						t.Fatalf("CallTool(%s, dry_run+token) error: %v", tc.tool, err)
					}
					var env2 map[string]interface{}
					if err := json.Unmarshal([]byte(out2), &env2); err != nil {
						t.Fatalf("invalid JSON: %v", err)
					}
					if env2["executed"] != false {
						t.Errorf("dry_run:true + confirmation_token executed: %s", out2)
					}
				}
			})
		}
	}

	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, c := range fake.calls {
		if writeMethods[c.Method] {
			t.Errorf("write method %s was called during dry_run / preview tests", c.Method)
		}
	}
}

// Fix 2: create_dataset preview for zvols shows /dev/zvol/... instead of /mnt/...
// and warns when the new zvol pushes pool usable capacity into warning (>=70%)
// or critical (>=85%) range.
func TestCreateDatasetZvolPreviewPathAndCapacityWarnings(t *testing.T) {
	const gib = int64(1 << 30)

	runPreview := func(t *testing.T, poolUsedGiB, poolAvailGiB int64, args map[string]interface{}) map[string]interface{} {
		t.Helper()
		tankRow := map[string]interface{}{
			"id":        "tank",
			"name":      "tank",
			"type":      "FILESYSTEM",
			"used":      map[string]interface{}{"parsed": poolUsedGiB * gib},
			"available": map[string]interface{}{"parsed": poolAvailGiB * gib},
		}
		fake := &fakeMiddleware{
			results: map[string]interface{}{
				"pool.query": []interface{}{
					map[string]interface{}{"id": 1, "name": "tank", "status": "ONLINE", "healthy": true},
				},
			},
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method == "pool.dataset.query" {
					var p []interface{}
					_ = json.Unmarshal(params, &p)
					if len(p) > 0 {
						if filters, ok := p[0].([]interface{}); ok && len(filters) == 1 {
							if clause, ok := filters[0].([]interface{}); ok && len(clause) == 3 {
								key, _ := clause[0].(string)
								op, _ := clause[1].(string)
								if (key == "id" || key == "name") && op == "=" && clause[2] == "tank" {
									return []interface{}{tankRow}, nil, true
								}
								if key == "id" && op == "in" {
									return []interface{}{tankRow}, nil, true
								}
							}
						}
					}
					return []interface{}{}, nil, true
				}
				return nil, nil, false
			},
		}
		client, _ := newFakeClientFrom(t, fake)
		r := NewRegistry(client, nil)
		out, err := r.CallTool(context.Background(), "create_dataset", args)
		if err != nil {
			t.Fatalf("create_dataset error: %v", err)
		}
		var env map[string]interface{}
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("invalid JSON: %v", err)
		}
		return env["preview"].(map[string]interface{})
	}

	t.Run("zvol path and warning capacity", func(t *testing.T) {
		// Pool: 600 GiB used, 400 GiB avail (1000 GiB usable, 60% used).
		// Adding 150 GiB zvol pushes usable utilization to 75% (warning).
		preview := runPreview(t, 600, 400, map[string]interface{}{
			"name":    "tank/vol1",
			"type":    "VOLUME",
			"volsize": float64(150 * gib),
			"dry_run": true,
		})
		state := preview["current_state"].(map[string]interface{})
		if got := state["estimated_path"]; got != "/dev/zvol/tank/vol1" {
			t.Errorf("estimated_path = %v, want /dev/zvol/tank/vol1", got)
		}
		if strings.Contains(fmt.Sprint(preview), "/mnt/tank/vol1") {
			t.Errorf("zvol preview unexpectedly mentions /mnt path: %v", preview)
		}
		if got := state["projected_pool_capacity_level"]; got != "warning" {
			t.Errorf("projected_pool_capacity_level = %v, want warning", got)
		}
		warnings, _ := preview["warnings"].([]interface{})
		joined := fmt.Sprint(warnings)
		if !strings.Contains(joined, "warning") || !strings.Contains(joined, "75.0%") {
			t.Errorf("expected warning >=70%% in warnings, got %v", warnings)
		}
	})

	t.Run("zvol critical capacity", func(t *testing.T) {
		// Pool: 750 GiB used, 250 GiB avail (1000 GiB usable).
		// Adding 150 GiB zvol (60% of 250 GiB avail -> allowed) pushes projected utilization to 90% (critical).
		preview := runPreview(t, 750, 250, map[string]interface{}{
			"name":    "tank/bigvol",
			"type":    "VOLUME",
			"volsize": float64(150 * gib),
			"dry_run": true,
		})
		state := preview["current_state"].(map[string]interface{})
		if got := state["projected_pool_capacity_level"]; got != "critical" {
			t.Errorf("projected_pool_capacity_level = %v, want critical", got)
		}
		warnings, _ := preview["warnings"].([]interface{})
		joined := fmt.Sprint(warnings)
		if !strings.Contains(joined, "critical") || !strings.Contains(joined, "90.0%") {
			t.Errorf("expected critical >=85%% in warnings, got %v", warnings)
		}
	})

	t.Run("zvol healthy capacity has no capacity warning", func(t *testing.T) {
		// Pool: 100 GiB used, 900 GiB avail (1000 GiB usable).
		// Adding 50 GiB zvol = 15% (healthy).
		preview := runPreview(t, 100, 900, map[string]interface{}{
			"name":    "tank/smallvol",
			"type":    "VOLUME",
			"volsize": float64(50 * gib),
			"dry_run": true,
		})
		state := preview["current_state"].(map[string]interface{})
		if _, has := state["projected_pool_capacity_level"]; has {
			t.Errorf("unexpected projected_pool_capacity_level on healthy projection: %v", state["projected_pool_capacity_level"])
		}
		warnings, _ := preview["warnings"].([]interface{})
		if strings.Contains(fmt.Sprint(warnings), "capacity") {
			t.Errorf("unexpected capacity warning on healthy projection: %v", warnings)
		}
	})

	t.Run("filesystem keeps /mnt path", func(t *testing.T) {
		preview := runPreview(t, 100, 900, map[string]interface{}{
			"name":    "tank/fs1",
			"type":    "FILESYSTEM",
			"dry_run": true,
		})
		state := preview["current_state"].(map[string]interface{})
		if got := state["estimated_path"]; got != "/mnt/tank/fs1" {
			t.Errorf("filesystem estimated_path = %v, want /mnt/tank/fs1", got)
		}
	})
}

// Fix 3: delete_dataset deduplicates VM consumers when a VM has multiple disks
// on the dataset or appears in both pool.dataset.attachments and vm.query.
func TestDeleteDatasetDeduplicatesVMConsumers(t *testing.T) {
	fake := &fakeMiddleware{
		results: map[string]interface{}{
			"pool.dataset.query": []interface{}{
				map[string]interface{}{
					"id":         "tank/vms",
					"name":       "tank/vms",
					"type":       "FILESYSTEM",
					"mountpoint": "/mnt/tank/vms",
					"used":       map[string]interface{}{"parsed": int64(20 << 30)},
				},
			},
			"pool.dataset.attachments": []interface{}{
				map[string]interface{}{"type": "Virtual Machine", "attachments": []interface{}{"db-vm", "db-vm"}},
			},
			"pool.snapshot.query":     []interface{}{},
			"pool.snapshottask.query": []interface{}{},
			"replication.query":       []interface{}{},
			"cloudsync.query":         []interface{}{},
			"rsynctask.query":         []interface{}{},
			"sharing.smb.query":       []interface{}{},
			"sharing.nfs.query":       []interface{}{},
			"app.query":               []interface{}{},
			"vm.query": []interface{}{
				map[string]interface{}{
					"id":   7,
					"name": "db-vm",
					"devices": []interface{}{
						map[string]interface{}{"dtype": "DISK", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/db-root"}},
						map[string]interface{}{"dtype": "DISK", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/db-data"}},
					},
				},
				map[string]interface{}{
					"id":   8,
					"name": "multi-disk-vm",
					"devices": []interface{}{
						map[string]interface{}{"dtype": "DISK", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/disk1"}},
						map[string]interface{}{"dtype": "DISK", "attributes": map[string]interface{}{"path": "/dev/zvol/tank/vms/disk2"}},
					},
				},
			},
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	r := NewRegistry(client, nil)

	// Without force:true, delete_dataset blocks with a deduplicated error message.
	_, err := r.CallTool(context.Background(), "delete_dataset", map[string]interface{}{
		"name":    "tank/vms",
		"dry_run": true,
	})
	if err == nil {
		t.Fatal("expected blocked error for in-use dataset without force")
	}
	errMsg := err.Error()
	if strings.Count(errMsg, "db-vm") != 1 {
		t.Errorf("db-vm appeared more than once in error: %s", errMsg)
	}
	if strings.Count(errMsg, "multi-disk-vm") != 1 {
		t.Errorf("multi-disk-vm appeared more than once in error: %s", errMsg)
	}
	if !strings.Contains(errMsg, "/dev/zvol/tank/vms/disk1") || !strings.Contains(errMsg, "/dev/zvol/tank/vms/disk2") {
		t.Errorf("multi-disk-vm should list both devices in error: %s", errMsg)
	}

	// Also verify planDeleteDataset's structured in_use_by list directly.
	plan, err := planDeleteDataset(context.Background(), client, map[string]interface{}{"name": "tank/vms"})
	if err != nil {
		t.Fatalf("planDeleteDataset error: %v", err)
	}
	state, _ := plan.CurrentState.(map[string]interface{})
	inUse, _ := state["in_use"].([]string)
	if len(inUse) != 2 {
		t.Fatalf("in_use_by = %v (len %d), want 2 deduped entries (one per VM)", inUse, len(inUse))
	}
	joined := fmt.Sprint(inUse)
	if strings.Count(joined, "db-vm") != 1 {
		t.Errorf("db-vm appeared more than once: %v", inUse)
	}
	if strings.Count(joined, "multi-disk-vm") != 1 {
		t.Errorf("multi-disk-vm appeared more than once: %v", inUse)
	}
	if !strings.Contains(joined, "/dev/zvol/tank/vms/disk1") || !strings.Contains(joined, "/dev/zvol/tank/vms/disk2") {
		t.Errorf("multi-disk-vm should list both devices: %v", inUse)
	}
}

// Fix 4 & Fix 7(a): explicit machine-readable truncation in query_datasets and
// query_snapshots, paging via offset, output-size trimming, and creation/origin
// fields on query_datasets.
func TestQueryDatasetsTruncationAndCreationOrigin(t *testing.T) {
	allDatasets := make([]interface{}, 0, 5)
	for i := 0; i < 5; i++ {
		ds := map[string]interface{}{
			"id":         fmt.Sprintf("tank/ds%d", i),
			"name":       fmt.Sprintf("tank/ds%d", i),
			"pool":       "tank",
			"type":       "FILESYSTEM",
			"mountpoint": fmt.Sprintf("/mnt/tank/ds%d", i),
			"used":       map[string]interface{}{"parsed": int64((10 - i) << 20), "value": fmt.Sprintf("%dM", 10-i)},
			"available":  map[string]interface{}{"parsed": int64(100 << 30), "value": "100G"},
			"creation":   map[string]interface{}{"parsed": map[string]interface{}{"$date": float64(1_700_000_000_000 + int64(i)*1000)}},
			"origin":     map[string]interface{}{"value": ""},
		}
		if i == 1 {
			ds["origin"] = map[string]interface{}{"value": "tank/ds0@snap1"}
		} else if i == 2 {
			ds["origin"] = map[string]interface{}{"value": "-"}
		}
		allDatasets = append(allDatasets, ds)
	}

	fake := &fakeMiddleware{
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method != "pool.dataset.query" {
				return nil, nil, false
			}
			var p []interface{}
			_ = json.Unmarshal(params, &p)
			opts, _ := p[1].(map[string]interface{})
			if opts["count"] == true {
				return len(allDatasets), nil, true
			}
			offset := 0
			if v, ok := opts["offset"].(float64); ok {
				offset = int(v)
			}
			limit := len(allDatasets)
			if v, ok := opts["limit"].(float64); ok {
				limit = int(v)
			}
			if offset > len(allDatasets) {
				return []interface{}{}, nil, true
			}
			end := offset + limit
			if end > len(allDatasets) {
				end = len(allDatasets)
			}
			return allDatasets[offset:end], nil, true
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	r := NewRegistry(client, nil)

	// Page 1: limit=2, offset=0 -> truncated=true, next_offset=2, creation & origin exposed.
	out, err := r.CallTool(context.Background(), "query_datasets", map[string]interface{}{"limit": 2.0})
	if err != nil {
		t.Fatalf("query_datasets page 1 error: %v", err)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp["truncated"] != true {
		t.Errorf("truncated = %v, want true", resp["truncated"])
	}
	if resp["truncation_reason"] != "limit" {
		t.Errorf("truncation_reason = %v, want limit", resp["truncation_reason"])
	}
	if resp["returned_count"] != 2.0 || resp["total_count"] != 5.0 || resp["next_offset"] != 2.0 {
		t.Errorf("counts/offset = returned:%v total:%v next:%v, want 2/5/2", resp["returned_count"], resp["total_count"], resp["next_offset"])
	}
	if hint, _ := resp["hint"].(string); !strings.Contains(hint, "offset=2") {
		t.Errorf("hint = %q, want offset=2 guidance", hint)
	}

	items := resp["datasets"].([]interface{})
	ds0 := items[0].(map[string]interface{})
	if ds0["name"] != "tank/ds0" || ds0["created"] == nil || ds0["created_timestamp"] == nil {
		t.Errorf("ds0 missing expected fields: %v", ds0)
	}
	if _, hasOrigin := ds0["origin"]; hasOrigin {
		t.Errorf("ds0 should omit empty origin: %v", ds0)
	}
	ds1 := items[1].(map[string]interface{})
	if ds1["name"] != "tank/ds1" || ds1["origin"] != "tank/ds0@snap1" {
		t.Errorf("ds1 origin = %v, want tank/ds0@snap1", ds1["origin"])
	}

	// Page 2: offset=2, limit=10 -> remaining 3 items, truncated=false, "-" origin omitted.
	out2, err := r.CallTool(context.Background(), "query_datasets", map[string]interface{}{"offset": 2.0, "limit": 10.0})
	if err != nil {
		t.Fatalf("query_datasets page 2 error: %v", err)
	}
	var resp2 map[string]interface{}
	if err := json.Unmarshal([]byte(out2), &resp2); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp2["truncated"] != false || resp2["returned_count"] != 3.0 || resp2["total_count"] != 5.0 {
		t.Errorf("page 2 = truncated:%v returned:%v total:%v, want false/3/5", resp2["truncated"], resp2["returned_count"], resp2["total_count"])
	}
	if _, hasNext := resp2["next_offset"]; hasNext {
		t.Errorf("unexpected next_offset on final page: %v", resp2["next_offset"])
	}
	ds2 := resp2["datasets"].([]interface{})[0].(map[string]interface{})
	if _, hasOrigin := ds2["origin"]; hasOrigin {
		t.Errorf("ds2 should omit '-' origin: %v", ds2)
	}
}

func TestQuerySnapshotsExplicitOutputSizeTruncation(t *testing.T) {
	origCap := maxQueryResponseBytes
	maxQueryResponseBytes = 1200
	t.Cleanup(func() { maxQueryResponseBytes = origCap })

	snaps := make([]interface{}, 0, 20)
	for i := 0; i < 20; i++ {
		snaps = append(snaps, map[string]interface{}{
			"id":            fmt.Sprintf("tank/data@auto-2026-11-%02d-00-00", i+1),
			"name":          fmt.Sprintf("tank/data@auto-2026-11-%02d-00-00", i+1),
			"dataset":       "tank/data",
			"snapshot_name": fmt.Sprintf("auto-2026-11-%02d-00-00", i+1),
			"properties": map[string]interface{}{
				"used":       map[string]interface{}{"parsed": int64(10 << 20), "value": "10M"},
				"referenced": map[string]interface{}{"parsed": int64(100 << 20), "value": "100M"},
			},
		})
	}
	fake := &fakeMiddleware{
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method != "pool.snapshot.query" {
				return nil, nil, false
			}
			var p []interface{}
			_ = json.Unmarshal(params, &p)
			opts, _ := p[1].(map[string]interface{})
			if opts["count"] == true {
				return len(snaps), nil, true
			}
			return snaps, nil, true
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	r := NewRegistry(client, nil)

	out, err := r.CallTool(context.Background(), "query_snapshots", map[string]interface{}{"limit": 50.0})
	if err != nil {
		t.Fatalf("query_snapshots error: %v", err)
	}
	if len(out) > maxQueryResponseBytes {
		t.Errorf("output length %d exceeded cap %d", len(out), maxQueryResponseBytes)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("truncated output is not valid JSON: %v\n%s", err, out)
	}
	if resp["truncated"] != true {
		t.Errorf("truncated = %v, want true", resp["truncated"])
	}
	if resp["truncation_reason"] != "output_size_limit" {
		t.Errorf("truncation_reason = %v, want output_size_limit", resp["truncation_reason"])
	}
	returned := int(resp["returned_count"].(float64))
	if returned <= 0 || returned >= len(snaps) {
		t.Errorf("returned_count = %d, want 0 < n < %d", returned, len(snaps))
	}
	if int(resp["next_offset"].(float64)) != returned {
		t.Errorf("next_offset = %v, want %d", resp["next_offset"], returned)
	}
	if hint, _ := resp["hint"].(string); !strings.Contains(hint, "offset=") {
		t.Errorf("hint = %q, want paging hint", hint)
	}
}

// Fix 7(b): query_iscsi_extents read-only tool filters, allow-lists fields,
// and works under --read-only.
func TestQueryISCSIExtents(t *testing.T) {
	var seenParams json.RawMessage
	fake := &fakeMiddleware{
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method != "iscsi.extent.query" {
				return nil, nil, false
			}
			seenParams = params
			return []interface{}{
				map[string]interface{}{
					"id":              1,
					"name":            "vol-ext",
					"type":            "DISK",
					"disk":            "zvol/tank/iscsi0",
					"path":            "/dev/zvol/tank/iscsi0",
					"filesize":        0,
					"blocksize":       512,
					"pblocksize":      false,
					"avail_threshold": nil,
					"comment":         "block lun",
					"serial":          "abc123",
					"naa":             "0x6589cfc0000001",
					"insecure_tpc":    true,
					"xen":             false,
					"rpm":             "SSD",
					"ro":              false,
					"enabled":         true,
					"vendor":          "TrueNAS",
					"locked":          false,
					"unexpected_key":  "should-be-dropped",
				},
			}, nil, true
		},
	}
	client, _ := newFakeClientFrom(t, fake)
	r := NewRegistry(client, nil)
	if err := r.SetPolicy(Policy{ReadOnly: true}); err != nil {
		t.Fatalf("SetPolicy(ReadOnly): %v", err)
	}

	out, err := r.CallTool(context.Background(), "query_iscsi_extents", map[string]interface{}{
		"type":         "DISK",
		"enabled_only": true,
		"name":         "vol-ext",
	})
	if err != nil {
		t.Fatalf("query_iscsi_extents error: %v", err)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if resp["extent_count"] != 1.0 {
		t.Errorf("extent_count = %v, want 1", resp["extent_count"])
	}
	ext := resp["extents"].([]interface{})[0].(map[string]interface{})
	if ext["name"] != "vol-ext" || ext["disk"] != "zvol/tank/iscsi0" || ext["blocksize"] != 512.0 {
		t.Errorf("unexpected extent fields: %v", ext)
	}
	if _, leaked := ext["unexpected_key"]; leaked {
		t.Errorf("allow-list did not drop unexpected_key: %v", ext)
	}

	var p []interface{}
	if err := json.Unmarshal(seenParams, &p); err != nil || len(p) != 2 {
		t.Fatalf("unexpected params sent to iscsi.extent.query: %s", string(seenParams))
	}
	filters := p[0].([]interface{})
	if len(filters) != 3 {
		t.Errorf("expected 3 filters, got %v", filters)
	}
	// The select sent to TrueNAS is exactly the output allow-list.
	opts, _ := p[1].(map[string]interface{})
	sel, _ := opts["select"].([]interface{})
	if len(sel) != len(iscsiExtentFields) {
		t.Fatalf("select = %v, want the %d allow-listed fields %v", opts["select"], len(iscsiExtentFields), iscsiExtentFields)
	}
	for i, f := range iscsiExtentFields {
		if sel[i] != f {
			t.Errorf("select[%d] = %v, want %q", i, sel[i], f)
		}
	}

	// Invalid type rejected by schema validation.
	if _, err := r.CallTool(context.Background(), "query_iscsi_extents", map[string]interface{}{"type": "INVALID"}); err == nil {
		t.Error("expected schema error for invalid extent type")
	}
}
