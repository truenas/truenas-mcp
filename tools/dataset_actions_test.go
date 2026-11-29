package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

type datasetFakeState struct {
	bootPool  string
	sysds     map[string]interface{}
	docker    map[string]interface{}
	datasets  []map[string]interface{}
	snapshots []map[string]interface{}
	smbShares []map[string]interface{}
	nfsShares []map[string]interface{}
	vms       []map[string]interface{}
	apps      []map[string]interface{}
	appCfgs   map[string]map[string]interface{}
	iscsi     []map[string]interface{}
	nvmet     []map[string]interface{}
}

func defaultDatasetFakeState() *datasetFakeState {
	return &datasetFakeState{
		bootPool: "boot-pool",
		sysds:    map[string]interface{}{"pool": "boot-pool", "basename": "boot-pool/.system", "path": "/var/db/system"},
		docker:   map[string]interface{}{"pool": "tank", "dataset": "tank/ix-apps"},
		datasets: []map[string]interface{}{
			{
				"id":              "tank/data",
				"name":            "tank/data",
				"type":            "FILESYSTEM",
				"mountpoint":      "/mnt/tank/data",
				"used":            map[string]interface{}{"parsed": 1048576.0},
				"usedbydataset":   map[string]interface{}{"parsed": 1048576.0},
				"usedbysnapshots": map[string]interface{}{"parsed": 0.0},
				"usedbychildren":  map[string]interface{}{"parsed": 0.0},
				"encrypted":       false,
				"locked":          false,
				"compression":     map[string]interface{}{"value": "LZ4", "source": "INHERITED"},
				"sync":            map[string]interface{}{"value": "STANDARD", "source": "DEFAULT"},
				"atime":           map[string]interface{}{"value": "ON", "source": "DEFAULT"},
				"readonly":        map[string]interface{}{"value": "OFF", "source": "DEFAULT"},
				"exec":            map[string]interface{}{"value": "ON", "source": "DEFAULT"},
				"deduplication":   map[string]interface{}{"value": "OFF", "source": "DEFAULT"},
				"checksum":        map[string]interface{}{"value": "ON", "source": "DEFAULT"},
				"snapdir":         map[string]interface{}{"value": "HIDDEN", "source": "DEFAULT"},
				"recordsize":      map[string]interface{}{"value": "128K", "source": "DEFAULT"},
				"aclmode":         map[string]interface{}{"value": "PASSTHROUGH", "source": "LOCAL"},
				"acltype":         map[string]interface{}{"value": "NFSV4", "source": "LOCAL"},
				"comments":        map[string]interface{}{"value": "", "source": ""},
				"quota":           map[string]interface{}{"parsed": nil},
				"refquota":        map[string]interface{}{"parsed": nil},
				"reservation":     map[string]interface{}{"parsed": 0.0},
				"refreservation":  map[string]interface{}{"parsed": 0.0},
			},
			{
				"id":              "tank/vms/vol0",
				"name":            "tank/vms/vol0",
				"type":            "VOLUME",
				"mountpoint":      nil,
				"used":            map[string]interface{}{"parsed": 10737418240.0},
				"usedbydataset":   map[string]interface{}{"parsed": 10737418240.0},
				"usedbysnapshots": map[string]interface{}{"parsed": 0.0},
				"usedbychildren":  map[string]interface{}{"parsed": 0.0},
				"encrypted":       false,
				"locked":          false,
				"compression":     map[string]interface{}{"value": "LZ4", "source": "LOCAL"},
				"volsize":         map[string]interface{}{"parsed": 10737418240.0},
			},
		},
		appCfgs: map[string]map[string]interface{}{},
	}
}

func (st *datasetFakeState) buildRegistry(t *testing.T) (*Registry, *fakeMiddleware) {
	t.Helper()
	client, fake := newFakeClientWith(t, nil, nil)
	fake.handle = func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
		switch method {
		case "boot.get_state":
			return map[string]interface{}{"name": st.bootPool}, nil, true
		case "systemdataset.config":
			return st.sysds, nil, true
		case "docker.config":
			return st.docker, nil, true
		case "pool.dataset.query":
			// Check if this is an origin.value clone lookup.
			if strings.Contains(string(params), `"origin.value"`) {
				return []interface{}{}, nil, true
			}
			out := make([]interface{}, len(st.datasets))
			for i, d := range st.datasets {
				out[i] = d
			}
			return out, nil, true
		case "pool.snapshot.query":
			out := make([]interface{}, len(st.snapshots))
			for i, s := range st.snapshots {
				out[i] = s
			}
			return out, nil, true
		case "sharing.smb.query":
			return toIfaceSlice(st.smbShares), nil, true
		case "sharing.nfs.query":
			return toIfaceSlice(st.nfsShares), nil, true
		case "vm.query":
			return toIfaceSlice(st.vms), nil, true
		case "app.query":
			return toIfaceSlice(st.apps), nil, true
		case "app.config":
			var p []interface{}
			_ = json.Unmarshal(params, &p)
			if len(p) > 0 {
				if name, ok := p[0].(string); ok {
					if cfg, found := st.appCfgs[name]; found {
						return cfg, nil, true
					}
				}
			}
			return map[string]interface{}{}, nil, true
		case "iscsi.extent.query":
			return toIfaceSlice(st.iscsi), nil, true
		case "nvmet.namespace.query":
			return toIfaceSlice(st.nvmet), nil, true
		case "pool.dataset.delete":
			return true, nil, true
		case "pool.dataset.update":
			return map[string]interface{}{"id": "updated"}, nil, true
		}
		return nil, nil, false
	}
	return NewRegistry(client, nil), fake
}

func toIfaceSlice(in []map[string]interface{}) []interface{} {
	out := make([]interface{}, len(in))
	for i, m := range in {
		out[i] = m
	}
	return out
}

func TestDeleteDatasetPreviewAndConfirm(t *testing.T) {
	st := defaultDatasetFakeState()
	r, fake := st.buildRegistry(t)

	args := map[string]interface{}{"name": "tank/data"}
	preview, err := r.CallTool(t.Context(), "delete_dataset", args)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(preview, "confirmation_required") {
		t.Fatalf("expected confirmation_required, got: %s", preview)
	}
	if len(fake.called("pool.dataset.delete")) != 0 {
		t.Fatalf("pool.dataset.delete called during preview")
	}

	tok := replyToken(t, preview)
	if tok == "" {
		t.Fatalf("missing confirmation_token in preview: %s", preview)
	}
	out, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{
		"name":               "tank/data",
		"confirmation_token": tok,
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	calls := fake.called("pool.dataset.delete")
	if len(calls) != 1 {
		t.Fatalf("pool.dataset.delete calls = %d, want 1", len(calls))
	}
	if got := string(calls[0].Params); !strings.Contains(got, `"tank/data"`) || !strings.Contains(got, `"recursive":false`) || !strings.Contains(got, `"force":false`) {
		t.Errorf("unexpected pool.dataset.delete params: %s", got)
	}
	if !strings.Contains(out, `"deleted": true`) {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestDeleteDatasetRecursiveAndForceOptIns(t *testing.T) {
	st := defaultDatasetFakeState()
	st.datasets = append(st.datasets, map[string]interface{}{
		"id":         "tank/data/child",
		"name":       "tank/data/child",
		"type":       "FILESYSTEM",
		"mountpoint": "/mnt/tank/data/child",
		"used":       map[string]interface{}{"parsed": 2048.0},
	})
	st.snapshots = []map[string]interface{}{
		{
			"id":      "tank/data@snap1",
			"dataset": "tank/data",
			"properties": map[string]interface{}{
				"used":      map[string]interface{}{"parsed": 512.0},
				"createtxg": map[string]interface{}{"value": "100"},
				"userrefs":  map[string]interface{}{"value": "0"},
			},
		},
		{
			"id":      "tank/data/child@snap2",
			"dataset": "tank/data/child",
			"properties": map[string]interface{}{
				"used":      map[string]interface{}{"parsed": 256.0},
				"createtxg": map[string]interface{}{"value": "101"},
				"userrefs":  map[string]interface{}{"value": "0"},
			},
		},
	}
	r, fake := st.buildRegistry(t)

	// Without recursive=true, refused with clear reason mentioning both children and snapshots.
	_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data"})
	if err == nil || !strings.Contains(err.Error(), "child dataset") || !strings.Contains(err.Error(), "snapshot") || !strings.Contains(err.Error(), "recursive=true") {
		t.Fatalf("expected recursive refusal, got: %v", err)
	}
	if len(fake.called("pool.dataset.delete")) != 0 {
		t.Fatalf("pool.dataset.delete called despite refusal")
	}

	// With recursive=true and force=true, preview lists children and snapshots, and executes after confirm.
	recArgs := map[string]interface{}{"name": "tank/data", "recursive": true, "force": true}
	preview, err := r.CallTool(t.Context(), "delete_dataset", recArgs)
	if err != nil {
		t.Fatalf("recursive preview: %v", err)
	}
	for _, want := range []string{"tank/data/child", "tank/data@snap1", "tank/data/child@snap2", "force=true"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview missing %q:\n%s", want, preview)
		}
	}
	tok := replyToken(t, preview)

	// Mutate snapshots after preview -> confirmation binding MUST reject the stale token.
	st.snapshots = append(st.snapshots, map[string]interface{}{
		"id":      "tank/data@snap3",
		"dataset": "tank/data",
		"properties": map[string]interface{}{
			"used":      map[string]interface{}{"parsed": 128.0},
			"createtxg": map[string]interface{}{"value": "102"},
			"userrefs":  map[string]interface{}{"value": "0"},
		},
	})
	if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{
		"name": "tank/data", "recursive": true, "force": true, "confirmation_token": tok,
	}); err == nil {
		t.Fatalf("expected stale token rejection after snapshot list changed")
	}
	if len(fake.called("pool.dataset.delete")) != 0 {
		t.Fatalf("pool.dataset.delete called on stale token")
	}

	// Fresh preview + confirm succeeds with recursive=true, force=true.
	preview2, err := r.CallTool(t.Context(), "delete_dataset", recArgs)
	if err != nil {
		t.Fatalf("fresh preview: %v", err)
	}
	_, err = r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{
		"name": "tank/data", "recursive": true, "force": true, "confirmation_token": replyToken(t, preview2),
	})
	if err != nil {
		t.Fatalf("confirmed recursive execute: %v", err)
	}
	calls := fake.called("pool.dataset.delete")
	if len(calls) != 1 || !strings.Contains(string(calls[0].Params), `"recursive":true`) || !strings.Contains(string(calls[0].Params), `"force":true`) {
		t.Errorf("unexpected recursive delete calls: %+v", calls)
	}
}

func TestDeleteDatasetRefusals(t *testing.T) {
	t.Run("pool root refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank"})
		if err == nil || !strings.Contains(err.Error(), "pool root") {
			t.Errorf("err = %v, want pool root refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("system dataset and ix-apps and boot pool refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.sysds = map[string]interface{}{"pool": "tank", "basename": "tank/custom-sys"}
		st.docker = map[string]interface{}{"pool": "tank", "dataset": "tank/custom-apps"}
		st.bootPool = "os-boot"
		r, fake := st.buildRegistry(t)
		for _, tc := range []struct {
			name    string
			wantSub string
		}{
			{"boot-pool/ROOT", "boot pool"},
			{"os-boot/ROOT", "boot pool"},
			{"tank/.system", "system or TrueNAS-managed"},
			{"tank/ix-apps", "system or TrueNAS-managed"},
			{"tank/custom-sys", "system dataset"},
			{"tank/custom-apps", "Apps dataset"},
		} {
			_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": tc.name})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("delete_dataset(%q): err = %v, want %q", tc.name, err, tc.wantSub)
			}
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("in-use consumers refused and named", func(t *testing.T) {
		cases := []struct {
			name    string
			target  string
			setup   func(*datasetFakeState)
			wantSub string
		}{
			{
				name:   "SMB share",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.smbShares = []map[string]interface{}{{"id": 3.0, "name": "docs", "path": "/mnt/tank/data/sub"}}
				},
				wantSub: `SMB share "docs"`,
			},
			{
				name:   "NFS share",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.nfsShares = []map[string]interface{}{{"id": 4.0, "path": "/mnt/tank/data"}}
				},
				wantSub: "NFS share id 4",
			},
			{
				name:   "VM disk zvol",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.vms = []map[string]interface{}{{
						"id": 9.0, "name": "dbvm",
						"devices": []interface{}{map[string]interface{}{
							"attributes": map[string]interface{}{"dtype": "DISK", "path": "/dev/zvol/tank/vms/vol0"},
						}},
					}}
				},
				wantSub: `VM "dbvm"`,
			},
			{
				name:   "App host path",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.apps = []map[string]interface{}{{"name": "mediaapp"}}
					st.appCfgs["mediaapp"] = map[string]interface{}{
						"storage": map[string]interface{}{
							"media": map[string]interface{}{
								"type":             "host_path",
								"host_path_config": map[string]interface{}{"path": "/mnt/tank/data/media"},
							},
						},
					}
				},
				wantSub: `app "mediaapp"`,
			},
			{
				name:   "iSCSI extent",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.iscsi = []map[string]interface{}{{"id": 2.0, "name": "lun0", "disk": "zvol/tank/vms/vol0"}}
				},
				wantSub: `iSCSI extent "lun0"`,
			},
			{
				name:   "NVMe-oF namespace",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.nvmet = []map[string]interface{}{{"id": 5.0, "device_path": "zvol/tank/vms/vol0"}}
				},
				wantSub: "NVMe-oF namespace id 5",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := defaultDatasetFakeState()
				tc.setup(st)
				r, fake := st.buildRegistry(t)
				_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": tc.target})
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("err = %v, want %q", err, tc.wantSub)
				}
				assertNoWriteCalls(t, fake)
			})
		}
	})

	t.Run("held snapshot and external clone refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.snapshots = []map[string]interface{}{
			{
				"id":      "tank/data@s1",
				"dataset": "tank/data",
				"holds":   map[string]interface{}{"keep": "1"},
				"properties": map[string]interface{}{
					"used":      map[string]interface{}{"parsed": 100.0},
					"createtxg": map[string]interface{}{"value": "50"},
					"clones":    map[string]interface{}{"value": "tank/other_clone"},
				},
			},
		}
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true})
		if err == nil || !strings.Contains(err.Error(), "hold") || !strings.Contains(err.Error(), "tank/other_clone") {
			t.Errorf("err = %v, want hold and external clone refusals", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("refused under read-only", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, fake := st.buildRegistry(t)
		r.readOnly = true
		if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data"}); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("err = %v, want read-only refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})
}

func TestUpdateDatasetPreviewConfirmAndBinding(t *testing.T) {
	st := defaultDatasetFakeState()
	r, fake := st.buildRegistry(t)

	args := map[string]interface{}{
		"name":        "tank/data",
		"compression": "ZSTD",
		"atime":       "OFF",
		"quota":       2147483648.0, // 2 GiB
		"comments":    "team docs",
	}
	preview, err := r.CallTool(t.Context(), "update_dataset", args)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(preview, "confirmation_required") {
		t.Fatalf("expected confirmation_required, got: %s", preview)
	}
	for _, want := range []string{"LZ4 (INHERITED)", "ZSTD", "2.00 GiB", "team docs"} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview missing %q:\n%s", want, preview)
		}
	}
	if len(fake.called("pool.dataset.update")) != 0 {
		t.Fatalf("pool.dataset.update called during preview")
	}

	tok := replyToken(t, preview)
	// Change current state before confirming -> token must be rejected.
	st.datasets[0]["compression"] = map[string]interface{}{"value": "OFF", "source": "LOCAL"}
	if _, err := r.CallTool(t.Context(), "update_dataset", tokenArgs(args, map[string]interface{}{"confirmation_token": tok})); err == nil {
		t.Fatalf("expected stale token rejection after current property changed")
	}
	if len(fake.called("pool.dataset.update")) != 0 {
		t.Fatalf("pool.dataset.update called on stale token")
	}

	// Fresh preview + confirm executes pool.dataset.update.
	preview2, err := r.CallTool(t.Context(), "update_dataset", args)
	if err != nil {
		t.Fatalf("fresh preview: %v", err)
	}
	out, err := r.CallTool(t.Context(), "update_dataset", tokenArgs(args, map[string]interface{}{"confirmation_token": replyToken(t, preview2)}))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	calls := fake.called("pool.dataset.update")
	if len(calls) != 1 {
		t.Fatalf("pool.dataset.update calls = %d, want 1", len(calls))
	}
	if !strings.Contains(string(calls[0].Params), `"compression":"ZSTD"`) || !strings.Contains(string(calls[0].Params), `"quota":2147483648`) {
		t.Errorf("unexpected pool.dataset.update params: %s", string(calls[0].Params))
	}
	if !strings.Contains(out, `"updated": true`) {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestUpdateDatasetRefusalsAndWarnings(t *testing.T) {
	t.Run("immutable and high-risk arguments refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, fake := st.buildRegistry(t)
		for _, tc := range []struct {
			arg     string
			val     interface{}
			wantSub string
		}{
			{"encryption", true, "encryption settings cannot be changed"},
			{"casesensitivity", "INSENSITIVE", "case sensitivity cannot be changed"},
			{"volblocksize", "64K", "zvol block size cannot be changed"},
			{"type", "VOLUME", "dataset type"},
		} {
			_, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
				"name": "tank/data",
				tc.arg: tc.val,
			})
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("arg %q: err = %v, want %q", tc.arg, err, tc.wantSub)
			}
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("pool root, system dataset, locked dataset, type mismatch, zvol shrink, small quota refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.datasets = append(st.datasets, map[string]interface{}{
			"id":     "tank/locked",
			"name":   "tank/locked",
			"type":   "FILESYSTEM",
			"locked": true,
		})
		r, fake := st.buildRegistry(t)
		cases := []struct {
			name    string
			args    map[string]interface{}
			wantSub string
		}{
			{"pool root", map[string]interface{}{"name": "tank", "compression": "LZ4"}, "pool root"},
			{"system dataset", map[string]interface{}{"name": "tank/.system", "compression": "LZ4"}, "system or TrueNAS-managed"},
			{"locked dataset", map[string]interface{}{"name": "tank/locked", "compression": "LZ4"}, "locked"},
			{"no props", map[string]interface{}{"name": "tank/data"}, "at least one dataset property"},
			{"no-op", map[string]interface{}{"name": "tank/data", "aclmode": "PASSTHROUGH"}, "no changes requested"},
			{"fs prop on volume", map[string]interface{}{"name": "tank/vms/vol0", "recordsize": "64K"}, "applies only to FILESYSTEM"},
			{"volsize on fs", map[string]interface{}{"name": "tank/data", "volsize": 2147483648.0}, "applies only to VOLUME"},
			{"shrink zvol", map[string]interface{}{"name": "tank/vms/vol0", "volsize": 1073741824.0}, "shrinking zvol"},
			{"quota below 1 GiB", map[string]interface{}{"name": "tank/data", "quota": 1048576.0}, "at least 1 GiB"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := r.CallTool(t.Context(), "update_dataset", tc.args)
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Errorf("err = %v, want %q", err, tc.wantSub)
				}
			})
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("growing zvol and risky property warnings", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, _ := st.buildRegistry(t)
		// Grow zvol works in preview
		out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/vms/vol0", "volsize": 21474836480.0, "dry_run": true,
		})
		if err != nil || !strings.Contains(out, "20.00 GiB") {
			t.Errorf("grow zvol preview: err=%v out=%s", err, out)
		}
		// Risky settings emit clear warnings
		warnOut, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "sync": "DISABLED", "readonly": "ON", "deduplication": "ON", "checksum": "OFF", "dry_run": true,
		})
		if err != nil {
			t.Fatalf("risky preview: %v", err)
		}
		for _, w := range []string{"sync=DISABLED", "readonly=ON", "deduplication=ON", "checksum=OFF"} {
			if !strings.Contains(warnOut, w) {
				t.Errorf("warnings missing %q:\n%s", w, warnOut)
			}
		}
	})
}
