package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

type datasetFakeState struct {
	bootPool   string
	sysds      map[string]interface{}
	docker     map[string]interface{}
	datasets   []map[string]interface{}
	snapshots  []map[string]interface{}
	vms        []map[string]interface{}
	vmsErr     bool
	appsErr    bool
	appCfgErr  bool
	apps       []map[string]interface{}
	appCfgs    map[string]map[string]interface{}
	iscsi      []map[string]interface{}
	iscsiErr   bool
	nvmet      []map[string]interface{}
	nvmetErr   bool
	virtErr    bool
	versionErr bool
	// attachmentsNull makes pool.dataset.attachments return null.
	attachmentsNull bool
	// attachments is what pool.dataset.attachments returns per dataset.
	attachments    map[string][]interface{}
	attachmentsErr bool
	smbShares      []map[string]interface{}
	smbErr         bool
	smbNull        bool
	nfsShares      []map[string]interface{}
	nfsErr         bool
	nfsNull        bool
	snapTasks      []map[string]interface{}
	snapTasksErr   bool
	snapTasksNull  bool
	replTasks      []map[string]interface{}
	replTasksErr   bool
	replTasksNull  bool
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
		attachments: map[string][]interface{}{},
		appCfgs:     map[string]map[string]interface{}{},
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
		case "system.info":
			if st.versionErr {
				return nil, map[string]interface{}{"code": -32001, "message": "version lookup failed"}, true
			}
			return nil, nil, false
		case "vm.query":
			if st.vmsErr {
				return nil, map[string]interface{}{"code": -32001, "message": "vm lookup failed"}, true
			}
			return toIfaceSlice(st.vms), nil, true
		case "app.query":
			if st.appsErr {
				return nil, map[string]interface{}{"code": -32001, "message": "app query failed"}, true
			}
			return toIfaceSlice(st.apps), nil, true
		case "app.config":
			if st.appCfgErr {
				return nil, map[string]interface{}{"code": -32001, "message": "app config lookup failed"}, true
			}
			var p []string
			_ = json.Unmarshal(params, &p)
			if len(p) > 0 && st.appCfgs[p[0]] != nil {
				return st.appCfgs[p[0]], nil, true
			}
			return map[string]interface{}{}, nil, true
		case "iscsi.extent.query":
			if st.iscsiErr {
				return nil, map[string]interface{}{"code": -32001, "message": "iscsi lookup failed"}, true
			}
			return toIfaceSlice(st.iscsi), nil, true
		case "nvmet.namespace.query":
			if st.nvmetErr {
				return nil, map[string]interface{}{"code": -32001, "message": "nvmet lookup failed"}, true
			}
			return toIfaceSlice(st.nvmet), nil, true
		case "virt.instance.query":
			if st.virtErr {
				return nil, map[string]interface{}{"code": -32001, "message": "virt lookup failed"}, true
			}
			return []interface{}{}, nil, true
		case "pool.dataset.attachments":
			if st.attachmentsErr {
				return nil, map[string]interface{}{"code": -32001, "message": "attachments lookup failed"}, true
			}
			if st.attachmentsNull {
				return nil, nil, true
			}
			var p []string
			_ = json.Unmarshal(params, &p)
			out := []interface{}{}
			if len(p) > 0 && st.attachments[p[0]] != nil {
				out = st.attachments[p[0]]
			}
			return out, nil, true
		case "sharing.smb.query":
			if st.smbErr {
				return nil, map[string]interface{}{"code": -32001, "message": "smb lookup failed"}, true
			}
			if st.smbNull {
				return nil, nil, true
			}
			return toIfaceSlice(st.smbShares), nil, true
		case "sharing.nfs.query":
			if st.nfsErr {
				return nil, map[string]interface{}{"code": -32001, "message": "nfs lookup failed"}, true
			}
			if st.nfsNull {
				return nil, nil, true
			}
			return toIfaceSlice(st.nfsShares), nil, true
		case "pool.snapshottask.query":
			if st.snapTasksErr {
				return nil, map[string]interface{}{"code": -32001, "message": "snapshottask lookup failed"}, true
			}
			if st.snapTasksNull {
				return nil, nil, true
			}
			return toIfaceSlice(st.snapTasks), nil, true
		case "replication.query":
			if st.replTasksErr {
				return nil, map[string]interface{}{"code": -32001, "message": "replication lookup failed"}, true
			}
			if st.replTasksNull {
				return nil, nil, true
			}
			return toIfaceSlice(st.replTasks), nil, true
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
		"id":             "tank/data/child",
		"name":           "tank/data/child",
		"type":           "FILESYSTEM",
		"mountpoint":     "/mnt/tank/data/child",
		"used":           map[string]interface{}{"parsed": 2048.0},
		"usedbychildren": map[string]interface{}{"parsed": 0.0},
	})
	st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 2048.0}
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
				name:   "SMB share attachment",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.attachments["tank/data"] = []interface{}{map[string]interface{}{"type": "SMB Share", "service": "cifs", "attachments": []interface{}{"docs"}}}
				},
				wantSub: "SMB Share: docs",
			},
			{
				name:   "periodic snapshot task attachment",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.attachments["tank/data"] = []interface{}{map[string]interface{}{"type": "Snapshot Task", "service": nil, "attachments": []interface{}{"tank/data - auto-%Y-%m-%d"}}}
				},
				wantSub: "Snapshot Task: tank/data",
			},
			{
				name:   "stopped VM disk zvol",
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
				name:   "stopped app host path",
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
				name:   "iSCSI extent on zvol",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.iscsi = []map[string]interface{}{{"id": 2.0, "name": "lun0", "disk": "zvol/tank/vms/vol0"}}
				},
				wantSub: `iSCSI extent "lun0"`,
			},
			{
				name:   "NVMe-oF namespace on zvol",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.nvmet = []map[string]interface{}{{"id": 5.0, "device_path": "zvol/tank/vms/vol0"}}
				},
				wantSub: "NVMe-oF namespace id 5",
			},
			{
				name:   "vm.query error fails closed",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.vmsErr = true
				},
				wantSub: "vm lookup failed",
			},
			{
				name:   "app.query error fails closed",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.appsErr = true
				},
				wantSub: "app query failed",
			},
			{
				name:   "app.config error fails closed",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.apps = []map[string]interface{}{{"name": "mediaapp"}}
					st.appCfgErr = true
				},
				wantSub: "app config lookup failed",
			},
			{
				name:   "zvol version lookup error fails closed",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.versionErr = true
				},
				wantSub: "version lookup failed",
			},
			{
				name:   "zvol iSCSI lookup error fails closed",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.iscsiErr = true
				},
				wantSub: "iscsi lookup failed",
			},
			{
				name:   "zvol NVMe-oF lookup error fails closed",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.nvmetErr = true
				},
				wantSub: "nvmet lookup failed",
			},
			{
				name:   "zvol Incus lookup error fails closed",
				target: "tank/vms/vol0",
				setup: func(st *datasetFakeState) {
					st.virtErr = true
				},
				wantSub: "virt lookup failed",
			},
			{
				name:   "null attachments result refused",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.attachmentsNull = true
				},
				wantSub: "unexpected attachments result",
			},
			{
				name:   "attachments lookup fails closed",
				target: "tank/data",
				setup: func(st *datasetFakeState) {
					st.attachmentsErr = true
				},
				wantSub: "attachments lookup failed",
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

func TestDeleteDatasetZvolSkipsAppReads(t *testing.T) {
	st := defaultDatasetFakeState()
	st.apps = []map[string]interface{}{{"name": "mediaapp"}}
	st.appsErr = true
	st.appCfgErr = true
	r, fake := st.buildRegistry(t)

	preview, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/vms/vol0"})
	if err != nil {
		t.Fatalf("zvol delete preview blocked by app error: %v", err)
	}
	if !strings.Contains(preview, "confirmation_required") {
		t.Fatalf("expected confirmation_required, got: %s", preview)
	}
	if len(fake.called("app.query")) != 0 || len(fake.called("app.config")) != 0 {
		t.Errorf("zvol delete called app.query (%d) or app.config (%d), want 0", len(fake.called("app.query")), len(fake.called("app.config")))
	}
}

func TestDeleteDatasetRecursiveWithZvolChild(t *testing.T) {
	newState := func() *datasetFakeState {
		st := defaultDatasetFakeState()
		st.datasets = append(st.datasets, map[string]interface{}{
			"id":             "tank/data/vol0",
			"name":           "tank/data/vol0",
			"type":           "VOLUME",
			"mountpoint":     nil,
			"used":           map[string]interface{}{"parsed": 4096.0},
			"usedbychildren": map[string]interface{}{"parsed": 0.0},
		})
		st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 4096.0}
		return st
	}

	t.Run("zvol child with consumer blocks recursive delete", func(t *testing.T) {
		st := newState()
		st.iscsi = []map[string]interface{}{{"id": 7.0, "name": "childlun", "disk": "zvol/tank/data/vol0"}}
		r, fake := st.buildRegistry(t)

		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{
			"name":      "tank/data",
			"recursive": true,
		})
		if err == nil || !strings.Contains(err.Error(), `iSCSI extent "childlun"`) || !strings.Contains(err.Error(), "zvol tank/data/vol0") {
			t.Errorf("err = %v, want iSCSI consumer refusal for child zvol", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("unused zvol child is listed in preview and deleted recursively", func(t *testing.T) {
		st := newState()
		r, fake := st.buildRegistry(t)

		args := map[string]interface{}{"name": "tank/data", "recursive": true}
		preview, err := r.CallTool(t.Context(), "delete_dataset", args)
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		if !strings.Contains(preview, "tank/data/vol0") || !strings.Contains(preview, "VOLUME") {
			t.Errorf("preview missing zvol child:\n%s", preview)
		}
		tok := replyToken(t, preview)
		out, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{
			"name":               "tank/data",
			"recursive":          true,
			"confirmation_token": tok,
		})
		if err != nil {
			t.Fatalf("execute: %v", err)
		}
		if !strings.Contains(out, `"deleted": true`) || !strings.Contains(out, `"deleted_children_count": 1`) {
			t.Errorf("unexpected output: %s", out)
		}
		if len(fake.called("pool.dataset.delete")) != 1 {
			t.Errorf("pool.dataset.delete calls = %d, want 1", len(fake.called("pool.dataset.delete")))
		}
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

// recursiveDeleteState is tank/data with one child whose used space matches
// usedbychildren, so a recursive delete previews cleanly.
func recursiveDeleteState() *datasetFakeState {
	st := defaultDatasetFakeState()
	st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 2048.0}
	st.datasets[0]["creation"] = map[string]interface{}{"rawvalue": "1700000000"}
	st.datasets = append(st.datasets, map[string]interface{}{
		"id": "tank/data/child", "name": "tank/data/child", "type": "FILESYSTEM",
		"mountpoint": "/mnt/tank/data/child", "used": map[string]interface{}{"parsed": 2048.0},
		"usedbychildren": map[string]interface{}{"parsed": 0.0},
		"creation":       map[string]interface{}{"rawvalue": "1700000100"},
	})
	return st
}

func TestDeleteDatasetTokenBindsChildrenAndIdentity(t *testing.T) {
	args := map[string]interface{}{"name": "tank/data", "recursive": true}
	cases := []struct {
		name   string
		mutate func(st *datasetFakeState)
	}{
		{"child appears after preview", func(st *datasetFakeState) {
			// usedbychildren stays consistent, so only the children bind catches it.
			st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 3072.0}
			st.datasets = append(st.datasets, map[string]interface{}{
				"id": "tank/data/late", "name": "tank/data/late", "type": "FILESYSTEM",
				"mountpoint": "/mnt/tank/data/late", "used": map[string]interface{}{"parsed": 1024.0},
				"usedbychildren": map[string]interface{}{"parsed": 0.0},
			})
		}},
		{"target recreated under the same name", func(st *datasetFakeState) {
			st.datasets[0]["creation"] = map[string]interface{}{"rawvalue": "1700009999"}
		}},
		{"child recreated under the same name", func(st *datasetFakeState) {
			st.datasets[2]["creation"] = map[string]interface{}{"rawvalue": "1700009999"}
		}},
		{"attachment appears after preview", func(st *datasetFakeState) {
			st.attachments["tank/data"] = []interface{}{map[string]interface{}{"type": "Rsync Task", "attachments": []interface{}{"/mnt/tank/data"}}}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := recursiveDeleteState()
			r, fake := st.buildRegistry(t)
			preview, err := r.CallTool(t.Context(), "delete_dataset", args)
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			tc.mutate(st)
			if _, err := r.CallTool(t.Context(), "delete_dataset", tokenArgs(args, map[string]interface{}{"confirmation_token": replyToken(t, preview)})); err == nil {
				t.Fatalf("stale token accepted")
			}
			if n := len(fake.called("pool.dataset.delete")); n != 0 {
				t.Fatalf("pool.dataset.delete called %d time(s) on a stale token", n)
			}
		})
	}
}

func TestDeleteDatasetRecursiveRefusesHiddenAndProtectedDescendants(t *testing.T) {
	t.Run("children used space does not add up", func(t *testing.T) {
		st := recursiveDeleteState()
		// A hidden tank/data/ix-apps-copy style descendant is not listed.
		st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 1048576.0}
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true})
		if err == nil || !strings.Contains(err.Error(), "hidden or TrueNAS-managed descendants") {
			t.Fatalf("err = %v, want hidden descendant refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})
	t.Run("hidden grandchild under a listed child", func(t *testing.T) {
		st := recursiveDeleteState()
		// tank/data/child's used includes a hidden descendant the query omits.
		st.datasets[2]["usedbychildren"] = map[string]interface{}{"parsed": 1024.0}
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true})
		if err == nil || !strings.Contains(err.Error(), `dataset "tank/data/child" has 1024 bytes`) {
			t.Fatalf("err = %v, want hidden grandchild refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})
	t.Run("child reservation above used is accounted", func(t *testing.T) {
		st := recursiveDeleteState()
		st.datasets[2]["reservation"] = map[string]interface{}{"parsed": 4096.0}
		st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 4096.0}
		r, _ := st.buildRegistry(t)
		if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true, "dry_run": true}); err != nil {
			t.Fatalf("reserved child refused: %v", err)
		}
	})
	t.Run("usedbychildren missing fails closed", func(t *testing.T) {
		st := recursiveDeleteState()
		delete(st.datasets[0], "usedbychildren")
		r, _ := st.buildRegistry(t)
		if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true}); err == nil {
			t.Fatalf("recursive delete allowed without usedbychildren")
		}
	})
	t.Run("protected child refused", func(t *testing.T) {
		// Only the per-child check sees this: the target name itself is fine.
		st := recursiveDeleteState()
		st.datasets[2]["id"], st.datasets[2]["name"] = "tank/data/.hidden", "tank/data/.hidden"
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "recursive": true})
		if err == nil || !strings.Contains(err.Error(), "TrueNAS-managed dataset \"tank/data/.hidden\"") {
			t.Fatalf("err = %v, want protected child refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})
}

func TestUpdateDatasetReservationAndConsumerWarnings(t *testing.T) {
	st := defaultDatasetFakeState()
	st.datasets[0]["available"] = map[string]interface{}{"parsed": 10737418240.0} // 10 GiB
	st.attachments["tank/data"] = []interface{}{map[string]interface{}{"type": "NFS Share", "attachments": []interface{}{"/mnt/tank/data"}}}
	r, _ := st.buildRegistry(t)

	out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": "tank/data", "refreservation": 8589934592.0, "dry_run": true})
	if err != nil || !strings.Contains(out, "more than half") {
		t.Errorf("large refreservation: err=%v out=%s", err, out)
	}
	out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": "tank/data", "reservation": 1073741824.0, "dry_run": true})
	if err != nil || strings.Contains(out, "more than half") {
		t.Errorf("small reservation: err=%v out=%s", err, out)
	}
	out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": "tank/data", "exec": "OFF", "dry_run": true})
	if err != nil || !strings.Contains(out, "NFS Share: /mnt/tank/data") {
		t.Errorf("exec change: err=%v out=%s", err, out)
	}
	out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": "tank/data", "compression": "ZSTD", "dry_run": true})
	if err != nil || strings.Contains(out, "NFS Share") {
		t.Errorf("compression change should not look up consumers: err=%v out=%s", err, out)
	}

	// The consumers named in the preview are bound into the token.
	execArgs := map[string]interface{}{"name": "tank/data", "exec": "OFF"}
	preview, err := r.CallTool(t.Context(), "update_dataset", execArgs)
	if err != nil {
		t.Fatalf("exec preview: %v", err)
	}
	st.attachments["tank/data"] = append(st.attachments["tank/data"], map[string]interface{}{"type": "Apps", "attachments": []interface{}{"media"}})
	if _, err := r.CallTool(t.Context(), "update_dataset", tokenArgs(execArgs, map[string]interface{}{"confirmation_token": replyToken(t, preview)})); err == nil {
		t.Errorf("token accepted after a new consumer appeared")
	}

	st.attachmentsErr = true
	if _, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": "tank/data", "readonly": "ON", "dry_run": true}); err == nil {
		t.Errorf("readonly change with failed attachments lookup did not fail closed")
	}
}

func TestDeleteDatasetRefusesDisabledSharesAndTasks(t *testing.T) {
	cases := []struct {
		name      string
		target    string
		recursive bool
		setup     func(*datasetFakeState)
		wantSubs  []string
	}{
		{
			name:   "disabled SMB share on dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.smbShares = []map[string]interface{}{
					{"id": 11.0, "name": "archive", "path": "/mnt/tank/data", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", `SMB share "archive"`, "id 11", "/mnt/tank/data"},
		},
		{
			name:   "disabled SMB share under dataset subdirectory",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.smbShares = []map[string]interface{}{
					{"id": 12.0, "name": "subdocs", "path": "/mnt/tank/data/sub/dir", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", `SMB share "subdocs"`, "/mnt/tank/data/sub/dir"},
		},
		{
			name:   "disabled NFS share on dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.nfsShares = []map[string]interface{}{
					{"id": 21.0, "path": "/mnt/tank/data", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", `NFS share "/mnt/tank/data"`, "id 21"},
		},
		{
			name:   "disabled NFS share under dataset subdirectory",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.nfsShares = []map[string]interface{}{
					{"id": 22.0, "path": "/mnt/tank/data/exports", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", `NFS share "/mnt/tank/data/exports"`, "id 22"},
		},
		{
			name:   "disabled periodic snapshot task on dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.snapTasks = []map[string]interface{}{
					{"id": 31.0, "dataset": "tank/data", "naming_schema": "auto-%Y-%m-%d", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", "periodic snapshot task id 31", "tank/data", "auto-%Y-%m-%d"},
		},
		{
			name:   "disabled periodic snapshot task on zvol",
			target: "tank/vms/vol0",
			setup: func(st *datasetFakeState) {
				st.snapTasks = []map[string]interface{}{
					{"id": 32.0, "dataset": "tank/vms/vol0", "naming_schema": "vm-%Y-%m-%d", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", "periodic snapshot task id 32", "tank/vms/vol0"},
		},
		{
			name:   "disabled push replication task on dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasks = []map[string]interface{}{
					{
						"id": 41.0, "name": "nightly-offsite", "enabled": false,
						"direction": "PUSH", "transport": "SSH",
						"source_datasets": []interface{}{"tank/data"},
						"target_dataset":  "backup/data",
					},
				}
			},
			wantSubs: []string{"disabled", `replication task "nightly-offsite"`, "id 41", "tank/data"},
		},
		{
			name:   "disabled pull replication task targeting dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasks = []map[string]interface{}{
					{
						"id": 42.0, "name": "pull-replica", "enabled": false,
						"direction": "PULL", "transport": "SSH",
						"source_datasets": []interface{}{"remote/data"},
						"target_dataset":  "tank/data",
					},
				}
			},
			wantSubs: []string{"disabled", `replication task "pull-replica"`, "id 42", "tank/data"},
		},
		{
			name:      "disabled SMB share on child dataset refuses recursive delete",
			target:    "tank/data",
			recursive: true,
			setup: func(st *datasetFakeState) {
				st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 2048.0}
				st.datasets = append(st.datasets, map[string]interface{}{
					"id": "tank/data/child", "name": "tank/data/child", "type": "FILESYSTEM",
					"mountpoint": "/mnt/tank/data/child", "used": map[string]interface{}{"parsed": 2048.0},
					"usedbychildren": map[string]interface{}{"parsed": 0.0},
				})
				st.smbShares = []map[string]interface{}{
					{"id": 13.0, "name": "childshare", "path": "/mnt/tank/data/child", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", `SMB share "childshare"`, "/mnt/tank/data/child"},
		},
		{
			name:   "SMB query error fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.smbErr = true
			},
			wantSubs: []string{"smb lookup failed"},
		},
		{
			name:   "NFS query error fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.nfsErr = true
			},
			wantSubs: []string{"nfs lookup failed"},
		},
		{
			name:   "snapshot task query error fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.snapTasksErr = true
			},
			wantSubs: []string{"snapshottask lookup failed"},
		},
		{
			name:   "replication query error fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasksErr = true
			},
			wantSubs: []string{"replication lookup failed"},
		},
		{
			name:   "disabled LOCAL push replication task targeting dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasks = []map[string]interface{}{
					{
						"id": 43.0, "name": "local-copy", "enabled": false,
						"direction": "PUSH", "transport": "LOCAL",
						"source_datasets": []interface{}{"tank/other"},
						"target_dataset":  "tank/data",
					},
				}
			},
			wantSubs: []string{"disabled", `replication task "local-copy"`, "id 43", "tank/data"},
		},
		{
			name:   "disabled LOCAL pull replication task sourcing dataset",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasks = []map[string]interface{}{
					{
						"id": 44.0, "name": "local-pull", "enabled": false,
						"direction": "PULL", "transport": "LOCAL",
						"source_datasets": []interface{}{"tank/data"},
						"target_dataset":  "tank/backup",
					},
				}
			},
			wantSubs: []string{"disabled", `replication task "local-pull"`, "id 44", "tank/data"},
		},
		{
			name:      "disabled LOCAL replication task on child dataset refuses recursive delete",
			target:    "tank/data",
			recursive: true,
			setup: func(st *datasetFakeState) {
				st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 2048.0}
				st.datasets = append(st.datasets, map[string]interface{}{
					"id": "tank/data/child", "name": "tank/data/child", "type": "FILESYSTEM",
					"mountpoint": "/mnt/tank/data/child", "used": map[string]interface{}{"parsed": 2048.0},
					"usedbychildren": map[string]interface{}{"parsed": 0.0},
				})
				st.replTasks = []map[string]interface{}{
					{
						"id": 45.0, "name": "local-child", "enabled": false,
						"direction": "PUSH", "transport": "LOCAL",
						"source_datasets": []interface{}{"tank/other"},
						"target_dataset":  "tank/data/child",
					},
				}
			},
			wantSubs: []string{"disabled", `replication task "local-child"`, "id 45", "tank/data/child"},
		},
		{
			name:      "disabled periodic snapshot task on child dataset refuses recursive delete",
			target:    "tank/data",
			recursive: true,
			setup: func(st *datasetFakeState) {
				st.datasets[0]["usedbychildren"] = map[string]interface{}{"parsed": 2048.0}
				st.datasets = append(st.datasets, map[string]interface{}{
					"id": "tank/data/child", "name": "tank/data/child", "type": "FILESYSTEM",
					"mountpoint": "/mnt/tank/data/child", "used": map[string]interface{}{"parsed": 2048.0},
					"usedbychildren": map[string]interface{}{"parsed": 0.0},
				})
				st.snapTasks = []map[string]interface{}{
					{"id": 31.0, "dataset": "tank/data/child", "naming_schema": "auto-%Y-%m-%d", "enabled": false},
				}
			},
			wantSubs: []string{"disabled", "periodic snapshot task id 31", "tank/data/child"},
		},
		{
			name:   "null SMB share query result fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.smbNull = true
			},
			wantSubs: []string{"unexpected sharing.smb.query result"},
		},
		{
			name:   "null NFS share query result fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.nfsNull = true
			},
			wantSubs: []string{"unexpected sharing.nfs.query result"},
		},
		{
			name:   "null snapshot task query result fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.snapTasksNull = true
			},
			wantSubs: []string{"unexpected pool.snapshottask.query result"},
		},
		{
			name:   "null replication query result fails closed",
			target: "tank/data",
			setup: func(st *datasetFakeState) {
				st.replTasksNull = true
			},
			wantSubs: []string{"unexpected replication.query result"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := defaultDatasetFakeState()
			tc.setup(st)
			r, fake := st.buildRegistry(t)
			args := map[string]interface{}{"name": tc.target}
			if tc.recursive {
				args["recursive"] = true
			}
			_, err := r.CallTool(t.Context(), "delete_dataset", args)
			if err == nil {
				t.Fatalf("expected refusal, got nil")
			}
			for _, sub := range tc.wantSubs {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("err = %q, want substring %q", err.Error(), sub)
				}
			}
			assertNoWriteCalls(t, fake)
		})
	}

	t.Run("unrelated disabled shares and tasks do not block delete and old warning note is gone", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.smbShares = []map[string]interface{}{
			{"id": 1.0, "name": "sibling", "path": "/mnt/tank/data2", "enabled": false},
			{"id": 2.0, "name": "enabled-here", "path": "/mnt/tank/data", "enabled": true},
		}
		st.nfsShares = []map[string]interface{}{
			{"id": 3.0, "path": "/mnt/tank/data2", "enabled": false},
		}
		st.snapTasks = []map[string]interface{}{
			{"id": 4.0, "dataset": "tank", "naming_schema": "auto-%Y-%m-%d", "enabled": false},
			{"id": 5.0, "dataset": "tank/data2", "naming_schema": "auto-%Y-%m-%d", "enabled": false},
		}
		st.replTasks = []map[string]interface{}{
			{
				"id": 6.0, "name": "remote-only", "enabled": false,
				"direction": "PUSH", "transport": "SSH",
				"source_datasets": []interface{}{"tank/other"},
				"target_dataset":  "tank/data", // remote side for PUSH+SSH
			},
			{
				"id": 7.0, "name": "pull-remote-src", "enabled": false,
				"direction": "PULL", "transport": "SSH",
				"source_datasets": []interface{}{"tank/data"}, // remote side for PULL+SSH
				"target_dataset":  "tank/other",
			},
		}
		r, fake := st.buildRegistry(t)
		preview, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/data", "dry_run": true})
		if err != nil {
			t.Fatalf("unexpected refusal: %v", err)
		}
		if strings.Contains(preview, "Disabled shares and tasks are not listed") {
			t.Errorf("preview still contains old generic note:\n%s", preview)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("zvol delete skips share queries", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.smbErr = true
		st.nfsErr = true
		r, fake := st.buildRegistry(t)
		preview, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "tank/vms/vol0", "dry_run": true})
		if err != nil {
			t.Fatalf("zvol delete blocked by share query error: %v", err)
		}
		if len(fake.called("sharing.smb.query")) != 0 || len(fake.called("sharing.nfs.query")) != 0 {
			t.Errorf("zvol delete called share queries unexpectedly")
		}
		if strings.Contains(preview, "Disabled cloud sync") {
			t.Errorf("zvol preview should not include filesystem task note:\n%s", preview)
		}
	})
}

func TestDatasetActionsRejectLeadingTrailingWhitespace(t *testing.T) {
	st := defaultDatasetFakeState()
	r, fake := st.buildRegistry(t)

	for _, name := range []string{" tank/data", "tank/data ", "\ttank/data", "tank/data\n"} {
		if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": name, "dry_run": true}); err == nil || !strings.Contains(err.Error(), "leading or trailing whitespace") {
			t.Errorf("delete_dataset(%q): err = %v, want whitespace refusal", name, err)
		}
		if _, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{"name": name, "compression": "ZSTD", "dry_run": true}); err == nil || !strings.Contains(err.Error(), "leading or trailing whitespace") {
			t.Errorf("update_dataset(%q): err = %v, want whitespace refusal", name, err)
		}
	}
	if _, err := r.CallTool(t.Context(), "delete_dataset", map[string]interface{}{"name": "   ", "dry_run": true}); err == nil || !strings.Contains(err.Error(), "dataset name is required") {
		t.Errorf("delete_dataset whitespace-only: err = %v, want required error", err)
	}
	if len(fake.called("pool.dataset.query")) != 0 {
		t.Errorf("whitespace-padded dataset names should be rejected before querying TrueNAS")
	}
	assertNoWriteCalls(t, fake)
}

func TestUpdateDatasetWarningsAndOversizedReservation(t *testing.T) {
	const gib = 1073741824.0

	t.Run("checksum FLETCHER2 warns, FLETCHER4 does not", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, _ := st.buildRegistry(t)

		out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "checksum": "FLETCHER2", "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "FLETCHER2") || !strings.Contains(out, "weak") {
			t.Errorf("expected weak checksum warning for FLETCHER2:\n%s", out)
		}

		out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "checksum": "FLETCHER4", "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(out, "weak") {
			t.Errorf("unexpected weak checksum warning for FLETCHER4:\n%s", out)
		}
	})

	t.Run("quota below refquota warns across all update combinations", func(t *testing.T) {
		st := defaultDatasetFakeState()
		r, _ := st.buildRegistry(t)

		// Both set in the same call with quota < refquota.
		out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "quota": 2 * gib, "refquota": 4 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "below refquota") {
			t.Errorf("expected quota-below-refquota warning:\n%s", out)
		}

		// Quota >= refquota does not warn.
		out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "quota": 4 * gib, "refquota": 2 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(out, "below refquota") {
			t.Errorf("unexpected quota-below-refquota warning when quota >= refquota:\n%s", out)
		}

		// Lowering quota below existing refquota warns.
		st.datasets[0]["refquota"] = map[string]interface{}{"parsed": 5 * gib}
		out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "quota": 2 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "below refquota") {
			t.Errorf("expected warning when lowering quota below existing refquota:\n%s", out)
		}

		// Raising refquota above existing quota warns.
		st.datasets[0]["quota"] = map[string]interface{}{"parsed": 3 * gib}
		st.datasets[0]["refquota"] = map[string]interface{}{"parsed": nil}
		out, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "refquota": 6 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(out, "below refquota") {
			t.Errorf("expected warning when raising refquota above existing quota:\n%s", out)
		}
	})

	t.Run("oversized reservation and refreservation are refused", func(t *testing.T) {
		st := defaultDatasetFakeState()
		st.datasets[0]["available"] = map[string]interface{}{"parsed": 10 * gib}
		st.datasets[0]["used"] = map[string]interface{}{"parsed": 2 * gib}
		st.datasets[0]["usedbydataset"] = map[string]interface{}{"parsed": 1 * gib}
		r, fake := st.buildRegistry(t)

		// Reservation of 20 GiB > 2 GiB used + 10 GiB available (12 GiB max) -> refused.
		_, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "reservation": 20 * gib, "dry_run": true,
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds the available space") {
			t.Errorf("expected oversized reservation refusal, got: %v", err)
		}

		// Refreservation of 12 GiB > 1 GiB usedbydataset + 10 GiB available (11 GiB max) -> refused.
		_, err = r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "refreservation": 12 * gib, "dry_run": true,
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds the available space") {
			t.Errorf("expected oversized refreservation refusal, got: %v", err)
		}

		// Reservation of 11 GiB <= 2 GiB used + 10 GiB available (12 GiB max) -> allowed with warning.
		out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "reservation": 11 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("reservation within used+available unexpectedly failed: %v", err)
		}
		if !strings.Contains(out, "more than half") {
			t.Errorf("expected more-than-half warning for 11 GiB reservation:\n%s", out)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("refquota does not trigger the reservation refusal", func(t *testing.T) {
		// refquota 10 GiB with 9 GiB referenced and 50 GiB in children:
		// available is clamped to 1 GiB, but ZFS checks reservation against
		// the parent's free space, so reservation=100 GiB is allowed.
		st := defaultDatasetFakeState()
		st.datasets[0]["refquota"] = map[string]interface{}{"parsed": 10 * gib}
		st.datasets[0]["available"] = map[string]interface{}{"parsed": 1 * gib}
		st.datasets[0]["used"] = map[string]interface{}{"parsed": 59 * gib}
		st.datasets[0]["usedbydataset"] = map[string]interface{}{"parsed": 9 * gib}
		r, fake := st.buildRegistry(t)
		out, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "reservation": 100 * gib, "dry_run": true,
		})
		if err != nil {
			t.Fatalf("reservation with refquota unexpectedly refused: %v", err)
		}
		if !strings.Contains(out, "more than half") {
			t.Errorf("expected more-than-half warning:\n%s", out)
		}

		// refquota 10 GiB with 8 GiB referenced (2 GiB usedbydataset, the rest
		// shared with snapshots): refreservation=6 GiB is allowed.
		st = defaultDatasetFakeState()
		st.datasets[0]["refquota"] = map[string]interface{}{"parsed": 10 * gib}
		st.datasets[0]["available"] = map[string]interface{}{"parsed": 2 * gib}
		st.datasets[0]["used"] = map[string]interface{}{"parsed": 8 * gib}
		st.datasets[0]["usedbydataset"] = map[string]interface{}{"parsed": 2 * gib}
		r, fake2 := st.buildRegistry(t)
		if _, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "refreservation": 6 * gib, "dry_run": true,
		}); err != nil {
			t.Fatalf("refreservation with refquota unexpectedly refused: %v", err)
		}

		// Removing the refquota in the same call restores the refusal.
		if _, err := r.CallTool(t.Context(), "update_dataset", map[string]interface{}{
			"name": "tank/data", "refquota": 0.0, "refreservation": 6 * gib, "dry_run": true,
		}); err == nil || !strings.Contains(err.Error(), "exceeds the available space") {
			t.Errorf("expected refusal when refquota is removed in the same call, got: %v", err)
		}
		assertNoWriteCalls(t, fake)
		assertNoWriteCalls(t, fake2)
	})
}
