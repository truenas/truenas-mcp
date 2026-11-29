package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type poolExportFakeState struct {
	bootPool  string
	sysds     map[string]interface{}
	docker    map[string]interface{}
	pools     []map[string]interface{}
	datasets  []map[string]interface{}
	smbShares []map[string]interface{}
	nfsShares []map[string]interface{}
	vms       []map[string]interface{}
	apps      []map[string]interface{}
	appCfgs   map[string]map[string]interface{}
	iscsi     []map[string]interface{}
	nvmet     []map[string]interface{}
	jobState  string
	jobErr    string
}

func defaultPoolExportFakeState() *poolExportFakeState {
	return &poolExportFakeState{
		bootPool: "boot-pool",
		sysds:    map[string]interface{}{"pool": "boot-pool", "basename": "boot-pool/.system"},
		docker:   map[string]interface{}{"pool": "otherpool", "dataset": "otherpool/ix-apps"},
		pools: []map[string]interface{}{
			{
				"id":      2.0,
				"name":    "tank",
				"guid":    "1234567890",
				"status":  "ONLINE",
				"healthy": true,
				"path":    "/mnt/tank",
			},
		},
		datasets: []map[string]interface{}{
			{"id": "tank", "name": "tank", "type": "FILESYSTEM", "mountpoint": "/mnt/tank", "used": map[string]interface{}{"parsed": 4096.0}},
			{"id": "tank/data", "name": "tank/data", "type": "FILESYSTEM", "mountpoint": "/mnt/tank/data", "used": map[string]interface{}{"parsed": 1048576.0}},
			{"id": "tank/vms/vol0", "name": "tank/vms/vol0", "type": "VOLUME", "mountpoint": nil, "used": map[string]interface{}{"parsed": 2097152.0}},
		},
		appCfgs:  map[string]map[string]interface{}{},
		jobState: "SUCCESS",
	}
}

func (st *poolExportFakeState) buildRegistry(t *testing.T) (*Registry, *fakeMiddleware) {
	t.Helper()
	origWait, origPoll := poolExportJobWait, poolExportJobPoll
	poolExportJobWait = 2 * time.Second
	poolExportJobPoll = 5 * time.Millisecond
	t.Cleanup(func() {
		poolExportJobWait = origWait
		poolExportJobPoll = origPoll
	})

	client, fake := newFakeClientWith(t, nil, nil)
	fake.handle = func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
		switch method {
		case "boot.get_state":
			return map[string]interface{}{"name": st.bootPool}, nil, true
		case "systemdataset.config":
			return st.sysds, nil, true
		case "docker.config":
			return st.docker, nil, true
		case "pool.query":
			return toIfaceSlice(st.pools), nil, true
		case "pool.dataset.query":
			return toIfaceSlice(st.datasets), nil, true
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
		case "pool.export":
			return 42.0, nil, true
		case "core.get_jobs":
			return []interface{}{
				map[string]interface{}{
					"id":     42.0,
					"method": "pool.export",
					"state":  st.jobState,
					"error":  st.jobErr,
				},
			}, nil, true
		}
		return nil, nil, false
	}
	return NewRegistry(client, nil), fake
}

func TestExportPoolPreviewListsConsumersAndDefaultsDestroyFalse(t *testing.T) {
	st := defaultPoolExportFakeState()
	st.docker = map[string]interface{}{"pool": "tank", "dataset": "tank/ix-apps"}
	st.smbShares = []map[string]interface{}{{"id": 1.0, "name": "files", "path": "/mnt/tank/data"}}
	st.nfsShares = []map[string]interface{}{{"id": 2.0, "path": "/mnt/tank/data"}}
	st.vms = []map[string]interface{}{{
		"id": 3.0, "name": "appvm",
		"devices": []interface{}{map[string]interface{}{
			"attributes": map[string]interface{}{"dtype": "DISK", "path": "/dev/zvol/tank/vms/vol0"},
		}},
	}}
	st.apps = []map[string]interface{}{{"name": "photos"}}
	st.appCfgs["photos"] = map[string]interface{}{
		"storage": map[string]interface{}{
			"data": map[string]interface{}{
				"type":             "host_path",
				"host_path_config": map[string]interface{}{"path": "/mnt/tank/data/photos"},
			},
		},
	}
	r, fake := st.buildRegistry(t)

	preview, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if !strings.Contains(preview, "confirmation_required") {
		t.Fatalf("expected confirmation_required, got: %s", preview)
	}
	for _, want := range []string{
		"tank/data", "tank/vms/vol0",
		`SMB share \"files\"`, "NFS share id 2", `VM \"appvm\"`, `app \"photos\"`, "Apps pool",
	} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview missing %q:\n%s", want, preview)
		}
	}
	if len(fake.called("pool.export")) != 0 {
		t.Fatalf("pool.export called during preview")
	}

	// Confirming exports with destroy=false, cascade=false, restart_services=false.
	tok := replyToken(t, preview)
	out, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{
		"pool":               "tank",
		"confirmation_token": tok,
	})
	if err != nil {
		t.Fatalf("execute export: %v", err)
	}
	calls := fake.called("pool.export")
	if len(calls) != 1 {
		t.Fatalf("pool.export calls = %d, want 1", len(calls))
	}
	wantParams := `[2,{"cascade":false,"destroy":false,"restart_services":false}]`
	if string(calls[0].Params) != wantParams {
		t.Errorf("pool.export params = %s, want %s", string(calls[0].Params), wantParams)
	}
	if !strings.Contains(out, `"exported": true`) || !strings.Contains(out, `"destroyed": false`) {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestExportPoolDestroyOptInAndBinding(t *testing.T) {
	st := defaultPoolExportFakeState()
	r, fake := st.buildRegistry(t)

	// Preview with destroy=false; trying to reuse that token with destroy=true MUST fail!
	safePreview, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
	if err != nil {
		t.Fatalf("safe preview: %v", err)
	}
	if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{
		"pool": "tank", "destroy": true, "confirmation_token": replyToken(t, safePreview),
	}); err == nil {
		t.Fatalf("expected token rejection when escalating destroy=false to destroy=true")
	}
	if len(fake.called("pool.export")) != 0 {
		t.Fatalf("pool.export called with mismatched destroy flag")
	}

	// Explicit destroy=true preview & confirm.
	destroyArgs := map[string]interface{}{"pool": "tank", "destroy": true}
	destroyPreview, err := r.CallTool(t.Context(), "export_pool", destroyArgs)
	if err != nil {
		t.Fatalf("destroy preview: %v", err)
	}
	if !strings.Contains(destroyPreview, "permanently wipes all data") {
		t.Errorf("destroy preview missing wipe warning:\n%s", destroyPreview)
	}
	out, err := r.CallTool(t.Context(), "export_pool", tokenArgs(destroyArgs, map[string]interface{}{
		"confirmation_token": replyToken(t, destroyPreview),
	}))
	if err != nil {
		t.Fatalf("execute destroy: %v", err)
	}
	calls := fake.called("pool.export")
	if len(calls) != 1 || !strings.Contains(string(calls[0].Params), `"destroy":true`) {
		t.Errorf("unexpected pool.export destroy params: %+v", calls)
	}
	if !strings.Contains(out, `"destroyed": true`) {
		t.Errorf("unexpected destroy output: %s", out)
	}
}

func TestExportPoolRefusalsAndJobFailure(t *testing.T) {
	t.Run("boot pool refused", func(t *testing.T) {
		st := defaultPoolExportFakeState()
		st.bootPool = "custom-boot"
		r, fake := st.buildRegistry(t)
		for _, pool := range []string{"boot-pool", "freenas-boot", "custom-boot"} {
			_, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": pool})
			if err == nil || !strings.Contains(err.Error(), "boot pool") {
				t.Errorf("export_pool(%q): err = %v, want boot pool refusal", pool, err)
			}
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("system dataset pool refused", func(t *testing.T) {
		st := defaultPoolExportFakeState()
		st.sysds = map[string]interface{}{"pool": "tank", "basename": "tank/.system"}
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank", "destroy": true})
		if err == nil || !strings.Contains(err.Error(), "system dataset") {
			t.Errorf("err = %v, want system dataset refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("missing pool refused", func(t *testing.T) {
		st := defaultPoolExportFakeState()
		r, fake := st.buildRegistry(t)
		_, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "missing"})
		if err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("err = %v, want not found", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("refused under read-only", func(t *testing.T) {
		st := defaultPoolExportFakeState()
		r, fake := st.buildRegistry(t)
		r.readOnly = true
		if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"}); err == nil || !strings.Contains(err.Error(), "read-only") {
			t.Errorf("err = %v, want read-only refusal", err)
		}
		assertNoWriteCalls(t, fake)
	})

	t.Run("failed export job returns error", func(t *testing.T) {
		st := defaultPoolExportFakeState()
		st.jobState = "FAILED"
		st.jobErr = "pool is busy"
		r, _ := st.buildRegistry(t)
		preview, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
		if err != nil {
			t.Fatalf("preview: %v", err)
		}
		_, err = r.CallTool(t.Context(), "export_pool", map[string]interface{}{
			"pool":               "tank",
			"confirmation_token": replyToken(t, preview),
		})
		if err == nil || !strings.Contains(err.Error(), "FAILED") || !strings.Contains(err.Error(), "pool is busy") {
			t.Errorf("err = %v, want FAILED job error", err)
		}
	})
}
