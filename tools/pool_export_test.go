package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type poolExportFakeState struct {
	bootPool       string
	sysds          map[string]interface{}
	docker         map[string]interface{}
	pools          []map[string]interface{}
	datasets       []map[string]interface{}
	attachments    []interface{}
	attachmentsErr bool
	jobState       string
	jobErr         string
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
		attachments: []interface{}{},
		jobState:    "SUCCESS",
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
		case "pool.attachments":
			if st.attachmentsErr {
				return nil, map[string]interface{}{"code": -32001, "message": "attachments lookup failed"}, true
			}
			return st.attachments, nil, true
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

func exportAttachments() []interface{} {
	return []interface{}{
		map[string]interface{}{"type": "SMB Share", "service": "cifs", "attachments": []interface{}{"files"}},
		map[string]interface{}{"type": "Replication", "service": nil, "attachments": []interface{}{"tank/data to backup"}},
		map[string]interface{}{"type": "Docker", "service": "docker", "attachments": []interface{}{"tank"}},
	}
}

func TestExportPoolPlainExportWarnsAboutAttachmentsAndProceeds(t *testing.T) {
	st := defaultPoolExportFakeState()
	st.docker = map[string]interface{}{"pool": "tank", "dataset": "tank/ix-apps"}
	st.attachments = exportAttachments()
	r, fake := st.buildRegistry(t)

	preview, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	for _, want := range []string{
		"confirmation_required", "tank/data", "tank/vms/vol0",
		"SMB Share: files", "Replication: tank/data to backup", "Docker: tank",
		"disabled until the pool is re-imported", "terminates every process", "Apps pool",
	} {
		if !strings.Contains(preview, want) {
			t.Errorf("preview missing %q:\n%s", want, preview)
		}
	}
	if len(fake.called("pool.export")) != 0 {
		t.Fatalf("pool.export called during preview")
	}

	out, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{
		"pool":               "tank",
		"confirmation_token": replyToken(t, preview),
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
	if !strings.Contains(out, `"exported": true`) {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestExportPoolCascadeShowsDeletionsAndNeedsItsOwnToken(t *testing.T) {
	st := defaultPoolExportFakeState()
	st.docker = map[string]interface{}{"pool": "tank", "dataset": "tank/ix-apps"}
	st.attachments = exportAttachments()
	r, fake := st.buildRegistry(t)

	plain, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
	if err != nil {
		t.Fatalf("plain preview: %v", err)
	}
	if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{
		"pool": "tank", "cascade": true, "confirmation_token": replyToken(t, plain),
	}); err == nil {
		t.Fatalf("plain-export token accepted for cascade=true")
	}

	args := map[string]interface{}{"pool": "tank", "cascade": true}
	preview, err := r.CallTool(t.Context(), "export_pool", args)
	if err != nil {
		t.Fatalf("cascade preview: %v", err)
	}
	for _, want := range []string{"permanently DELETED", "SMB Share: files", "cascade=true unsets it"} {
		if !strings.Contains(preview, want) {
			t.Errorf("cascade preview missing %q:\n%s", want, preview)
		}
	}
	if _, err := r.CallTool(t.Context(), "export_pool", tokenArgs(args, map[string]interface{}{"confirmation_token": replyToken(t, preview)})); err != nil {
		t.Fatalf("cascade execute: %v", err)
	}
	calls := fake.called("pool.export")
	if len(calls) != 1 || !strings.Contains(string(calls[0].Params), `"cascade":true`) || !strings.Contains(string(calls[0].Params), `"destroy":false`) {
		t.Errorf("unexpected pool.export calls: %+v", calls)
	}
}

func TestExportPoolTokenBindsDatasetsAttachmentsAndGUID(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(st *poolExportFakeState)
	}{
		{"dataset added after preview", func(st *poolExportFakeState) {
			st.datasets = append(st.datasets, map[string]interface{}{"id": "tank/new", "name": "tank/new", "type": "FILESYSTEM", "mountpoint": "/mnt/tank/new"})
		}},
		{"dataset recreated under the same name", func(st *poolExportFakeState) {
			st.datasets[1]["creation"] = map[string]interface{}{"rawvalue": "1700009999"}
		}},
		{"attachment added after preview", func(st *poolExportFakeState) {
			st.attachments = []interface{}{map[string]interface{}{"type": "NFS Share", "attachments": []interface{}{"/mnt/tank/data"}}}
		}},
		{"different pool under the same name", func(st *poolExportFakeState) {
			st.pools[0]["guid"] = "999"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := defaultPoolExportFakeState()
			st.datasets[1]["creation"] = map[string]interface{}{"rawvalue": "1700000000"}
			r, fake := st.buildRegistry(t)
			preview, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			tc.mutate(st)
			if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{
				"pool": "tank", "confirmation_token": replyToken(t, preview),
			}); err == nil {
				t.Fatalf("stale token accepted")
			}
			if len(fake.called("pool.export")) != 0 {
				t.Fatalf("pool.export called on a stale token")
			}
		})
	}
}

func TestExportPoolAttachmentsLookupFailsClosedAndDestroyIsGone(t *testing.T) {
	st := defaultPoolExportFakeState()
	st.attachmentsErr = true
	r, fake := st.buildRegistry(t)
	if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"}); err == nil || !strings.Contains(err.Error(), "attachments lookup failed") {
		t.Errorf("err = %v, want attachments lookup failure", err)
	}
	st.attachmentsErr = false
	if _, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank", "destroy": true}); err == nil {
		t.Errorf("destroy=true accepted; export_pool must not offer destroy")
	}
	assertNoWriteCalls(t, fake)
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
		_, err := r.CallTool(t.Context(), "export_pool", map[string]interface{}{"pool": "tank"})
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
