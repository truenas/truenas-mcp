package tools

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/tasks"
)

type poolCreateFake struct {
	mu       sync.Mutex
	pools    map[string]map[string]interface{}
	datasets map[string]map[string]interface{}
	boot     map[string]interface{}
	disks    map[string]map[string]interface{}
	unused   map[string]map[string]interface{}
	used     map[string]map[string]interface{}
	jobs     []map[string]interface{}
	failGet  map[string]bool

	nextPoolID int
	nextJobID  int
	// jobSequence, if non-empty, supplies the job state on each successive
	// core.get_jobs poll for the created pool job. The last entry repeats.
	jobSequence []string
	jobPolls    int
	jobError    string
	jobGone     bool
	jobMethod   string
	// skipCreatePool skips inserting the pool into f.pools on SUCCESS.
	skipCreatePool bool
	// skipCreateDataset skips inserting the root dataset into f.datasets on SUCCESS.
	skipCreateDataset bool
	// createdPoolRawSize, if > 0, overrides the pool.query size/free on created pools.
	createdPoolRawSize float64
	// createdDatasetUsed / createdDatasetAvail, if createdDatasetAvail > 0,
	// override the root dataset used/available properties on created pools.
	createdDatasetUsed  float64
	createdDatasetAvail float64
	// poolOnFailure inserts the pool into f.pools when the job FAILS, as a
	// failure after the middleware's rollback step can leave it in place.
	poolOnFailure bool
	// failPoolQueryAfterCreate makes pool.query fail once pool.create ran.
	failPoolQueryAfterCreate bool
	// version, if set, is the system.info version.
	version string
	// vmDevices are the vm.device.query rows.
	vmDevices []interface{}
}

func newPoolCreateFake() *poolCreateFake {
	f := &poolCreateFake{
		pools:      map[string]map[string]interface{}{},
		datasets:   map[string]map[string]interface{}{},
		boot:       diskActionBootState(),
		disks:      map[string]map[string]interface{}{},
		unused:     map[string]map[string]interface{}{},
		used:       map[string]map[string]interface{}{},
		failGet:    map[string]bool{},
		nextPoolID: 1,
		nextJobID:  70,
		jobMethod:  poolCreateMethod,
	}

	// Boot disk
	f.disks["nvme0n1"] = diskRow("nvme0n1", "FAKE-SERIAL-BOOT", 2.5e11, nil)
	f.used["nvme0n1"] = map[string]interface{}{
		"name": "nvme0n1", "size": 2.5e11, "serial": "FAKE-SERIAL-BOOT",
		"identifier": "{serial_lunid}FAKE-SERIAL-BOOT", "imported_zpool": "boot-pool",
	}

	// Four clean 4 TB unused disks for RAIDZ1 tests
	for _, d := range []string{"sda", "sdb", "sdc", "sdd"} {
		ser := "FAKE-SERIAL-" + strings.ToUpper(d)
		f.disks[d] = diskRow(d, ser, tb4, nil)
		f.unused[d] = map[string]interface{}{
			"name": d, "size": tb4, "serial": ser,
			"identifier": "{serial_lunid}" + ser, "model": "FAKE DISK",
		}
	}

	// Extra unused 8 TB disk for multi-vdev / mismatch tests
	f.disks["sde"] = diskRow("sde", "FAKE-SERIAL-SDE", tb8, nil)
	f.unused["sde"] = map[string]interface{}{
		"name": "sde", "size": tb8, "serial": "FAKE-SERIAL-SDE",
		"identifier": "{serial_lunid}FAKE-SERIAL-SDE", "model": "FAKE DISK",
	}

	// Disk belonging to an existing imported pool ("existing")
	f.pools["existing"] = map[string]interface{}{
		"id": 9.0, "name": "existing", "status": "ONLINE", "healthy": true,
		"topology": map[string]interface{}{
			"data": []interface{}{leaf("sdf", "901", "ONLINE", 0, 0, 0)},
		},
	}
	f.disks["sdf"] = diskRow("sdf", "FAKE-SERIAL-SDF", tb4, "existing")
	f.used["sdf"] = map[string]interface{}{
		"name": "sdf", "size": tb4, "serial": "FAKE-SERIAL-SDF",
		"identifier": "{serial_lunid}FAKE-SERIAL-SDF", "imported_zpool": "existing",
	}

	// Two disks carrying labels from an exported (not-imported) pool "oldtank"
	for _, d := range []string{"sdg", "sdh"} {
		ser := "FAKE-SERIAL-" + strings.ToUpper(d)
		f.disks[d] = diskRow(d, ser, tb4, nil)
		f.used[d] = map[string]interface{}{
			"name": d, "size": tb4, "serial": ser,
			"identifier": "{serial_lunid}" + ser, "model": "FAKE DISK",
			"exported_zpool": "oldtank", "imported_zpool": nil,
		}
	}

	// Disk with a duplicate serial
	f.disks["sdi"] = diskRow("sdi", "FAKE-SERIAL-DUP", tb4, nil)
	f.unused["sdi"] = map[string]interface{}{
		"name": "sdi", "size": tb4, "serial": "FAKE-SERIAL-DUP",
		"identifier": "{serial_lunid}FAKE-SERIAL-DUP", "duplicate_serial": []interface{}{"sdz"},
	}

	return f
}

func (f *poolCreateFake) buildCreatedPoolRow(payload map[string]interface{}) (map[string]interface{}, map[string]interface{}) {
	name, _ := payload["name"].(string)
	topo, _ := payload["topology"].(map[string]interface{})
	rawData, _ := topo["data"].([]interface{})
	dataVdevs := make([]interface{}, 0, len(rawData))
	var totalSize float64
	var totalUsable int64
	for i, item := range rawData {
		m, _ := item.(map[string]interface{})
		vType, _ := m["type"].(string)
		rawDisks, _ := m["disks"].([]interface{})
		vdevSizes := make([]int64, 0, len(rawDisks))
		if vType == "STRIPE" {
			for j, d := range rawDisks {
				dn, _ := d.(string)
				dataVdevs = append(dataVdevs, leaf(dn, "500"+string(rune('0'+i))+string(rune('0'+j)), "ONLINE", 0, 0, 0))
				if r, ok := f.disks[dn]; ok {
					if sz, ok := r["size"].(float64); ok {
						totalSize += sz
						vdevSizes = append(vdevSizes, int64(sz))
					}
				}
			}
			if _, usable, ok, _ := createPoolVdevUsable(vType, vdevSizes); ok {
				totalUsable += usable
			}
			continue
		}
		kids := make([]map[string]interface{}, 0, len(rawDisks))
		for j, d := range rawDisks {
			dn, _ := d.(string)
			kids = append(kids, leaf(dn, "600"+string(rune('0'+i))+string(rune('0'+j)), "ONLINE", 0, 0, 0))
			if r, ok := f.disks[dn]; ok {
				if sz, ok := r["size"].(float64); ok {
					totalSize += sz
					vdevSizes = append(vdevSizes, int64(sz))
				}
			}
		}
		if _, usable, ok, _ := createPoolVdevUsable(vType, vdevSizes); ok {
			totalUsable += usable
		}
		vName := strings.ToLower(vType) + "-" + string(rune('0'+i))
		dataVdevs = append(dataVdevs, diskVdev(vType, vName, "700"+string(rune('0'+i)), kids...))
	}
	if f.createdPoolRawSize > 0 {
		totalSize = f.createdPoolRawSize
	}
	id := float64(f.nextPoolID)
	f.nextPoolID++
	poolRow := map[string]interface{}{
		"id":        id,
		"name":      name,
		"status":    "ONLINE",
		"healthy":   true,
		"size":      totalSize,
		"allocated": 1e6,
		"free":      totalSize - 1e6,
		"scan":      map[string]interface{}{"function": nil, "state": nil},
		"topology": map[string]interface{}{
			"data":    dataVdevs,
			"log":     []interface{}{},
			"cache":   []interface{}{},
			"spare":   []interface{}{},
			"special": []interface{}{},
			"dedup":   []interface{}{},
		},
	}
	used := 200_000.0
	avail := float64(totalUsable) - used
	if avail < 0 {
		avail = 0
	}
	if f.createdDatasetAvail > 0 {
		used = f.createdDatasetUsed
		avail = f.createdDatasetAvail
	}
	dsRow := map[string]interface{}{
		"id":        name,
		"name":      name,
		"used":      map[string]interface{}{"parsed": used, "value": formatBytes(int64(used))},
		"available": map[string]interface{}{"parsed": avail, "value": formatBytes(int64(avail))},
	}
	return poolRow, dsRow
}

func (f *poolCreateFake) handle(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failGet[method] {
		return nil, map[string]interface{}{"code": -32001, "message": "fake " + method + " failure"}, true
	}
	var p []interface{}
	_ = json.Unmarshal(params, &p)
	switch method {
	case "boot.get_state":
		return f.boot, nil, true
	case "system.info":
		if f.version == "" {
			return nil, nil, false
		}
		return map[string]interface{}{"hostname": "nas", "version": f.version, "uptime_seconds": 100}, nil, true
	case "vm.device.query":
		out := append([]interface{}{}, f.vmDevices...)
		return out, nil, true
	case "pool.query":
		if f.failPoolQueryAfterCreate && len(f.jobs) > 0 {
			return nil, map[string]interface{}{"code": -32001, "message": "fake pool.query failure"}, true
		}
		var filters []interface{}
		if len(p) > 0 {
			filters, _ = p[0].([]interface{})
		}
		out := []interface{}{}
		for _, row := range f.pools {
			if jobMatchesFilters(row, filters) {
				out = append(out, row)
			}
		}
		return out, nil, true
	case "pool.dataset.query":
		var filters []interface{}
		if len(p) > 0 {
			filters, _ = p[0].([]interface{})
		}
		out := []interface{}{}
		for _, row := range f.datasets {
			if jobMatchesFilters(row, filters) {
				out = append(out, row)
			}
		}
		return out, nil, true
	case "disk.query":
		out := []interface{}{}
		for _, row := range f.disks {
			out = append(out, row)
		}
		return out, nil, true
	case "disk.details":
		var opts map[string]interface{}
		if len(p) > 0 {
			opts, _ = p[0].(map[string]interface{})
		}
		if jp, _ := opts["join_partitions"].(bool); !jp {
			return nil, map[string]interface{}{"code": -32001, "message": "disk.details must be called with join_partitions: true"}, true
		}
		used := make([]interface{}, 0, len(f.used))
		for _, row := range f.used {
			used = append(used, row)
		}
		unused := make([]interface{}, 0, len(f.unused))
		for _, row := range f.unused {
			unused = append(unused, row)
		}
		return map[string]interface{}{"used": used, "unused": unused}, nil, true
	case "pool.create":
		payload, _ := p[0].(map[string]interface{})
		jobID := f.nextJobID
		f.nextJobID++
		initialState := "SUCCESS"
		if len(f.jobSequence) > 0 {
			initialState = f.jobSequence[0]
		}
		job := map[string]interface{}{
			"id":           float64(jobID),
			"method":       f.jobMethod,
			"state":        initialState,
			"arguments":    p,
			"time_started": map[string]interface{}{"$date": 1767225600000.0},
			"progress":     map[string]interface{}{"percent": 100.0, "description": "", "extra": nil},
		}
		if f.jobError != "" {
			job["error"] = f.jobError
		}
		f.jobs = append(f.jobs, job)
		if initialState == "SUCCESS" && !f.skipCreatePool {
			name, _ := payload["name"].(string)
			poolRow, dsRow := f.buildCreatedPoolRow(payload)
			f.pools[name] = poolRow
			if !f.skipCreateDataset {
				f.datasets[name] = dsRow
			}
			job["result"] = f.pools[name]
		}
		return jobID, nil, true
	case "core.get_jobs":
		if f.jobGone {
			return []interface{}{}, nil, true
		}
		var filters []interface{}
		if len(p) > 0 {
			filters, _ = p[0].([]interface{})
		}
		out := []interface{}{}
		for _, j := range f.jobs {
			if !jobMatchesFilters(j, filters) {
				continue
			}
			if len(f.jobSequence) > 0 {
				idx := f.jobPolls
				if idx >= len(f.jobSequence) {
					idx = len(f.jobSequence) - 1
				}
				f.jobPolls++
				st := f.jobSequence[idx]
				j["state"] = st
				if (st == "SUCCESS" && !f.skipCreatePool) || (st == "FAILED" && f.poolOnFailure) {
					if args, ok := j["arguments"].([]interface{}); ok && len(args) > 0 {
						if payload, ok := args[0].(map[string]interface{}); ok {
							name, _ := payload["name"].(string)
							if _, exists := f.pools[name]; !exists {
								poolRow, dsRow := f.buildCreatedPoolRow(payload)
								f.pools[name] = poolRow
								if st == "SUCCESS" && !f.skipCreateDataset {
									f.datasets[name] = dsRow
								}
							}
							if st == "SUCCESS" {
								j["result"] = f.pools[name]
							}
						}
					}
				}
			}
			out = append(out, j)
		}
		return out, nil, true
	}
	return nil, nil, false
}

func (f *poolCreateFake) registry(t *testing.T) (*Registry, *fakeMiddleware) {
	t.Helper()
	fake := &fakeMiddleware{handle: f.handle}
	client, _ := newFakeClientFrom(t, fake)
	return NewRegistry(client, nil), fake
}

func (f *poolCreateFake) registryWithTasks(t *testing.T) (*Registry, *fakeMiddleware, *tasks.Manager) {
	t.Helper()
	fake := &fakeMiddleware{handle: f.handle}
	client, _ := newFakeClientFrom(t, fake)
	mgr := tasks.NewManager(client, tasks.PollerConfig{PollInterval: 5 * time.Second, CleanupInterval: time.Minute})
	t.Cleanup(mgr.Shutdown)
	return NewRegistry(client, mgr), fake, mgr
}

func withFastPoolCreatePoll(t *testing.T, wait, poll time.Duration) {
	t.Helper()
	oldWait, oldPoll := poolCreateJobWait, poolCreateJobPoll
	poolCreateJobWait, poolCreateJobPoll = wait, poll
	t.Cleanup(func() {
		poolCreateJobWait, poolCreateJobPoll = oldWait, oldPoll
	})
}

func raidz1TankArgs(disks ...string) map[string]interface{} {
	list := make([]interface{}, len(disks))
	for i, d := range disks {
		list[i] = d
	}
	return map[string]interface{}{
		"name": "tank",
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{
					"type":  "RAIDZ1",
					"disks": list,
				},
			},
		},
	}
}

func TestCreatePoolSafetyAndReadOnly(t *testing.T) {
	r := NewRegistry(nil, nil)
	if got := safetyOf("create_pool"); got != (Safety{Access: Destructive}) {
		t.Errorf("create_pool safety = %+v, want Destructive, not idempotent", got)
	}
	tool := r.tools["create_pool"]
	if tool.Plan == nil || tool.Execute == nil {
		t.Fatal("create_pool must register Plan and Execute")
	}
	if !hasParam(tool, "confirmation_token") || !hasParam(tool, "dry_run") || !hasParam(tool, "allow_wipe_exported_pool_disks") {
		t.Error("create_pool schema missing expected parameters")
	}
	if a := tool.Definition.Annotations; a == nil || !a.DestructiveHint || a.IdempotentHint || a.ReadOnlyHint {
		t.Errorf("create_pool annotations = %+v", a)
	}
	if readOnlyDryRunTools["create_pool"] {
		t.Error("create_pool must not be listed in readOnlyDryRunTools")
	}

	f := newPoolCreateFake()
	ro, fake := f.registry(t)
	if err := ro.SetPolicy(Policy{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	if listed(ro)["create_pool"] {
		t.Error("read-only mode lists create_pool")
	}
	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
	for _, extra := range []map[string]interface{}{{}, {"dry_run": true}, {"confirmation_token": "x"}} {
		if _, err := ro.CallTool(t.Context(), "create_pool", mergeArgs(args, extra)); err == nil || !strings.Contains(err.Error(), "read-only mode") {
			t.Errorf("read-only create_pool %v: err = %v", extra, err)
		}
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Errorf("read-only sent pool.create %d time(s)", n)
	}
}

func TestCreatePoolRAIDZ1Success(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
	f := newPoolCreateFake()
	f.jobSequence = []string{"RUNNING", "SUCCESS"}
	r, fake := f.registry(t)

	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
	preview, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", args)

	// Verify preview contents: pool name, layout per vdev, each disk's name/size/serial/identifier,
	// usable capacity estimate, and erasure warning.
	previewTextBody := previewBody(t, preview)
	assertContainsAll(t, "preview", previewTextBody,
		"tank",
		"RAIDZ1 (4 disk(s)): sda, sdb, sdc, sdd",
		"FAKE-SERIAL-SDA",
		"FAKE-SERIAL-SDB",
		"FAKE-SERIAL-SDC",
		"FAKE-SERIAL-SDD",
		"{serial_lunid}FAKE-SERIAL-SDA",
		"3.64 TiB",
		"10.91 TiB",
		"permanently erased",
	)

	// Assert exact middleware pool.create payload.
	p := snapActionParams(t, fake, "pool.create")
	wantPayload := `[{"name":"tank","topology":{"data":[{"disks":["sda","sdb","sdc","sdd"],"type":"RAIDZ1"}]}}]`
	if got := previewText(t, p); got != wantPayload {
		t.Errorf("pool.create params =\n  %s\nwant:\n  %s", got, wantPayload)
	}

	// Verify execution waited for job and returned pool name, status, health, and topology summary.
	if n := len(fake.called("core.get_jobs")); n < 2 {
		t.Errorf("core.get_jobs polled %d time(s), want >= 2", n)
	}
	resp := decodeObj(t, out)
	if resp["created"] != true || resp["name"] != "tank" || resp["pool"] != "tank" {
		t.Errorf("unexpected response identity: %v", resp)
	}
	if resp["status"] != "ONLINE" || resp["healthy"] != true {
		t.Errorf("unexpected status/health: %v", resp)
	}
	topo, ok := resp["topology"].(map[string]interface{})
	if !ok {
		t.Fatalf("missing topology summary in response: %v", resp)
	}
	layoutJSON := previewText(t, topo)
	assertContainsAll(t, "topology", layoutJSON, "raidz1-0", "RAIDZ1", "sda ONLINE", "sdd ONLINE")
}

func TestCreatePoolDryRunMakesNoWrite(t *testing.T) {
	f := newPoolCreateFake()
	r, fake := f.registry(t)

	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
	dry := dryRunOf(t, r, "create_pool", args)
	if dry["dry_run"] != true || dry["executed"] != false {
		t.Errorf("dry_run flags = (%v, %v)", dry["dry_run"], dry["executed"])
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Errorf("dry_run sent pool.create %d time(s)", n)
	}
	details := plannedDetails(t, dry)
	if details["name"] != "tank" || details["all_data_erased"] != true {
		t.Errorf("planned details = %v", details)
	}
}

func TestCreatePoolConfirmationRequiredAndPlanBound(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
	f := newPoolCreateFake()
	r, fake := f.registry(t)
	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")

	// Calling without a token previews and does not call pool.create.
	first, err := r.CallTool(t.Context(), "create_pool", args)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	tok := replyToken(t, first)
	if tok == "" {
		t.Fatalf("expected confirmation_token, got:\n%s", first)
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Fatalf("pool.create called without confirmation: %d", n)
	}

	// Changing state between preview and confirmation (disk sdd disappears into a pool)
	// must reject the token without calling pool.create.
	f.mu.Lock()
	delete(f.unused, "sdd")
	f.used["sdd"] = map[string]interface{}{
		"name": "sdd", "size": tb4, "serial": "FAKE-SERIAL-SDD", "imported_zpool": "other",
	}
	f.mu.Unlock()

	_, err = r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
	if err == nil {
		t.Fatal("expected confirmation to be rejected after disk state changed")
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Fatalf("pool.create called after state drift: %d", n)
	}
}

func TestCreatePoolElicitationFlow(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
	f := newPoolCreateFake()
	r, fake := f.registry(t)
	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")

	// Initial call prompts for elicitation and makes no write.
	_, prompt, err := r.CallToolElicit(t.Context(), "create_pool", args, mcp.Elicitation{SupportsForm: true})
	if err != nil {
		t.Fatalf("start elicit: %v", err)
	}
	if prompt == nil || prompt.State == "" {
		t.Fatalf("expected elicitation prompt, got %+v", prompt)
	}
	assertContainsAll(t, "elicit message", prompt.Message,
		"Target: tank", "RAIDZ1", "FAKE-SERIAL-SDA", "permanently erased",
	)
	if n := len(fake.called("pool.create")); n != 0 {
		t.Fatalf("pool.create called before acceptance: %d", n)
	}

	// Declining executes nothing.
	_, _, err = r.CallToolElicit(t.Context(), "create_pool", args, mcp.Elicitation{
		SupportsForm: true,
		HasResponse:  true,
		RequestState: prompt.State,
		Action:       "decline",
	})
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Errorf("decline err = %v", err)
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Fatalf("pool.create called after decline: %d", n)
	}

	// Fresh prompt + accept executes pool.create.
	_, prompt2, err := r.CallToolElicit(t.Context(), "create_pool", args, mcp.Elicitation{SupportsForm: true})
	if err != nil || prompt2 == nil {
		t.Fatalf("second prompt: %v %+v", err, prompt2)
	}
	out, _, err := r.CallToolElicit(t.Context(), "create_pool", args, mcp.Elicitation{
		SupportsForm: true,
		HasResponse:  true,
		RequestState: prompt2.State,
		Action:       "accept",
		Approved:     true,
	})
	if err != nil {
		t.Fatalf("accept elicit: %v", err)
	}
	if n := len(fake.called("pool.create")); n != 1 {
		t.Errorf("pool.create calls = %d, want 1", n)
	}
	if decodeObj(t, out)["created"] != true {
		t.Errorf("unexpected output: %s", out)
	}
}

func TestCreatePoolRefusals(t *testing.T) {
	cases := []struct {
		name string
		args map[string]interface{}
		want string
	}{
		{
			name: "unknown disk",
			args: raidz1TankArgs("sda", "sdb", "sdx"),
			want: "disk 'sdx' was not found",
		},
		{
			name: "boot disk",
			args: raidz1TankArgs("sda", "sdb", "nvme0n1"),
			want: "disk 'nvme0n1' is in the boot pool 'boot-pool'",
		},
		{
			name: "boot disk still refused with allow_wipe_exported_pool_disks",
			args: mergeArgs(raidz1TankArgs("sda", "sdb", "nvme0n1"), map[string]interface{}{"allow_wipe_exported_pool_disks": true}),
			want: "disk 'nvme0n1' is in the boot pool 'boot-pool'",
		},
		{
			name: "in-use imported pool disk",
			args: raidz1TankArgs("sda", "sdb", "sdf"),
			want: "disk 'sdf' is already in imported pool 'existing'",
		},
		{
			name: "in-use imported pool disk still refused with allow_wipe_exported_pool_disks",
			args: mergeArgs(raidz1TankArgs("sda", "sdb", "sdf"), map[string]interface{}{"allow_wipe_exported_pool_disks": true}),
			want: "disk 'sdf' is already in imported pool 'existing'",
		},
		{
			name: "duplicate disk in same vdev",
			args: raidz1TankArgs("sda", "sdb", "sda"),
			want: "disk 'sda' is listed more than once",
		},
		{
			name: "duplicate disk across vdevs",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sda", "sdb"}},
						map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sdb", "sdc"}},
					},
				},
			},
			want: "disk 'sdb' is listed more than once",
		},
		{
			name: "too few disks for RAIDZ1",
			args: raidz1TankArgs("sda", "sdb"),
			want: "RAIDZ1 requires at least 3 disk(s)",
		},
		{
			name: "too few disks for MIRROR",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sda"}},
					},
				},
			},
			want: "MIRROR requires at least 2 disk(s)",
		},
		{
			name: "too few disks for RAIDZ2",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "RAIDZ2", "disks": []interface{}{"sda", "sdb", "sdc"}},
					},
				},
			},
			want: "RAIDZ2 requires at least 4 disk(s)",
		},
		{
			name: "too few disks for RAIDZ3",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "RAIDZ3", "disks": []interface{}{"sda", "sdb", "sdc", "sdd"}},
					},
				},
			},
			want: "RAIDZ3 requires at least 5 disk(s)",
		},
		{
			name: "too few disks for STRIPE",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "STRIPE", "disks": []interface{}{}},
					},
				},
			},
			want: "STRIPE requires at least 1 disk(s)",
		},
		{
			name: "existing pool name",
			args: map[string]interface{}{
				"name": "existing",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "RAIDZ1", "disks": []interface{}{"sda", "sdb", "sdc"}},
					},
				},
			},
			want: "pool 'existing' already exists",
		},
		{
			name: "boot pool name",
			args: map[string]interface{}{
				"name": "boot-pool",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "RAIDZ1", "disks": []interface{}{"sda", "sdb", "sdc"}},
					},
				},
			},
			want: "boot pool",
		},
		{
			name: "invalid pool name with slash",
			args: map[string]interface{}{
				"name": "tank/sub",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sda"}},
					},
				},
			},
			want: "invalid",
		},
		{
			name: "reserved pool name raidz1",
			args: map[string]interface{}{
				"name": "raidz1",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sda"}},
					},
				},
			},
			want: "reserved by ZFS",
		},
		{
			name: "mixed data vdev types",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data": []interface{}{
						map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sda", "sdb"}},
						map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sdc"}},
					},
				},
			},
			want: "all data vdevs must have the same type",
		},
		{
			name: "duplicate serial disk",
			args: raidz1TankArgs("sda", "sdb", "sdi"),
			want: "shares its serial",
		},
		{
			name: "unsupported cache vdev rejected by schema",
			args: map[string]interface{}{
				"name": "tank",
				"topology": map[string]interface{}{
					"data":  []interface{}{map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sda"}}},
					"cache": []interface{}{map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sdb"}}},
				},
			},
			want: "topology.cache is not an allowed field",
		},
		{
			name: "empty topology.data",
			args: map[string]interface{}{
				"name":     "tank",
				"topology": map[string]interface{}{"data": []interface{}{}},
			},
			want: "at least one data vdev",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPoolCreateFake()
			r, fake := f.registry(t)
			assertRefused(t, r, fake, "create_pool", "pool.create", tc.args, tc.want)
		})
	}
}

func TestCreatePoolExportedPoolDisksDefaultRefusedAndOptIn(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)

	args := map[string]interface{}{
		"name": "tank",
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{
					"type":  "MIRROR",
					"disks": []interface{}{"sdg", "sdh"},
				},
			},
		},
	}

	// Default (allow_wipe_exported_pool_disks omitted): refused, naming the old pool.
	t.Run("refused by default naming old pool", func(t *testing.T) {
		f := newPoolCreateFake()
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", args, "exported pool 'oldtank'")
		assertRefused(t, r, fake, "create_pool", "pool.create", args, "allow_wipe_exported_pool_disks")
	})

	// Explicit opt-in: preview names the old pool and warns its data will be destroyed;
	// confirmation sends the standard pool.create payload (no allow_duplicate_serials).
	t.Run("allowed with allow_wipe_exported_pool_disks", func(t *testing.T) {
		f := newPoolCreateFake()
		r, fake := f.registry(t)

		optInArgs := mergeArgs(args, map[string]interface{}{"allow_wipe_exported_pool_disks": true})
		preview, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", optInArgs)

		body := previewBody(t, preview)
		assertContainsAll(t, "preview", body,
			"oldtank",
			"EXPORTED POOL DATA DESTROYED",
			"permanently destroy 'oldtank'",
			"exported_pools_wiped",
			"FAKE-SERIAL-SDG",
			"FAKE-SERIAL-SDH",
		)

		p := snapActionParams(t, fake, "pool.create")
		wantPayload := `[{"name":"tank","topology":{"data":[{"disks":["sdg","sdh"],"type":"MIRROR"}]}}]`
		if got := previewText(t, p); got != wantPayload {
			t.Errorf("pool.create params =\n  %s\nwant:\n  %s", got, wantPayload)
		}

		resp := decodeObj(t, out)
		if resp["created"] != true || resp["name"] != "tank" || resp["status"] != "ONLINE" || resp["healthy"] != true {
			t.Errorf("unexpected response: %v", resp)
		}
	})
}

func TestCreatePoolJobFailureReported(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)

	t.Run("job FAILED", func(t *testing.T) {
		f := newPoolCreateFake()
		f.jobSequence = []string{"RUNNING", "FAILED"}
		f.jobError = "cannot create 'tank': I/O error formatting disk sda"
		r, fake := f.registry(t)

		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		tok := destroyPreviewToken(t, r, "create_pool", args)
		_, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil {
			t.Fatal("expected error for failed pool.create job")
		}
		assertContainsAll(t, "error", err.Error(),
			"failed to create pool 'tank'",
			"job 70 failed",
			"I/O error formatting disk sda",
			"Pool 'tank' does not exist",
			"sda, sdb, sdc, sdd may already have been reformatted",
			"Check query_pools and query_disks before retrying",
		)
		if strings.Contains(err.Error(), "EXISTS") || strings.Contains(err.Error(), "exported pool") {
			t.Errorf("error claims the pool exists or names an exported pool: %v", err)
		}
		if n := len(fake.called("pool.create")); n != 1 {
			t.Errorf("pool.create calls = %d, want 1", n)
		}
	})

	t.Run("pool present after FAILED", func(t *testing.T) {
		f := newPoolCreateFake()
		f.jobSequence = []string{"RUNNING", "FAILED"}
		f.jobError = "post-create hook failed"
		f.poolOnFailure = true
		r, _ := f.registry(t)

		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		tok := destroyPreviewToken(t, r, "create_pool", args)
		_, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil {
			t.Fatal("expected error for failed pool.create job")
		}
		assertContainsAll(t, "error", err.Error(),
			"job 70 failed: post-create hook failed",
			"Pool 'tank' EXISTS despite the failed job (status ONLINE)",
			"may already have been reformatted",
		)
		if strings.Contains(err.Error(), "does not exist") {
			t.Errorf("error says the pool is absent: %v", err)
		}
	})

	t.Run("ABORTED with unreadable pool and opted-in exported pool", func(t *testing.T) {
		f := newPoolCreateFake()
		f.jobSequence = []string{"RUNNING", "ABORTED"}
		f.failPoolQueryAfterCreate = true
		r, _ := f.registry(t)

		args := mergeArgs(map[string]interface{}{
			"name": "tank",
			"topology": map[string]interface{}{
				"data": []interface{}{
					map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sdg", "sdh"}},
				},
			},
		}, map[string]interface{}{"allow_wipe_exported_pool_disks": true})
		tok := destroyPreviewToken(t, r, "create_pool", args)
		_, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil {
			t.Fatal("expected error for aborted pool.create job")
		}
		assertContainsAll(t, "error", err.Error(),
			"job 70 aborted: no error text was recorded",
			"Whether pool 'tank' exists is unknown",
			"fake pool.query failure",
			"including exported pool(s) 'oldtank' (disk(s) sdg, sdh)",
		)
	})

	t.Run("job running another method is reported as lost", func(t *testing.T) {
		f := newPoolCreateFake()
		f.jobMethod = "pool.export"
		r, _ := f.registry(t)

		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		tok := destroyPreviewToken(t, r, "create_pool", args)
		out, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err != nil {
			t.Fatalf("unexpected error on lost job: %v", err)
		}
		resp := decodeObj(t, out)
		if resp["created"] != false || resp["status"] != "unknown" {
			t.Errorf("unexpected response: %v", resp)
		}
		assertContainsAll(t, "message", resp["message"].(string), "is not a pool.create job")
	})

	t.Run("job still running past timeout returns task", func(t *testing.T) {
		withFastPoolCreatePoll(t, 25*time.Millisecond, 5*time.Millisecond)
		f := newPoolCreateFake()
		f.jobSequence = []string{"RUNNING"}
		r, _, _ := f.registryWithTasks(t)

		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		tok := destroyPreviewToken(t, r, "create_pool", args)
		out, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err != nil {
			t.Fatalf("unexpected error on slow job: %v", err)
		}
		resp := decodeObj(t, out)
		if resp["created"] != false || resp["status"] != "running" || resp["task_id"] == nil {
			t.Errorf("unexpected running response: %v", resp)
		}
	})

	t.Run("job gone reports unknown status", func(t *testing.T) {
		f := newPoolCreateFake()
		f.jobGone = true
		r, _ := f.registry(t)

		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		tok := destroyPreviewToken(t, r, "create_pool", args)
		out, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok}))
		if err != nil {
			t.Fatalf("unexpected error on lost job: %v", err)
		}
		resp := decodeObj(t, out)
		if resp["created"] != false || resp["status"] != "unknown" {
			t.Errorf("unexpected unknown response: %v", resp)
		}
	})
}

func TestCreatePoolPreflightErrorsAndWarnings(t *testing.T) {
	t.Run("boot.get_state failure fails closed", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failGet["boot.get_state"] = true
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc"), "boot.get_state failed")
	})

	t.Run("disk.details failure fails closed", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failGet["disk.details"] = true
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc"), "disk.details failed")
	})

	t.Run("stripe warns about no redundancy", func(t *testing.T) {
		f := newPoolCreateFake()
		r, _ := f.registry(t)
		args := map[string]interface{}{
			"name": "tank",
			"topology": map[string]interface{}{
				"data": []interface{}{
					map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sda"}},
				},
			},
		}
		dry := dryRunOf(t, r, "create_pool", args)
		assertContainsAll(t, "stripe dry run", previewText(t, dry), "No redundancy", "tolerates 0 failed disks")
	})

	t.Run("mismatched disk sizes warn and use smallest disk for usable estimate", func(t *testing.T) {
		f := newPoolCreateFake()
		r, _ := f.registry(t)
		args := map[string]interface{}{
			"name": "tank",
			"topology": map[string]interface{}{
				"data": []interface{}{
					map[string]interface{}{"type": "MIRROR", "disks": []interface{}{"sda", "sde"}},
				},
			},
		}
		dry := dryRunOf(t, r, "create_pool", args)
		assertContainsAll(t, "mismatch dry run", previewText(t, dry), "Disk sizes differ", "3.64 TiB")
	})

	t.Run("read-back missing pool still reports creation with note", func(t *testing.T) {
		withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
		f := newPoolCreateFake()
		f.skipCreatePool = true
		r, fake := f.registry(t)
		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)
		if resp["created"] != true || resp["note"] == nil {
			t.Errorf("expected created=true with note, got: %v", resp)
		}
		note, _ := resp["note"].(string)
		assertContainsAll(t, "note", note, "was not found when read back")
		if resp["status"] != nil {
			t.Errorf("status reported without a pool row: %v", resp)
		}
	})

	t.Run("read-back failure falls back to the job result", func(t *testing.T) {
		withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
		f := newPoolCreateFake()
		f.failPoolQueryAfterCreate = true
		r, fake := f.registry(t)
		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)
		if resp["created"] != true || resp["status"] != "ONLINE" || resp["healthy"] != true || resp["topology"] == nil {
			t.Errorf("expected status and topology from the job result, got: %v", resp)
		}
		note, _ := resp["note"].(string)
		assertContainsAll(t, "note", note, "could not be read back", "pool.create job result")
	})
}

func TestCreatePoolDiskIdentityBoundToToken(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)
	f := newPoolCreateFake()
	r, fake := f.registry(t)
	args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")

	tok := destroyPreviewToken(t, r, "create_pool", args)

	// Same name, same plan, still unused, but a different physical disk.
	f.mu.Lock()
	f.disks["sdd"] = diskRow("sdd", "FAKE-SERIAL-SWAP", tb4, nil)
	f.unused["sdd"] = map[string]interface{}{
		"name": "sdd", "size": tb4, "serial": "FAKE-SERIAL-SWAP",
		"identifier": "{serial_lunid}FAKE-SERIAL-SWAP", "model": "FAKE DISK",
	}
	f.mu.Unlock()

	if _, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok})); err == nil {
		t.Fatal("expected the token to be rejected after sdd's serial changed")
	}
	if n := len(fake.called("pool.create")); n != 0 {
		t.Fatalf("pool.create called after a disk swap: %d", n)
	}
}

func TestCreatePoolDefenseInDepthRefusals(t *testing.T) {
	t.Run("disk used for something else", func(t *testing.T) {
		f := newPoolCreateFake()
		delete(f.unused, "sdd")
		f.used["sdd"] = map[string]interface{}{"name": "sdd", "size": tb4, "serial": "FAKE-SERIAL-SDD"}
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"), "disk 'sdd' is reported in use by TrueNAS")
	})

	t.Run("disk in neither used nor unused", func(t *testing.T) {
		f := newPoolCreateFake()
		delete(f.unused, "sdd")
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"), "disk 'sdd' is not reported as an unused disk")
	})

	t.Run("disk only in an imported pool's topology", func(t *testing.T) {
		f := newPoolCreateFake()
		f.pools["other"] = map[string]interface{}{
			"id": 10.0, "name": "other", "status": "ONLINE", "healthy": true,
			"topology": map[string]interface{}{
				"data": []interface{}{leaf("sdd", "902", "ONLINE", 0, 0, 0)},
			},
		}
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"), "disk 'sdd' is already in imported pool 'other'")
	})
}

func TestCreatePoolVMRawDevices(t *testing.T) {
	vmDev := func(vm float64, dtype, path string) map[string]interface{} {
		return map[string]interface{}{
			"id": 1.0, "vm": vm,
			"attributes": map[string]interface{}{"dtype": dtype, "path": path},
		}
	}
	for _, tc := range []struct {
		name, path, want string
		setup            func(f *poolCreateFake)
	}{
		{"raw device by name", "/dev/sdd", "disk 'sdd' is attached to VM 3 as device /dev/sdd", nil},
		{"raw partition", "/dev/sdd1", "disk 'sdd' is attached to VM 3 as device /dev/sdd1", nil},
		{"by-id path with serial", "/dev/disk/by-id/ata-FAKE_DISK_FAKE-SERIAL-SDD", "disk 'sdd' is attached to VM 3", nil},
		{"by-id wwn path via lunid", "/dev/disk/by-id/wwn-0x5000c500aaaa0001", "disk 'sdd' is attached to VM 3 as device /dev/disk/by-id/wwn-0x5000c500aaaa0001", func(f *poolCreateFake) {
			f.disks["sdd"]["lunid"] = "5000c500aaaa0001"
		}},
		{"by-id scsi path via serial_lunid identifier", "/dev/disk/by-id/scsi-35000c500bbbb0002-part1", "disk 'sdd' is attached to VM 3", func(f *poolCreateFake) {
			f.unused["sdd"]["identifier"] = "{serial_lunid}FAKE-SERIAL-SDD_5000c500bbbb0002"
		}},
		{"by-id nvme-eui path via lunid", "/dev/disk/by-id/nvme-eui.0025385801b00001", "disk 'sdd' is attached to VM 3 as device /dev/disk/by-id/nvme-eui.0025385801b00001", func(f *poolCreateFake) {
			f.disks["sdd"]["lunid"] = "0025385801b00001"
		}},
		{"by-partuuid path via joined partitions", "/dev/disk/by-partuuid/11111111-2222-3333-4444-555555555555", "disk 'sdd' is attached to VM 3", func(f *poolCreateFake) {
			f.unused["sdd"]["partitions"] = []interface{}{
				map[string]interface{}{"name": "sdd1", "partition_uuid": "11111111-2222-3333-4444-555555555555"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPoolCreateFake()
			if tc.setup != nil {
				tc.setup(f)
			}
			f.vmDevices = []interface{}{vmDev(3, "RAW", tc.path)}
			r, fake := f.registry(t)
			assertRefused(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"), tc.want)
		})
	}

	t.Run("unrelated devices are ignored", func(t *testing.T) {
		f := newPoolCreateFake()
		f.vmDevices = []interface{}{
			vmDev(3, "DISK", "/dev/zvol/tank/vm-disk"),
			vmDev(3, "RAW", "/dev/sdda"),
			vmDev(3, "RAW", "/dev/sde"),
		}
		r, _ := f.registry(t)
		dry := dryRunOf(t, r, "create_pool", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		if text := previewText(t, dry); strings.Contains(text, "attached to VM") {
			t.Errorf("unexpected VM refusal: %s", text)
		}
	})

	t.Run("vm.device.query failure warns and binds token", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failGet["vm.device.query"] = true
		r, fake := f.registry(t)
		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")
		dry := dryRunOf(t, r, "create_pool", args)
		assertContainsAll(t, "dry run", previewText(t, dry), "Could not check whether any selected disk is attached to a VM")

		// A token issued while vm.device.query failed is rejected once it recovers.
		tok := destroyPreviewToken(t, r, "create_pool", args)
		f.failGet["vm.device.query"] = false
		if _, err := r.CallTool(t.Context(), "create_pool", mergeArgs(args, map[string]interface{}{"confirmation_token": tok})); err == nil || !strings.Contains(err.Error(), "changed since the preview") {
			t.Errorf("expected stale-token refusal after vm.device.query status changed, got err=%v", err)
		}
		if n := len(fake.called("pool.create")); n != 0 {
			t.Errorf("pool.create called %d times on stale token", n)
		}
	})
}

func TestCreatePoolStrictVdevWidths(t *testing.T) {
	vdevs := func(vType string, groups ...[]interface{}) map[string]interface{} {
		data := make([]interface{}, len(groups))
		for i, g := range groups {
			data[i] = map[string]interface{}{"type": vType, "disks": g}
		}
		return map[string]interface{}{"name": "tank", "topology": map[string]interface{}{"data": data}}
	}
	mirror5 := vdevs("MIRROR", []interface{}{"sda", "sdb", "sdc", "sdd", "sde"})
	mixed := vdevs("MIRROR", []interface{}{"sda", "sdb"}, []interface{}{"sdc", "sdd", "sde"})

	for _, ver := range []string{"26.0.0", "26.04.0", "27.0.0", "26.0.0-MASTER-20261101"} {
		t.Run("refused on "+ver, func(t *testing.T) {
			f := newPoolCreateFake()
			f.version = ver
			r, fake := f.registry(t)
			assertRefused(t, r, fake, "create_pool", "pool.create", mirror5, "allows at most 4 disks per MIRROR vdev")
			assertRefused(t, r, fake, "create_pool", "pool.create", mixed, "different widths (2 and 3 disks)")
		})
	}

	t.Run("refused when server version is unknown", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failGet["system.info"] = true
		r, fake := f.registry(t)
		assertRefused(t, r, fake, "create_pool", "pool.create", mirror5, "TrueNAS 26.0 and later allows at most 4 disks per MIRROR vdev")
		assertRefused(t, r, fake, "create_pool", "pool.create", mixed, "TrueNAS 26.0 and later requires every MIRROR data vdev to have the same number of disks")
	})

	for _, ver := range []string{"25.10.1", "25.10-MASTER-20251001"} {
		t.Run("allowed with a warning on "+ver, func(t *testing.T) {
			f := newPoolCreateFake()
			f.version = ver
			r, _ := f.registry(t)
			dry := dryRunOf(t, r, "create_pool", mirror5)
			if text := previewText(t, dry); strings.Contains(text, "at most") {
				t.Errorf("unexpected width refusal on %s: %s", ver, text)
			}
			dry = dryRunOf(t, r, "create_pool", mixed)
			assertContainsAll(t, "mixed dry run", previewText(t, dry), "different disk counts")
		})
	}

	t.Run("RAIDZ width cap", func(t *testing.T) {
		reasons := createPoolStrictWidthReasons([]createPoolVdevSpec{{Type: "RAIDZ2", Disks: make([]string, 16)}}, "26.0")
		if len(reasons) != 1 || !strings.Contains(reasons[0], "at most 15 disks per RAIDZ2 vdev") {
			t.Errorf("reasons = %v", reasons)
		}
		if r := createPoolStrictWidthReasons([]createPoolVdevSpec{{Type: "STRIPE", Disks: make([]string, 20)}, {Type: "STRIPE", Disks: make([]string, 1)}}, "26.0"); len(r) != 0 {
			t.Errorf("STRIPE refused: %v", r)
		}
	})
}

func TestCreatePoolVdevUsableTable(t *testing.T) {
	const gib = int64(1 << 30)
	for _, tc := range []struct {
		name       string
		vdevType   string
		sizes      []int64
		wantRaw    int64
		wantUsable int64
		wantKnown  bool
		wantMis    bool
	}{
		{"STRIPE 1x100GiB", "STRIPE", []int64{100 * gib}, 100 * gib, 100 * gib, true, false},
		{"STRIPE 2x100GiB", "STRIPE", []int64{100 * gib, 100 * gib}, 200 * gib, 200 * gib, true, false},
		{"STRIPE mixed 100+200GiB", "STRIPE", []int64{100 * gib, 200 * gib}, 300 * gib, 300 * gib, true, true},
		{"MIRROR 2x100GiB", "MIRROR", []int64{100 * gib, 100 * gib}, 200 * gib, 100 * gib, true, false},
		{"MIRROR 3x100GiB", "MIRROR", []int64{100 * gib, 100 * gib, 100 * gib}, 300 * gib, 100 * gib, true, false},
		{"MIRROR mixed 100+200GiB", "MIRROR", []int64{100 * gib, 200 * gib}, 300 * gib, 100 * gib, true, true},
		{"RAIDZ1 3x100GiB", "RAIDZ1", []int64{100 * gib, 100 * gib, 100 * gib}, 300 * gib, 200 * gib, true, false},
		{"RAIDZ1 4x25GiB", "RAIDZ1", []int64{25 * gib, 25 * gib, 25 * gib, 25 * gib}, 100 * gib, 75 * gib, true, false},
		{"RAIDZ1 mixed 100+200+200GiB", "RAIDZ1", []int64{100 * gib, 200 * gib, 200 * gib}, 500 * gib, 200 * gib, true, true},
		{"RAIDZ2 4x100GiB", "RAIDZ2", []int64{100 * gib, 100 * gib, 100 * gib, 100 * gib}, 400 * gib, 200 * gib, true, false},
		{"RAIDZ2 6x100GiB", "RAIDZ2", []int64{100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib}, 600 * gib, 400 * gib, true, false},
		{"RAIDZ3 5x100GiB", "RAIDZ3", []int64{100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib}, 500 * gib, 200 * gib, true, false},
		{"RAIDZ3 7x100GiB", "RAIDZ3", []int64{100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib, 100 * gib}, 700 * gib, 400 * gib, true, false},
		{"unknown zero disk size", "RAIDZ1", []int64{100 * gib, 0, 100 * gib}, 0, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, usable, known, mis := createPoolVdevUsable(tc.vdevType, tc.sizes)
			if raw != tc.wantRaw || usable != tc.wantUsable || known != tc.wantKnown || mis != tc.wantMis {
				t.Errorf("createPoolVdevUsable(%s, %v) = (%d, %d, %v, %v), want (%d, %d, %v, %v)",
					tc.vdevType, tc.sizes, raw, usable, known, mis, tc.wantRaw, tc.wantUsable, tc.wantKnown, tc.wantMis)
			}
		})
	}
}

func TestCreatePoolJobResultNameCheck(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)

	t.Run("matching job result name is used when pool.query fails", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failPoolQueryAfterCreate = true
		r, fake := f.registry(t)

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)
		if resp["status"] != "ONLINE" || !strings.Contains(resp["note"].(string), "from the pool.create job result") {
			t.Errorf("expected status from matching job result, got: %v", resp)
		}
	})

	t.Run("mismatched job result name is ignored when pool.query fails", func(t *testing.T) {
		f := newPoolCreateFake()
		f.failPoolQueryAfterCreate = true
		r, fake := f.registry(t)
		baseHandle := fake.handle
		fake.handle = func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			res, rpcErr, ok := baseHandle(method, params)
			if ok && method == "core.get_jobs" {
				if jobs, isList := res.([]interface{}); isList {
					for _, item := range jobs {
						if j, isObj := item.(map[string]interface{}); isObj {
							if jr, isMap := j["result"].(map[string]interface{}); isMap {
								jr["name"] = "wrong-pool"
							}
						}
					}
				}
			}
			return res, rpcErr, ok
		}

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)
		if resp["status"] != nil || !strings.Contains(resp["message"].(string), "could not be verified immediately") {
			t.Errorf("mismatched job result should be ignored, got: %v", resp)
		}
	})
}

func TestCreatePoolRAIDZCapacityLabels(t *testing.T) {
	withFastPoolCreatePoll(t, 2*time.Second, 5*time.Millisecond)

	const (
		gib       = int64(1 << 30)
		disk25GiB = 25 * gib
		// Realistic ZFS RAIDZ1 4x25 GiB figures: raw pool size includes parity (~98.50 GiB),
		// while root dataset used + available reflects usable space after parity & overhead.
		rawPoolBytes    = 105763569664 // 98.50 GiB
		rootUsedBytes   = 200_000
		rootAvailBytes  = 79_850_000_000
		rootUsableBytes = rootUsedBytes + rootAvailBytes
	)

	new25GiBFake := func() *poolCreateFake {
		f := newPoolCreateFake()
		for _, d := range []string{"sda", "sdb", "sdc", "sdd"} {
			ser := "FAKE-SERIAL-" + strings.ToUpper(d)
			f.disks[d] = diskRow(d, ser, float64(disk25GiB), nil)
			f.unused[d] = map[string]interface{}{
				"name": d, "size": float64(disk25GiB), "serial": ser,
				"identifier": "{serial_lunid}" + ser, "model": "FAKE DISK",
			}
		}
		f.createdPoolRawSize = float64(rawPoolBytes)
		f.createdDatasetUsed = float64(rootUsedBytes)
		f.createdDatasetAvail = float64(rootAvailBytes)
		return f
	}

	t.Run("RAIDZ1 preview and result label raw vs usable from root dataset", func(t *testing.T) {
		f := new25GiBFake()
		r, fake := f.registry(t)
		args := raidz1TankArgs("sda", "sdb", "sdc", "sdd")

		dry := dryRunOf(t, r, "create_pool", args)
		details := plannedDetails(t, dry)
		if details["raw_size"] != "100.00 GiB" || details["raw_size_bytes"] != float64(4*disk25GiB) {
			t.Errorf("preview details raw_size = %v (%v), want 100.00 GiB (%d)", details["raw_size"], details["raw_size_bytes"], 4*disk25GiB)
		}
		if details["estimated_usable"] != "75.00 GiB" || details["estimated_usable_bytes"] != float64(3*disk25GiB) {
			t.Errorf("preview details estimated_usable = %v (%v), want 75.00 GiB (%d)", details["estimated_usable"], details["estimated_usable_bytes"], 3*disk25GiB)
		}
		assertContainsAll(t, "preview", previewText(t, dry),
			"~75.00 GiB estimated usable (100.00 GiB raw including parity, before ZFS overhead)",
			"raw_size is total disk capacity (including RAIDZ parity)",
		)

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", args)
		resp := decodeObj(t, out)

		// Unlabelled size/free keys must not appear.
		for _, legacy := range []string{"size", "size_bytes", "free", "free_bytes", "estimated_usable", "estimated_usable_bytes"} {
			if _, exists := resp[legacy]; exists {
				t.Errorf("unexpected field %q in result: %v", legacy, resp)
			}
		}
		if resp["raw_size"] != "98.50 GiB" || resp["raw_size_bytes"] != float64(rawPoolBytes) {
			t.Errorf("raw_size = %v (%v), want 98.50 GiB (%d)", resp["raw_size"], resp["raw_size_bytes"], rawPoolBytes)
		}
		if resp["raw_free"] != formatBytes(rawPoolBytes-1_000_000) || resp["raw_free_bytes"] != float64(rawPoolBytes-1_000_000) {
			t.Errorf("raw_free = %v (%v), want %s (%d)", resp["raw_free"], resp["raw_free_bytes"], formatBytes(rawPoolBytes-1_000_000), rawPoolBytes-1_000_000)
		}
		if resp["usable_size"] != formatBytes(rootUsableBytes) || resp["usable_size_bytes"] != float64(rootUsableBytes) {
			t.Errorf("usable_size = %v (%v), want %s (%d)", resp["usable_size"], resp["usable_size_bytes"], formatBytes(rootUsableBytes), rootUsableBytes)
		}
		if resp["usable_free"] != formatBytes(rootAvailBytes) || resp["usable_free_bytes"] != float64(rootAvailBytes) {
			t.Errorf("usable_free = %v (%v), want %s (%d)", resp["usable_free"], resp["usable_free_bytes"], formatBytes(rootAvailBytes), rootAvailBytes)
		}
		note, _ := resp["capacity_note"].(string)
		assertContainsAll(t, "capacity_note", note,
			"raw_size and raw_free",
			"include RAIDZ parity",
			"usable_size and usable_free",
			"root dataset (used + available)",
		)

		// Verify the root dataset query is cheap and scoped to the new pool root.
		dsCalls := fake.called("pool.dataset.query")
		if len(dsCalls) != 1 {
			t.Fatalf("pool.dataset.query calls = %d, want 1", len(dsCalls))
		}
		filters, opts := parseQueryParams(t, dsCalls[0].Params)
		if !hasFilter(filters, "id", "=", "tank") {
			t.Errorf("pool.dataset.query filters = %v, want [id = tank]", filters)
		}
		extra, _ := opts["extra"].(map[string]interface{})
		if extra["retrieve_children"] != false || extra["retrieve_user_props"] != false {
			t.Errorf("pool.dataset.query extra = %v, want retrieve_children=false and retrieve_user_props=false", extra)
		}
	})

	t.Run("RAIDZ1 falls back to preview estimated_usable when root dataset query fails", func(t *testing.T) {
		f := new25GiBFake()
		f.failGet["pool.dataset.query"] = true
		r, fake := f.registry(t)

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)

		for _, absent := range []string{"size", "size_bytes", "free", "free_bytes", "usable_size", "usable_size_bytes", "usable_free", "usable_free_bytes"} {
			if _, exists := resp[absent]; exists {
				t.Errorf("unexpected field %q in fallback result: %v", absent, resp)
			}
		}
		if resp["raw_size"] != "98.50 GiB" || resp["raw_size_bytes"] != float64(rawPoolBytes) {
			t.Errorf("raw_size = %v (%v), want 98.50 GiB (%d)", resp["raw_size"], resp["raw_size_bytes"], rawPoolBytes)
		}
		if resp["estimated_usable"] != "75.00 GiB" || resp["estimated_usable_bytes"] != float64(3*disk25GiB) {
			t.Errorf("estimated_usable = %v (%v), want 75.00 GiB (%d)", resp["estimated_usable"], resp["estimated_usable_bytes"], 3*disk25GiB)
		}
		note, _ := resp["capacity_note"].(string)
		assertContainsAll(t, "capacity_note", note,
			"raw_size and raw_free",
			"include RAIDZ parity",
			"root dataset capacity could not be read (",
			"fake pool.dataset.query failure",
			"estimated_usable",
		)
	})

	t.Run("negative root dataset capacity values fall back to estimated_usable", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			used, avail float64
		}{
			{"negative used", -100, float64(rootAvailBytes)},
			{"negative available", float64(rootUsedBytes), -100},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := new25GiBFake()
				r, fake := f.registry(t)
				baseHandle := fake.handle
				fake.handle = func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
					if method == "pool.dataset.query" {
						return []interface{}{map[string]interface{}{
							"id":        "tank",
							"name":      "tank",
							"used":      map[string]interface{}{"parsed": tc.used},
							"available": map[string]interface{}{"parsed": tc.avail},
						}}, nil, true
					}
					return baseHandle(method, params)
				}
				_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
				resp := decodeObj(t, out)
				if resp["usable_size"] != nil || resp["usable_free"] != nil {
					t.Errorf("negative values produced usable fields: %v", resp)
				}
				if resp["estimated_usable"] != "75.00 GiB" {
					t.Errorf("expected fallback estimated_usable, got: %v", resp)
				}
				note, _ := resp["capacity_note"].(string)
				assertContainsAll(t, "capacity_note", note, "unexpected root dataset capacity values")
			})
		}
	})

	t.Run("RAIDZ1 falls back to estimated_usable when root dataset row is absent", func(t *testing.T) {
		f := new25GiBFake()
		f.skipCreateDataset = true
		r, fake := f.registry(t)

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", raidz1TankArgs("sda", "sdb", "sdc", "sdd"))
		resp := decodeObj(t, out)
		if resp["estimated_usable"] != "75.00 GiB" || resp["raw_size"] != "98.50 GiB" {
			t.Errorf("fallback response = %v", resp)
		}
	})

	t.Run("non-RAIDZ pool labels raw and usable without claiming RAIDZ parity", func(t *testing.T) {
		f := new25GiBFake()
		f.createdPoolRawSize = 0
		f.createdDatasetAvail = 0
		r, fake := f.registry(t)
		args := map[string]interface{}{
			"name": "tank",
			"topology": map[string]interface{}{
				"data": []interface{}{
					map[string]interface{}{"type": "STRIPE", "disks": []interface{}{"sda", "sdb"}},
				},
			},
		}

		dry := dryRunOf(t, r, "create_pool", args)
		if text := previewText(t, dry); strings.Contains(text, "including parity") || strings.Contains(text, "RAIDZ parity") {
			t.Errorf("STRIPE preview mentions RAIDZ parity: %s", text)
		}

		_, out := confirmAndRun(t, r, fake, "create_pool", "pool.create", args)
		resp := decodeObj(t, out)
		if resp["raw_size"] != "50.00 GiB" || resp["usable_size"] != "50.00 GiB" {
			t.Errorf("STRIPE capacity = raw_size=%v usable_size=%v", resp["raw_size"], resp["usable_size"])
		}
		note, _ := resp["capacity_note"].(string)
		if strings.Contains(note, "RAIDZ parity") {
			t.Errorf("STRIPE capacity_note mentions RAIDZ parity: %s", note)
		}
		assertContainsAll(t, "capacity_note", note, "raw_size and raw_free", "usable_size and usable_free")
	})
}
