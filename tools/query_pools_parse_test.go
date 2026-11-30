package tools

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"testing"
)

func TestQueryPoolsParseErrorOmitsRawResponse(t *testing.T) {
	const raw = "RAW_POOL_PAYLOAD_SHOULD_NOT_APPEAR"
	fake := &fakeMiddleware{handle: func(method string, _ json.RawMessage) (interface{}, map[string]interface{}, bool) {
		if method == "pool.query" {
			return raw, nil, true
		}
		return nil, nil, false
	}}
	client, _ := newFakeClientFrom(t, fake)
	_, err := handleQueryPools(context.Background(), client, map[string]interface{}{})
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if !strings.Contains(err.Error(), "failed to parse pools") {
		t.Errorf("error = %v", err)
	}
	if strings.Contains(err.Error(), raw) {
		t.Errorf("parse error embeds the raw response:\n%s", err.Error())
	}
}

func TestQueryPoolsRawAndUsableCapacity(t *testing.T) {
	const (
		rawSize   = int64(105763569664) // ~98.50 GiB (4x25 GiB RAIDZ1 raw)
		rawAlloc  = int64(524288)       // 512 KiB
		rawFree   = rawSize - rawAlloc
		dsUsed    = int64(368640)      // 360 KiB
		dsAvail   = int64(74453245952) // ~69.34 GiB usable
		usableTot = dsUsed + dsAvail
	)
	raidzPool := map[string]interface{}{
		"id": 1.0, "name": "tank", "status": "ONLINE", "healthy": true,
		"size": float64(rawSize), "allocated": float64(rawAlloc), "free": float64(rawFree),
		"size_str": "105763569664", "allocated_str": "524288", "free_str": "105763045376",
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{"type": "RAIDZ1", "status": "ONLINE"},
			},
		},
	}
	stripePool := map[string]interface{}{
		"id": 2.0, "name": "fast", "status": "ONLINE", "healthy": true,
		"size": float64(50 << 30), "allocated": float64(10 << 30), "free": float64(40 << 30),
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{"type": "STRIPE", "status": "ONLINE"},
			},
		},
	}

	t.Run("query_pools labels raw and usable capacity for RAIDZ and STRIPE", func(t *testing.T) {
		fake := &fakeMiddleware{handle: func(method string, _ json.RawMessage) (interface{}, map[string]interface{}, bool) {
			switch method {
			case "pool.query":
				return []interface{}{raidzPool, stripePool}, nil, true
			case "pool.dataset.query":
				return []interface{}{
					map[string]interface{}{
						"id": "tank", "name": "tank",
						"used":      map[string]interface{}{"parsed": float64(dsUsed)},
						"available": map[string]interface{}{"parsed": float64(dsAvail)},
					},
					map[string]interface{}{
						"id": "fast", "name": "fast",
						"used":      map[string]interface{}{"parsed": float64(10 << 30)},
						"available": map[string]interface{}{"parsed": float64(38 << 30)},
					},
				}, nil, true
			}
			return nil, nil, false
		}}
		r := queryFilterRegistry(t, fake)
		out, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatal(err)
		}
		pools := decodeList(t, out)
		if len(pools) != 2 {
			t.Fatalf("pools count = %d, want 2: %s", len(pools), out)
		}
		tank := pools[0]
		if tank["raw_size_bytes"] != float64(rawSize) || tank["raw_size"] != formatBytes(rawSize) {
			t.Errorf("tank raw_size = %v (%v), want %d (%s)", tank["raw_size"], tank["raw_size_bytes"], rawSize, formatBytes(rawSize))
		}
		if tank["raw_free_bytes"] != float64(rawFree) || tank["raw_free"] != formatBytes(rawFree) {
			t.Errorf("tank raw_free = %v (%v), want %d (%s)", tank["raw_free"], tank["raw_free_bytes"], rawFree, formatBytes(rawFree))
		}
		if tank["raw_allocated_bytes"] != float64(rawAlloc) || tank["raw_allocated"] != formatBytes(rawAlloc) {
			t.Errorf("tank raw_allocated = %v (%v), want %d (%s)", tank["raw_allocated"], tank["raw_allocated_bytes"], rawAlloc, formatBytes(rawAlloc))
		}
		if tank["usable_size_bytes"] != float64(usableTot) || tank["usable_size"] != formatBytes(usableTot) {
			t.Errorf("tank usable_size = %v (%v), want %d (%s)", tank["usable_size"], tank["usable_size_bytes"], usableTot, formatBytes(usableTot))
		}
		if tank["usable_used_bytes"] != float64(dsUsed) || tank["usable_free_bytes"] != float64(dsAvail) {
			t.Errorf("tank usable used/free = %v/%v, want %d/%d", tank["usable_used_bytes"], tank["usable_free_bytes"], dsUsed, dsAvail)
		}
		for _, dropped := range []string{"size", "allocated", "free", "size_str", "allocated_str", "free_str"} {
			if _, exists := tank[dropped]; exists {
				t.Errorf("tank should omit %q: %s", dropped, out)
			}
		}
		note, _ := tank["capacity_note"].(string)
		if !strings.Contains(note, "RAIDZ parity") || !strings.Contains(note, "usable_size") {
			t.Errorf("RAIDZ capacity_note = %q, want RAIDZ parity and usable explanation", note)
		}

		fast := pools[1]
		fastNote, _ := fast["capacity_note"].(string)
		if strings.Contains(fastNote, "RAIDZ") {
			t.Errorf("STRIPE capacity_note should not mention RAIDZ: %q", fastNote)
		}
		if !strings.Contains(fastNote, "raw_size") || !strings.Contains(fastNote, "usable_size") {
			t.Errorf("STRIPE capacity_note = %q, want raw and usable explanation", fastNote)
		}
	})

	t.Run("query_pools degrades gracefully if pool.dataset.query fails", func(t *testing.T) {
		fake := &fakeMiddleware{handle: func(method string, _ json.RawMessage) (interface{}, map[string]interface{}, bool) {
			switch method {
			case "pool.query":
				return []interface{}{raidzPool}, nil, true
			case "pool.dataset.query":
				return nil, map[string]interface{}{"code": -32001, "message": "temporary error"}, true
			}
			return nil, nil, false
		}}
		r := queryFilterRegistry(t, fake)
		out, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools failed on dataset query error: %v", err)
		}
		pools := decodeList(t, out)
		if len(pools) != 1 {
			t.Fatalf("pools = %s", out)
		}
		if _, hasUsable := pools[0]["usable_size"]; hasUsable {
			t.Errorf("unexpected usable_size when dataset query failed: %s", out)
		}
		note, _ := pools[0]["capacity_note"].(string)
		if !strings.Contains(note, "could not be read") {
			t.Errorf("capacity_note = %q, want note that root dataset could not be read", note)
		}
	})

	t.Run("get_pool_capacity_details labels raw and usable capacity", func(t *testing.T) {
		rows := []interface{}{
			map[string]interface{}{
				"name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
				"used":      map[string]interface{}{"parsed": float64(dsUsed), "value": "360K"},
				"available": map[string]interface{}{"parsed": float64(dsAvail), "value": "69.3G"},
			},
		}
		fake := &fakeMiddleware{
			results: map[string]interface{}{"pool.query": []interface{}{raidzPool}},
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method != "pool.dataset.query" {
					return nil, nil, false
				}
				return datasetQueryLikeMiddleware(t, params, rows), nil, true
			},
		}
		r := capacityDetailsRegistry(t, fake)
		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatal(err)
		}
		tank, ok := findPool(decode(t, out), "tank")
		if !ok {
			t.Fatalf("missing tank: %s", out)
		}
		capMap, _ := tank["capacity"].(map[string]interface{})
		if capMap["raw_size_bytes"] != float64(rawSize) || capMap["raw_size"] != formatBytes(rawSize) {
			t.Errorf("capacity raw_size = %v (%v), want %d (%s)", capMap["raw_size"], capMap["raw_size_bytes"], rawSize, formatBytes(rawSize))
		}
		if capMap["raw_free_bytes"] != float64(rawFree) || capMap["raw_free"] != formatBytes(rawFree) {
			t.Errorf("capacity raw_free = %v (%v), want %d (%s)", capMap["raw_free"], capMap["raw_free_bytes"], rawFree, formatBytes(rawFree))
		}
		if capMap["usable_size_bytes"] != float64(usableTot) || capMap["usable_size"] != formatBytes(usableTot) {
			t.Errorf("capacity usable_size = %v (%v), want %d (%s)", capMap["usable_size"], capMap["usable_size_bytes"], usableTot, formatBytes(usableTot))
		}
		if capMap["usable_free_bytes"] != float64(dsAvail) || capMap["usable_free"] != formatBytes(dsAvail) {
			t.Errorf("capacity usable_free = %v (%v), want %d (%s)", capMap["usable_free"], capMap["usable_free_bytes"], dsAvail, formatBytes(dsAvail))
		}
		note, _ := capMap["capacity_note"].(string)
		if !strings.Contains(note, "RAIDZ parity") || !strings.Contains(note, "usable_size") {
			t.Errorf("capacity_note = %q, want RAIDZ parity and usable explanation", note)
		}
	})
}

// Raw fields and utilization_pct stay on the raw pool basis
// (allocated / (allocated + free)) for backward compatibility, while
// capacity_warning uses reservation-aware usable_utilization_pct when available.
func TestPoolCapacityDetailsUtilizationBasis(t *testing.T) {
	const (
		allocated = int64(80 << 30)
		free      = int64(20 << 30)
		dsUsed    = int64(10 << 30)
		dsAvail   = int64(90 << 30)
	)
	pool := map[string]interface{}{
		"name": "tank", "status": "ONLINE", "healthy": true,
		"size": float64(allocated + free), "allocated": float64(allocated), "free": float64(free),
		"topology": map[string]interface{}{"data": []interface{}{}},
	}
	rows := []interface{}{
		map[string]interface{}{
			"name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
			"used":      map[string]interface{}{"parsed": float64(dsUsed), "value": "10G"},
			"available": map[string]interface{}{"parsed": float64(dsAvail), "value": "90G"},
		},
	}
	fake := &fakeMiddleware{
		results: map[string]interface{}{"pool.query": []interface{}{pool}},
		handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method != "pool.dataset.query" {
				return nil, nil, false
			}
			return datasetQueryLikeMiddleware(t, params, rows), nil, true
		},
	}
	r := capacityDetailsRegistry(t, fake)
	out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
	if err != nil {
		t.Fatal(err)
	}
	tank, ok := findPool(decode(t, out), "tank")
	if !ok {
		t.Fatalf("missing tank: %s", out)
	}
	capMap, _ := tank["capacity"].(map[string]interface{})
	if got, _ := capMap["raw_utilization_pct"].(float64); math.Abs(got-80) > 1e-9 {
		t.Errorf("raw_utilization_pct = %v, want 80", capMap["raw_utilization_pct"])
	}
	if got, _ := capMap["usable_utilization_pct"].(float64); math.Abs(got-10) > 1e-9 {
		t.Errorf("usable_utilization_pct = %v, want 10", capMap["usable_utilization_pct"])
	}
	for k, want := range map[string]int64{"raw_size_bytes": allocated + free, "raw_allocated_bytes": allocated, "raw_free_bytes": free} {
		if capMap[k] != float64(want) {
			t.Errorf("%s = %v, want %d", k, capMap[k], want)
		}
	}
	for _, ambiguous := range []string{"total_bytes", "used_bytes", "available_bytes", "utilization_pct", "legacy_fields_basis"} {
		if _, present := capMap[ambiguous]; present {
			t.Errorf("ambiguous unprefixed raw field %q should not be present: %v", ambiguous, capMap)
		}
	}
	if note, _ := capMap["capacity_note"].(string); !strings.Contains(note, "raw_utilization_pct") || !strings.Contains(note, "usable_utilization_pct") {
		t.Errorf("capacity_note should clarify raw vs usable fields: %q", note)
	}
	if _, oldPresent := tank["capacity_warning"]; oldPresent {
		t.Errorf("deprecated capacity_warning field still present: %v", tank)
	}
	if w := tank["capacity_level"]; w != "warning" {
		t.Errorf("capacity_level = %v, want warning (max of raw 80%% and usable 10%%)", w)
	}
	if basis := tank["capacity_warning_basis"]; basis != "raw" {
		t.Errorf("capacity_warning_basis = %v, want raw", basis)
	}
}

func TestPoolCapacityWarningsUseReservationAwareUsable(t *testing.T) {
	// RAIDZ1 pool with near-zero raw allocation, but ~97% of usable space
	// consumed by thick (reserved) zvols.
	const (
		rawSize  = int64(100 << 30)
		rawAlloc = int64(512 << 20) // ~0.5% raw
		rawFree  = rawSize - rawAlloc
		dsUsed   = int64(67900 << 20) // ~66.31 GiB (~97% of 68.36 GiB usable)
		dsAvail  = int64(2100 << 20)  // ~2.05 GiB free
	)
	reservedPool := map[string]interface{}{
		"id": 1.0, "name": "tank", "status": "ONLINE", "healthy": true, "warning": false,
		"size": float64(rawSize), "allocated": float64(rawAlloc), "free": float64(rawFree),
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{"type": "RAIDZ1", "status": "ONLINE"},
			},
		},
	}
	reservedDatasetRows := []interface{}{
		map[string]interface{}{
			"id": "tank", "name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
			"used":      map[string]interface{}{"parsed": float64(dsUsed), "value": "66.3G"},
			"available": map[string]interface{}{"parsed": float64(dsAvail), "value": "2.05G"},
		},
	}

	// Normal pool with low raw and usable utilization.
	normalPool := map[string]interface{}{
		"id": 2.0, "name": "tank", "status": "ONLINE", "healthy": true, "warning": false,
		"size": float64(100 << 30), "allocated": float64(20 << 30), "free": float64(80 << 30),
		"topology": map[string]interface{}{
			"data": []interface{}{
				map[string]interface{}{"type": "RAIDZ1", "status": "ONLINE"},
			},
		},
	}
	normalDatasetRows := []interface{}{
		map[string]interface{}{
			"id": "tank", "name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
			"used":      map[string]interface{}{"parsed": float64(15 << 30), "value": "15G"},
			"available": map[string]interface{}{"parsed": float64(55 << 30), "value": "55G"},
		},
	}

	newHealthFake := func(pool map[string]interface{}, dsRows []interface{}, dsErr bool) *fakeMiddleware {
		return &fakeMiddleware{
			results: map[string]interface{}{
				"alert.list":               []interface{}{},
				"core.get_jobs":            []interface{}{},
				"pool.query":               []interface{}{pool},
				"directoryservices.status": map[string]interface{}{"type": nil, "status": "DISABLED"},
			},
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				switch method {
				case "reporting.get_data":
					return []interface{}{}, nil, true
				case "pool.dataset.query":
					if dsErr {
						return nil, map[string]interface{}{"code": -32001, "message": "dataset query failed"}, true
					}
					return datasetQueryLikeMiddleware(t, params, dsRows), nil, true
				}
				return nil, nil, false
			},
		}
	}

	t.Run("97pct reserved thick zvol pool warns critically in all three tools", func(t *testing.T) {
		fake := newHealthFake(reservedPool, reservedDatasetRows, false)
		r := capacityDetailsRegistry(t, fake)

		// 1. get_pool_capacity_details
		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatalf("get_pool_capacity_details: %v", err)
		}
		tank, ok := findPool(decode(t, out), "tank")
		if !ok {
			t.Fatalf("missing tank in get_pool_capacity_details: %s", out)
		}
		if w := tank["capacity_level"]; w != "critical" {
			t.Errorf("get_pool_capacity_details capacity_level = %v, want critical", w)
		}
		if basis := tank["capacity_warning_basis"]; basis != "usable" {
			t.Errorf("get_pool_capacity_details capacity_warning_basis = %v, want usable", basis)
		}
		capMap, _ := tank["capacity"].(map[string]interface{})
		if rawPct, _ := capMap["raw_utilization_pct"].(float64); rawPct >= 1.0 {
			t.Errorf("raw_utilization_pct = %v, want < 1%%", rawPct)
		}
		if usablePct, _ := capMap["usable_utilization_pct"].(float64); math.Abs(usablePct-97.0) > 0.1 {
			t.Errorf("usable_utilization_pct = %v, want ~97%%", usablePct)
		}

		// 2. query_pools
		qpOut, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, qpOut)
		if len(pools) != 1 {
			t.Fatalf("query_pools count = %d, want 1: %s", len(pools), qpOut)
		}
		if pools[0]["warning"] != true {
			t.Errorf("query_pools warning = %v, want true", pools[0]["warning"])
		}
		if pools[0]["capacity_warning_basis"] != "usable" {
			t.Errorf("query_pools capacity_warning_basis = %v, want usable", pools[0]["capacity_warning_basis"])
		}
		if pools[0]["raw_allocated_bytes"] != float64(rawAlloc) {
			t.Errorf("query_pools raw_allocated_bytes = %v, want %d", pools[0]["raw_allocated_bytes"], rawAlloc)
		}

		// 3. system_health
		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		warnings, _ := sh["capacity_warnings"].([]interface{})
		if len(warnings) != 1 {
			t.Fatalf("system_health capacity_warnings = %v, want 1 critical entry", warnings)
		}
		msg, _ := warnings[0].(string)
		if !strings.Contains(msg, "Pool 'tank' capacity critical: 97.0%") || !strings.Contains(msg, "usable basis") {
			t.Errorf("system_health warning = %q, want Pool 'tank' capacity critical: 97.0%% (usable basis)", msg)
		}
		if basisMap, _ := sh["capacity_warning_basis"].(map[string]interface{}); basisMap["tank"] != "usable" {
			t.Errorf("system_health capacity_warning_basis = %v, want tank=usable", sh["capacity_warning_basis"])
		}
		if _, hasNote := sh["pool_capacity_note"]; hasNote {
			t.Errorf("unexpected pool_capacity_note when usable capacity was read: %v", sh["pool_capacity_note"])
		}
		if sh["health_check"] != "CAPACITY_WARNINGS" {
			t.Errorf("system_health health_check = %v, want CAPACITY_WARNINGS", sh["health_check"])
		}
	})

	t.Run("75pct warning-level usable pool warns in query_pools, get_pool_capacity_details, and system_health", func(t *testing.T) {
		warningPool := map[string]interface{}{
			"id": 5.0, "name": "tank", "status": "ONLINE", "healthy": true, "warning": false,
			"size": float64(100 << 30), "allocated": float64(10 << 30), "free": float64(90 << 30),
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
		warningRows := []interface{}{
			map[string]interface{}{
				"id": "tank", "name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
				"used":      map[string]interface{}{"parsed": float64(75 << 30), "value": "75G"},
				"available": map[string]interface{}{"parsed": float64(25 << 30), "value": "25G"},
			},
		}
		fake := newHealthFake(warningPool, warningRows, false)
		r := capacityDetailsRegistry(t, fake)

		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatalf("get_pool_capacity_details: %v", err)
		}
		tank, _ := findPool(decode(t, out), "tank")
		if w := tank["capacity_level"]; w != "warning" {
			t.Errorf("get_pool_capacity_details capacity_level = %v, want warning", w)
		}
		if b := tank["capacity_warning_basis"]; b != "usable" {
			t.Errorf("get_pool_capacity_details capacity_warning_basis = %v, want usable", b)
		}

		qpOut, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, qpOut)
		if pools[0]["warning"] != true {
			t.Errorf("query_pools 75%% pool warning = %v, want true", pools[0]["warning"])
		}
		if pools[0]["capacity_level"] != "warning" || pools[0]["capacity_level"] != tank["capacity_level"] {
			t.Errorf("query_pools capacity_level = %v, want warning (matching get_pool_capacity_details capacity_level %v)", pools[0]["capacity_level"], tank["capacity_level"])
		}

		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		warnings, _ := sh["capacity_warnings"].([]interface{})
		if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "Pool 'tank' capacity elevated: 75.0%") {
			t.Errorf("system_health elevated warning = %v, want Pool 'tank' capacity elevated: 75.0%%", warnings)
		}
		if sh["health_check"] != "CAPACITY_WARNINGS" {
			t.Errorf("system_health health_check = %v, want CAPACITY_WARNINGS", sh["health_check"])
		}
	})

	t.Run("normal pool stays healthy in all three tools", func(t *testing.T) {
		fake := newHealthFake(normalPool, normalDatasetRows, false)
		r := capacityDetailsRegistry(t, fake)

		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatalf("get_pool_capacity_details: %v", err)
		}
		tank, ok := findPool(decode(t, out), "tank")
		if !ok {
			t.Fatalf("missing tank: %s", out)
		}
		if w := tank["capacity_level"]; w != "healthy" {
			t.Errorf("get_pool_capacity_details capacity_level = %v, want healthy", w)
		}

		qpOut, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, qpOut)
		if pools[0]["warning"] != false {
			t.Errorf("query_pools warning = %v, want false", pools[0]["warning"])
		}

		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		warnings, _ := sh["capacity_warnings"].([]interface{})
		if len(warnings) != 0 {
			t.Errorf("system_health capacity_warnings = %v, want empty", warnings)
		}
		if sh["health_check"] != "OK" {
			t.Errorf("system_health health_check = %v, want OK", sh["health_check"])
		}
	})

	t.Run("falls back to raw pool basis when usable capacity cannot be read", func(t *testing.T) {
		highRawPool := map[string]interface{}{
			"id": 3.0, "name": "tank", "status": "ONLINE", "healthy": true, "warning": false,
			"size": float64(100 << 30), "allocated": float64(90 << 30), "free": float64(10 << 30),
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
		fake := newHealthFake(highRawPool, nil, true)
		r := capacityDetailsRegistry(t, fake)

		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatalf("get_pool_capacity_details: %v", err)
		}
		tank, _ := findPool(decode(t, out), "tank")
		if w := tank["capacity_level"]; w != "critical" {
			t.Errorf("fallback get_pool_capacity_details capacity_level = %v, want critical", w)
		}
		if b := tank["capacity_warning_basis"]; b != "raw_fallback" {
			t.Errorf("fallback get_pool_capacity_details capacity_warning_basis = %v, want raw_fallback", b)
		}

		qpOut, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, qpOut)
		if pools[0]["warning"] != true {
			t.Errorf("fallback query_pools warning = %v, want true", pools[0]["warning"])
		}
		if pools[0]["capacity_warning_basis"] != "raw_fallback" {
			t.Errorf("fallback query_pools capacity_warning_basis = %v, want raw_fallback", pools[0]["capacity_warning_basis"])
		}

		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		warnings, _ := sh["capacity_warnings"].([]interface{})
		if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "Pool 'tank' capacity critical: 90.0%") || !strings.Contains(warnings[0].(string), "raw fallback") {
			t.Errorf("fallback system_health capacity_warnings = %v, want critical 90.0%% with raw fallback label", warnings)
		}
		if basisMap, _ := sh["capacity_warning_basis"].(map[string]interface{}); basisMap["tank"] != "raw_fallback" {
			t.Errorf("fallback system_health capacity_warning_basis = %v, want tank=raw_fallback", sh["capacity_warning_basis"])
		}
		if note, _ := sh["pool_capacity_note"].(string); !strings.Contains(note, "tank") || !strings.Contains(note, "reservations") {
			t.Errorf("fallback system_health pool_capacity_note = %q, want note about tank and reservations", note)
		}
	})

	t.Run("system_health reports raw_fallback basis and note even when raw usage is low", func(t *testing.T) {
		fake := newHealthFake(reservedPool, nil, true)
		r := capacityDetailsRegistry(t, fake)

		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		if basisMap, _ := sh["capacity_warning_basis"].(map[string]interface{}); basisMap["tank"] != "raw_fallback" {
			t.Errorf("capacity_warning_basis = %v, want tank=raw_fallback", sh["capacity_warning_basis"])
		}
		if note, _ := sh["pool_capacity_note"].(string); !strings.Contains(note, "tank") || !strings.Contains(note, "reservations") {
			t.Errorf("pool_capacity_note = %q, want note explaining raw fallback", note)
		}
	})

	t.Run("system_health uses max of raw and usable utilization", func(t *testing.T) {
		highRawLowUsable := map[string]interface{}{
			"id": 6.0, "name": "tank", "status": "ONLINE", "healthy": true, "warning": false,
			"size": float64(100 << 30), "allocated": float64(80 << 30), "free": float64(20 << 30),
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
		lowUsableRows := []interface{}{
			map[string]interface{}{
				"id": "tank", "name": "tank", "type": "FILESYSTEM", "pool": "tank", "encrypted": false,
				"used":      map[string]interface{}{"parsed": float64(10 << 30), "value": "10G"},
				"available": map[string]interface{}{"parsed": float64(90 << 30), "value": "90G"},
			},
		}
		fake := newHealthFake(highRawLowUsable, lowUsableRows, false)
		r := capacityDetailsRegistry(t, fake)

		shOut, err := r.CallTool(t.Context(), "system_health", map[string]interface{}{})
		if err != nil {
			t.Fatalf("system_health: %v", err)
		}
		sh := decode(t, shOut)
		warnings, _ := sh["capacity_warnings"].([]interface{})
		if len(warnings) != 1 || !strings.Contains(warnings[0].(string), "Pool 'tank' capacity elevated: 80.0%") || !strings.Contains(warnings[0].(string), "(raw basis)") {
			t.Errorf("system_health warnings = %v, want elevated 80.0%% (raw basis)", warnings)
		}
		if basisMap, _ := sh["capacity_warning_basis"].(map[string]interface{}); basisMap["tank"] != "raw" {
			t.Errorf("capacity_warning_basis = %v, want tank=raw", sh["capacity_warning_basis"])
		}
	})

	t.Run("query_pools preserves TrueNAS warning=true on low-utilization pool", func(t *testing.T) {
		degradedPool := map[string]interface{}{
			"id": 4.0, "name": "tank", "status": "DEGRADED", "healthy": false, "warning": true,
			"size": float64(100 << 30), "allocated": float64(10 << 30), "free": float64(90 << 30),
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
		fake := newHealthFake(degradedPool, normalDatasetRows, false)
		r := capacityDetailsRegistry(t, fake)

		qpOut, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, qpOut)
		if pools[0]["warning"] != true {
			t.Errorf("query_pools warning = %v, want true (preserved from TrueNAS)", pools[0]["warning"])
		}
		if pools[0]["truenas_warning"] != true {
			t.Errorf("query_pools truenas_warning = %v, want true", pools[0]["truenas_warning"])
		}
		if pools[0]["capacity_level"] != "healthy" {
			t.Errorf("query_pools capacity_level = %v, want healthy", pools[0]["capacity_level"])
		}
	})
}

func TestQueryPoolsCapacityLevelAndTrueNASWarning(t *testing.T) {
	const unit = int64(1 << 20) // 1 MiB; 1000 * unit gives exact tenth-of-a-percent steps.

	capacityRegistry := func(t *testing.T, pool map[string]interface{}, dsUsed, dsAvail int64, dsErr bool) *Registry {
		t.Helper()
		fake := &fakeMiddleware{
			results: map[string]interface{}{"pool.query": []interface{}{pool}},
			handle: func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
				if method != "pool.dataset.query" {
					return nil, nil, false
				}
				if dsErr {
					return nil, map[string]interface{}{"code": -32001, "message": "dataset query failed"}, true
				}
				rows := []interface{}{
					map[string]interface{}{
						"id": "tank", "name": "tank", "type": "FILESYSTEM", "pool": "tank",
						"used":      map[string]interface{}{"parsed": float64(dsUsed)},
						"available": map[string]interface{}{"parsed": float64(dsAvail)},
					},
				}
				return datasetQueryLikeMiddleware(t, params, rows), nil, true
			},
		}
		return queryFilterRegistry(t, fake)
	}

	runQueryPools := func(t *testing.T, pool map[string]interface{}, dsUsed, dsAvail int64, dsErr bool) map[string]interface{} {
		t.Helper()
		r := capacityRegistry(t, pool, dsUsed, dsAvail, dsErr)
		out, err := r.CallTool(t.Context(), "query_pools", map[string]interface{}{})
		if err != nil {
			t.Fatalf("query_pools: %v", err)
		}
		pools := decodeList(t, out)
		if len(pools) != 1 {
			t.Fatalf("query_pools count = %d, want 1: %s", len(pools), out)
		}
		return pools[0]
	}

	// runCapacityDetails returns the tank entry from get_pool_capacity_details
	// for the same fake pool, so each boundary case can check both tools.
	runCapacityDetails := func(t *testing.T, pool map[string]interface{}, dsUsed, dsAvail int64, dsErr bool) map[string]interface{} {
		t.Helper()
		r := capacityRegistry(t, pool, dsUsed, dsAvail, dsErr)
		out, err := r.CallTool(t.Context(), "get_pool_capacity_details", map[string]interface{}{"pool_name": "tank"})
		if err != nil {
			t.Fatalf("get_pool_capacity_details: %v", err)
		}
		tank, ok := findPool(decode(t, out), "tank")
		if !ok {
			t.Fatalf("get_pool_capacity_details missing tank: %s", out)
		}
		return tank
	}

	makePool := func(rawAlloc, rawFree int64, truenasWarning bool) map[string]interface{} {
		return map[string]interface{}{
			"id": 1.0, "name": "tank", "status": "ONLINE", "healthy": !truenasWarning, "warning": truenasWarning,
			"size": float64(rawAlloc + rawFree), "allocated": float64(rawAlloc), "free": float64(rawFree),
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
	}

	t.Run("capacity_level boundaries on usable basis", func(t *testing.T) {
		cases := []struct {
			name        string
			usedPerMill int64
			wantLevel   string
			wantWarning bool
		}{
			{name: "69.9pct is healthy", usedPerMill: 699, wantLevel: "healthy", wantWarning: false},
			{name: "70.0pct is warning", usedPerMill: 700, wantLevel: "warning", wantWarning: true},
			{name: "84.9pct is warning", usedPerMill: 849, wantLevel: "warning", wantWarning: true},
			{name: "85.0pct is critical", usedPerMill: 850, wantLevel: "critical", wantWarning: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Keep raw utilization low (10%) so usable utilization governs.
				pool := makePool(100*unit, 900*unit, false)
				got := runQueryPools(t, pool, tc.usedPerMill*unit, (1000-tc.usedPerMill)*unit, false)
				if got["capacity_level"] != tc.wantLevel {
					t.Errorf("capacity_level = %v, want %q", got["capacity_level"], tc.wantLevel)
				}
				details := runCapacityDetails(t, pool, tc.usedPerMill*unit, (1000-tc.usedPerMill)*unit, false)
				if details["capacity_level"] != tc.wantLevel || details["capacity_warning_basis"] != "usable" {
					t.Errorf("get_pool_capacity_details capacity_level = %v (basis %v), want %q (usable)", details["capacity_level"], details["capacity_warning_basis"], tc.wantLevel)
				}
				if got["capacity_warning_basis"] != "usable" {
					t.Errorf("capacity_warning_basis = %v, want usable", got["capacity_warning_basis"])
				}
				if got["truenas_warning"] != false {
					t.Errorf("truenas_warning = %v, want false", got["truenas_warning"])
				}
				if got["warning"] != tc.wantWarning {
					t.Errorf("warning = %v, want %v", got["warning"], tc.wantWarning)
				}
			})
		}
	})

	t.Run("raw_fallback basis when usable capacity cannot be read", func(t *testing.T) {
		cases := []struct {
			name        string
			usedPerMill int64
			wantLevel   string
			wantWarning bool
		}{
			{name: "69.9pct raw fallback is healthy", usedPerMill: 699, wantLevel: "healthy", wantWarning: false},
			{name: "70.0pct raw fallback is warning", usedPerMill: 700, wantLevel: "warning", wantWarning: true},
			{name: "84.9pct raw fallback is warning", usedPerMill: 849, wantLevel: "warning", wantWarning: true},
			{name: "85.0pct raw fallback is critical", usedPerMill: 850, wantLevel: "critical", wantWarning: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				pool := makePool(tc.usedPerMill*unit, (1000-tc.usedPerMill)*unit, false)
				got := runQueryPools(t, pool, 0, 0, true)
				if got["capacity_level"] != tc.wantLevel {
					t.Errorf("capacity_level = %v, want %q", got["capacity_level"], tc.wantLevel)
				}
				details := runCapacityDetails(t, pool, 0, 0, true)
				if details["capacity_level"] != tc.wantLevel || details["capacity_warning_basis"] != "raw_fallback" {
					t.Errorf("get_pool_capacity_details capacity_level = %v (basis %v), want %q (raw_fallback)", details["capacity_level"], details["capacity_warning_basis"], tc.wantLevel)
				}
				if got["capacity_warning_basis"] != "raw_fallback" {
					t.Errorf("capacity_warning_basis = %v, want raw_fallback", got["capacity_warning_basis"])
				}
				if got["truenas_warning"] != false {
					t.Errorf("truenas_warning = %v, want false", got["truenas_warning"])
				}
				if got["warning"] != tc.wantWarning {
					t.Errorf("warning = %v, want %v", got["warning"], tc.wantWarning)
				}
			})
		}
	})

	t.Run("TrueNAS warning with low capacity", func(t *testing.T) {
		pool := makePool(100*unit, 900*unit, true)
		pool["status"] = "DEGRADED"
		got := runQueryPools(t, pool, 150*unit, 850*unit, false)
		if got["truenas_warning"] != true {
			t.Errorf("truenas_warning = %v, want true", got["truenas_warning"])
		}
		if got["capacity_level"] != "healthy" {
			t.Errorf("capacity_level = %v, want healthy", got["capacity_level"])
		}
		if got["capacity_warning_basis"] != "usable" {
			t.Errorf("capacity_warning_basis = %v, want usable", got["capacity_warning_basis"])
		}
		if got["warning"] != true {
			t.Errorf("warning = %v, want true", got["warning"])
		}
	})

	t.Run("high capacity with no TrueNAS warning", func(t *testing.T) {
		pool := makePool(100*unit, 900*unit, false)
		got := runQueryPools(t, pool, 900*unit, 100*unit, false)
		if got["truenas_warning"] != false {
			t.Errorf("truenas_warning = %v, want false", got["truenas_warning"])
		}
		if got["capacity_level"] != "critical" {
			t.Errorf("capacity_level = %v, want critical", got["capacity_level"])
		}
		if got["capacity_warning_basis"] != "usable" {
			t.Errorf("capacity_warning_basis = %v, want usable", got["capacity_warning_basis"])
		}
		if got["warning"] != true {
			t.Errorf("warning = %v, want true", got["warning"])
		}
	})

	t.Run("capacity_level and truenas_warning omitted when not determinable", func(t *testing.T) {
		pool := map[string]interface{}{
			"id": 1.0, "name": "tank", "status": "ONLINE", "healthy": true,
			"topology": map[string]interface{}{"data": []interface{}{}},
		}
		got := runQueryPools(t, pool, 0, 0, true)
		for _, k := range []string{"capacity_level", "capacity_warning_basis", "truenas_warning", "warning"} {
			if v, present := got[k]; present {
				t.Errorf("%s = %v, want absent", k, v)
			}
		}
	})

	t.Run("warning is missing or null, not false, without a TrueNAS flag at healthy capacity", func(t *testing.T) {
		pool := makePool(100*unit, 900*unit, false)
		delete(pool, "warning")
		got := runQueryPools(t, pool, 100*unit, 900*unit, false)
		if got["capacity_level"] != "healthy" {
			t.Errorf("capacity_level = %v, want healthy", got["capacity_level"])
		}
		for _, k := range []string{"warning", "truenas_warning"} {
			if v, present := got[k]; present {
				t.Errorf("no TrueNAS flag: %s = %v, want absent", k, v)
			}
		}

		pool["warning"] = nil
		got = runQueryPools(t, pool, 100*unit, 900*unit, false)
		if v, present := got["warning"]; !present || v != nil {
			t.Errorf("null TrueNAS flag: warning = %v (present %v), want null", v, present)
		}
		if v, present := got["truenas_warning"]; present {
			t.Errorf("null TrueNAS flag: truenas_warning = %v, want absent", v)
		}
	})

	t.Run("raw basis higher than usable sets warning level", func(t *testing.T) {
		pool := makePool(800*unit, 200*unit, false)
		got := runQueryPools(t, pool, 100*unit, 900*unit, false)
		if got["truenas_warning"] != false {
			t.Errorf("truenas_warning = %v, want false", got["truenas_warning"])
		}
		if got["capacity_level"] != "warning" {
			t.Errorf("capacity_level = %v, want warning", got["capacity_level"])
		}
		if got["capacity_warning_basis"] != "raw" {
			t.Errorf("capacity_warning_basis = %v, want raw", got["capacity_warning_basis"])
		}
		if got["warning"] != true {
			t.Errorf("warning = %v, want true", got["warning"])
		}
	})
}
