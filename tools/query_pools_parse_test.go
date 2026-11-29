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

// utilization_pct and capacity_warning stay on the raw pool basis
// (allocated / (allocated + free)), as in the system summary, while the
// usable basis is reported separately as usable_utilization_pct.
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
	if got, _ := capMap["utilization_pct"].(float64); math.Abs(got-80) > 1e-9 {
		t.Errorf("utilization_pct = %v, want 80 (raw basis)", capMap["utilization_pct"])
	}
	if got, _ := capMap["usable_utilization_pct"].(float64); math.Abs(got-10) > 1e-9 {
		t.Errorf("usable_utilization_pct = %v, want 10", capMap["usable_utilization_pct"])
	}
	for k, want := range map[string]int64{"total_bytes": allocated + free, "used_bytes": allocated, "available_bytes": free} {
		if capMap[k] != float64(want) {
			t.Errorf("%s = %v, want %d", k, capMap[k], want)
		}
	}
	if w := tank["capacity_warning"]; w != "warning" {
		t.Errorf("capacity_warning = %v, want warning (raw 80%%, not usable 10%%)", w)
	}
}
