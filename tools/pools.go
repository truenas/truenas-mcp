package tools

// Storage pool query tool and its handler (query_pools).

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

func (r *Registry) registerPoolTools() {
	// Storage pools query
	r.tools["query_pools"] = Tool{
		Definition: mcp.Tool{
			Name:        "query_pools",
			Description: "Query storage pools with their status, raw and usable capacity, and health information. Pool-level figures from pool.query are labelled raw_size/raw_allocated/raw_free (including RAIDZ parity) alongside root-dataset usable_size/usable_used/usable_free (used + available) and a capacity_note. Per-pool capacity_level ('healthy', 'warning' >= 70%, or 'critical' >= 85%; the same levels and thresholds as get_pool_capacity_details capacity_warning) uses the higher of reservation-aware usable utilization and raw utilization (falling back to raw when usable capacity cannot be read), with capacity_warning_basis recording which basis was used. capacity_level and capacity_warning_basis are omitted when neither usable nor raw utilization can be determined. truenas_warning carries the TrueNAS-reported warning flag on its own and is omitted when TrueNAS does not report one, while warning combines both (true when truenas_warning is true or capacity_level is warning/critical; when TrueNAS sends no boolean flag and capacity_level is healthy or absent, warning is missing, or null if TrueNAS sent null, rather than false). Returns allow-listed pool fields, RAIDZ expansion progress, a compact topology (type, path, name, guid, status, disk, device, and trimmed read/write/checksum error stats), and a trimmed scrub/resilver scan; it does not pass through the raw middleware record.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		Handler: handleQueryPools,
	}

	r.registerPoolCreateTool()
}

func poolNonNegInt64(m map[string]interface{}, key string) (int64, bool) {
	if m == nil {
		return 0, false
	}
	if n, ok := m[key].(float64); ok && n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0) {
		return int64(n), true
	}
	return 0, false
}

func poolHasRAIDZ(pool map[string]interface{}) bool {
	topo, ok := pool["topology"].(map[string]interface{})
	if !ok {
		return false
	}
	data, ok := topo["data"].([]interface{})
	if !ok {
		return false
	}
	for _, raw := range data {
		vdev, ok := raw.(map[string]interface{})
		if !ok {
			continue
		}
		if vt, _ := vdev["type"].(string); isRAIDZVdevType(vt) {
			return true
		}
	}
	return false
}

func poolCapacityNote(isRAIDZ, hasRaw, hasUsable bool) string {
	var parts []string
	if hasRaw {
		if isRAIDZ {
			parts = append(parts, "raw_size, raw_allocated and raw_free are ZFS pool-level figures from pool.query and include RAIDZ parity")
		} else {
			parts = append(parts, "raw_size, raw_allocated and raw_free are ZFS pool-level figures from pool.query")
		}
	}
	switch {
	case hasUsable:
		if isRAIDZ {
			parts = append(parts, "usable_size, usable_used and usable_free come from the root dataset (used + available) after parity and ZFS overhead")
		} else {
			parts = append(parts, "usable_size, usable_used and usable_free come from the root dataset (used + available) after ZFS overhead")
		}
	case hasRaw:
		parts = append(parts, "root dataset usable capacity could not be read")
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + "."
}

type poolUsableCapacity struct {
	size int64
	used int64
	free int64
}

func (u poolUsableCapacity) utilizationPct() float64 {
	if u.size <= 0 {
		return 0
	}
	return (float64(u.used) / float64(u.size)) * 100
}

// poolCapacityWarningPct returns the pool utilization percentage for capacity
// warnings and the basis used: the higher of reservation-aware root-dataset
// usable utilization and raw pool allocation ("usable" or "raw" when both are
// available, "usable" when only usable is available), or "raw_fallback" when
// usable capacity could not be read and raw pool allocation is used instead.
func poolCapacityWarningPct(pool map[string]interface{}, usable poolUsableCapacity, hasUsable bool) (pct float64, basis string, ok bool) {
	usableOK := hasUsable && usable.size > 0
	var usablePct float64
	if usableOK {
		usablePct = usable.utilizationPct()
	}

	var rawPct float64
	rawOK := false
	alloc, hasAlloc := poolNonNegInt64(pool, "allocated")
	free, hasFree := poolNonNegInt64(pool, "free")
	if hasAlloc && hasFree && alloc <= math.MaxInt64-free && alloc+free > 0 {
		rawPct = (float64(alloc) / float64(alloc+free)) * 100
		rawOK = true
	}

	switch {
	case usableOK && rawOK:
		if usablePct >= rawPct {
			return usablePct, "usable", true
		}
		return rawPct, "raw", true
	case usableOK:
		return usablePct, "usable", true
	case rawOK:
		return rawPct, "raw_fallback", true
	default:
		return 0, "", false
	}
}

// poolCapacityLevel returns the per-pool capacity level shared by query_pools
// (capacity_level) and get_pool_capacity_details (capacity_warning):
// "healthy" below 70%, "warning" from 70%, "critical" from 85%.
func poolCapacityLevel(pct float64) string {
	return determineCapacityStatus(pct, 70.0, 85.0)
}

func readPoolsUsable(ctx context.Context, client *truenas.Client, names []string) map[string]poolUsableCapacity {
	out := make(map[string]poolUsableCapacity, len(names))
	if len(names) == 0 {
		return out
	}
	ids := make([]interface{}, 0, len(names))
	for _, n := range names {
		if n != "" {
			ids = append(ids, n)
		}
	}
	if len(ids) == 0 {
		return out
	}
	raw, err := client.Call(ctx, "pool.dataset.query",
		[]interface{}{[]interface{}{"id", "in", ids}},
		map[string]interface{}{
			"select": []interface{}{"id", "name", "used", "available"},
			"extra": map[string]interface{}{
				"retrieve_children":   false,
				"properties":          []interface{}{"used", "available"},
				"retrieve_user_props": false,
			},
		},
	)
	if err != nil {
		return out
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return out
	}
	for _, ds := range rows {
		name, _ := ds["id"].(string)
		if name == "" {
			name, _ = ds["name"].(string)
		}
		if name == "" {
			continue
		}
		used, usedOK := extractZFSInt64(ds["used"])
		avail, availOK := extractZFSInt64(ds["available"])
		if !usedOK || !availOK || used < 0 || avail < 0 || used > math.MaxInt64-avail || used+avail <= 0 {
			continue
		}
		out[name] = poolUsableCapacity{size: used + avail, used: used, free: avail}
	}
	return out
}

func handleQueryPools(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	result, err := client.Call(ctx, "pool.query", []interface{}{}, map[string]interface{}{
		"select": poolQuerySelect,
		"extra":  map[string]interface{}{"is_upgraded": true},
	})
	if err != nil {
		return "", err
	}

	var pools []map[string]interface{}
	if err := json.Unmarshal(result, &pools); err != nil {
		return "", fmt.Errorf("failed to parse pools: %w", err)
	}

	names := make([]string, 0, len(pools))
	for _, pool := range pools {
		if n, _ := pool["name"].(string); n != "" {
			names = append(names, n)
		}
	}
	usableByPool := readPoolsUsable(ctx, client, names)

	simplified := make([]map[string]interface{}, 0, len(pools))
	for _, pool := range pools {
		out := simplifyPool(pool)
		if w, ok := out["warning"].(bool); ok {
			out["truenas_warning"] = w
		}
		_, hasRawSize := out["raw_size_bytes"]
		_, hasRawAlloc := out["raw_allocated_bytes"]
		_, hasRawFree := out["raw_free_bytes"]
		hasRaw := hasRawSize || hasRawAlloc || hasRawFree

		name, _ := pool["name"].(string)
		usable, hasUsable := usableByPool[name]
		if hasUsable {
			out["usable_size_bytes"] = usable.size
			out["usable_size"] = formatBytes(usable.size)
			out["usable_used_bytes"] = usable.used
			out["usable_used"] = formatBytes(usable.used)
			out["usable_free_bytes"] = usable.free
			out["usable_free"] = formatBytes(usable.free)
		}
		if pct, basis, ok := poolCapacityWarningPct(pool, usable, hasUsable); ok {
			level := poolCapacityLevel(pct)
			out["capacity_level"] = level
			out["capacity_warning_basis"] = basis
			if level != "healthy" {
				out["warning"] = true
			}
		}
		if note := poolCapacityNote(poolHasRAIDZ(pool), hasRaw, hasUsable); note != "" {
			out["capacity_note"] = note
		}
		simplified = append(simplified, out)
	}

	formatted, err := json.MarshalIndent(simplified, "", "  ")
	if err != nil {
		return "", err
	}

	return string(formatted), nil
}
