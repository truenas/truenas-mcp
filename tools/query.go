package tools

// Dataset and snapshot query tools and their handlers (query_datasets,
// query_snapshots). Helpers such as simplifyDataset, sortDatasets,
// datasetChildrenCount, datasetQueryProperties, datasetTypeFilter and
// defaultQueryLimit also live here; get_pool_capacity_details reuses them.

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/truenas/truenas-mcp/internal/mwtime"
	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

func (r *Registry) registerQueryTools() {
	r.tools["query_datasets"] = Tool{
		Definition: mcp.Tool{
			Name:        "query_datasets",
			Description: "Query datasets with optional filtering, pagination, and sorting. Returns simplified dataset information with capacity, encryption status, creation time, clone origin (if cloned), and usage details. Defaults to limit=50 (maximum: 1000) and offset=0, and trims results to stay under the 100 KiB tool output limit. When not all matching datasets are returned, the response sets truncated=true along with returned_count, total_count, next_offset, and a hint on how to page or filter. Use 'order_by' to sort and 'pool' or 'encrypted_only' to filter.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"pool": map[string]interface{}{
						"type":        "string",
						"description": "Optional: Filter datasets by pool name (exact match; tank does not include tank2)",
					},
					"limit": map[string]interface{}{
						"type":        "integer",
						"description": "Optional: Maximum number of datasets to return (default: 50, maximum: 1000)",
						"minimum":     1,
					},
					"offset": map[string]interface{}{
						"type":        "integer",
						"description": "Optional: Number of matching datasets to skip for pagination (default: 0, maximum: 2147483647)",
						"minimum":     0,
						"maximum":     maxQueryOffset,
					},
					"order_by": map[string]interface{}{
						"type":        "string",
						"description": "Optional: Sort by 'used' (space usage), 'available', or 'name' (default: used descending)",
						"enum":        []string{"used", "available", "name"},
					},
					"encrypted_only": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Return only encrypted datasets (default: false)",
					},
				},
			},
		},
		Handler: handleQueryDatasets,
	}

	// Snapshots query
	r.tools["query_snapshots"] = Tool{
		Definition: mcp.Tool{
			Name:        "query_snapshots",
			Description: "Query ZFS snapshots with optional filtering, pagination, and sorting. Returns simplified snapshot information with creation info, sizes and dataset. Holds are included only with 'include_holds' or 'holds_only' (they cost an extra lookup per snapshot). 'include_retention' adds when each snapshot becomes eligible for automatic removal and what sets that date. Defaults to limit=50 (maximum: 1000) and offset=0, and trims results to stay under the 100 KiB tool output limit (large whole-pool queries may return fewer than 'limit' rows). When not all matching snapshots are returned, the response sets truncated=true along with returned_count, total_count (when known), next_offset, and a hint on how to page or narrow with 'dataset' or 'pool'.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"dataset": map[string]interface{}{
						"type":        "string",
						"description": "Optional: Filter snapshots by parent dataset name",
					},
					"pool": map[string]interface{}{
						"type":        "string",
						"description": "Optional: Filter snapshots by pool name",
					},
					"limit": map[string]interface{}{
						"type":        "integer",
						"description": "Optional: Maximum number of snapshots to return (default: 50, maximum: 1000)",
						"minimum":     1,
					},
					"offset": map[string]interface{}{
						"type":        "integer",
						"description": "Optional: Number of matching snapshots to skip for pagination (default: 0, maximum: 2147483647)",
						"minimum":     0,
						"maximum":     maxQueryOffset,
					},
					"order_by": map[string]interface{}{
						"type":        "string",
						"description": "Optional: Sort by 'name' (snapshot name, default descending), 'dataset' (parent dataset), or 'created' (parsed from name if available)",
						"enum":        []string{"name", "dataset", "created"},
					},
					"holds_only": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Return only snapshots with holds that prevent deletion (default: false). Implies include_holds.",
					},
					"include_holds": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Include each snapshot's holds (default: false; one extra lookup per snapshot on the NAS)",
					},
					"include_retention": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Include each snapshot's retention: the removal date set by a periodic snapshot task or a retention property, or null if none (default: false; the NAS reads snapshot tasks and user properties to work it out)",
					},
				},
			},
		},
		Handler: handleQuerySnapshots,
	}
}

// datasetQueryProperties are the ZFS properties query_datasets requests
// (what simplifyDataset reads). Combined with retrieve_children=false,
// this keeps pool.dataset.query from returning every property and a
// nested children tree for each row.
var datasetQueryProperties = []interface{}{
	"used", "available", "usedbysnapshots", "usedbydataset", "usedbychildren",
	"compression", "compressratio", "dedup", "quota", "refquota",
	"encryption", "keystatus", "creation", "origin",
}

// datasetTypeFilter is always sent with retrieve_children=false so
// middleware still walks child datasets. On 25.10 and 27.0, an empty
// filter list plus retrieve_children=false returns only pool roots.
var datasetTypeFilter = []interface{}{"type", "in", []interface{}{"FILESYSTEM", "VOLUME"}}

const (
	defaultQueryLimit = 50
	maxQueryLimit     = 1000
	// snapshotHoldsScanBudget is the maximum number of snapshot rows
	// holds_only will page through when filtering for holds.
	snapshotHoldsScanBudget = 1000
)

// maxQueryResponseBytes keeps serialized query_datasets and query_snapshots
// responses safely below the server's 100 KiB global output cap so callers
// receive valid JSON with explicit truncation metadata instead of a raw cut.
var maxQueryResponseBytes = 90 * 1024

// datasetChildrenCount returns how many names are direct children of name
// (one path component under it). Used when retrieve_children is false.
func datasetChildrenCount(name string, names []string) int {
	prefix := name + "/"
	n := 0
	for _, other := range names {
		if strings.HasPrefix(other, prefix) && !strings.Contains(other[len(prefix):], "/") {
			n++
		}
	}
	return n
}

func joinNote(existing interface{}, add string) string {
	if s, ok := existing.(string); ok && s != "" {
		return s + "; " + add
	}
	return add
}

func queryLimit(args map[string]interface{}) (limit int, capped bool) {
	l, ok := args["limit"].(float64)
	// !(l >= 1) also rejects NaN and -Inf, which a plain l < 1 would not.
	if !ok || !(l >= 1) {
		return defaultQueryLimit, false
	}
	if l > float64(maxQueryLimit) {
		return maxQueryLimit, true
	}
	return int(l), false
}

// maxQueryOffset is the largest offset query_datasets and query_snapshots
// accept. The input schema declares it as the maximum, so a larger offset
// is rejected by argument validation instead of being clamped and echoed
// back as a different value.
const maxQueryOffset = math.MaxInt32

// queryOffset returns the offset argument (0 when omitted). Argument
// validation rejects negative, fractional and too-large values first; this
// check repeats that for direct handler calls rather than clamping.
func queryOffset(args map[string]interface{}) (int, error) {
	v, present := args["offset"]
	if !present || v == nil {
		return 0, nil
	}
	o, ok := v.(float64)
	if !ok || !(o >= 0) || o > maxQueryOffset || o != float64(int64(o)) {
		return 0, fmt.Errorf("offset must be an integer between 0 and %d", maxQueryOffset)
	}
	return int(o), nil
}

// fitQueryResponse marshals the query response built from items, trimming
// trailing items if needed so the serialized JSON stays within
// maxQueryResponseBytes and remains valid JSON with explicit truncation fields.
func fitQueryResponse(items []map[string]interface{}, build func(slice []map[string]interface{}, outputTrimmed bool) map[string]interface{}) (string, error) {
	formatted, err := json.MarshalIndent(build(items, false), "", "  ")
	if err != nil {
		return "", err
	}
	if len(formatted) <= maxQueryResponseBytes || len(items) == 0 {
		return string(formatted), nil
	}
	lo, hi := 0, len(items)-1
	var best []byte
	for lo <= hi {
		mid := lo + (hi-lo)/2
		b, err := json.MarshalIndent(build(items[:mid], true), "", "  ")
		if err != nil {
			return "", err
		}
		if len(b) <= maxQueryResponseBytes {
			best = b
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best == nil {
		b, err := json.MarshalIndent(build(items[:0], true), "", "  ")
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return string(best), nil
}

// queryCount runs method(filters, {count: true}) and returns the integer
// total when the middleware answers with a JSON number.
func queryCount(ctx context.Context, client *truenas.Client, method string, filters []interface{}) (int, bool) {
	raw, err := client.Call(ctx, method, filters, map[string]interface{}{"count": true})
	if err != nil {
		return 0, false
	}
	var n float64
	if json.Unmarshal(raw, &n) != nil {
		return 0, false
	}
	return int(n), true
}

// serverOrderWithTieBreak returns the order_by list for primary with
// "name" (unique for datasets and snapshots) as the tie-breaker. The
// middleware has had two ordering rules:
//
//   - 25.10 and 27.0 (do_order in middlewared/utils/filter_list.py) apply
//     each key as its own stable sort in list order, so the LAST key is
//     the primary order;
//   - newer middleware (truenas_pyfilter apply_order) makes the FIRST key
//     the primary order and uses later keys only to break ties.
//
// [primary, "name", primary] is correct under both: with successive sorts
// the final primary pass wins and the earlier name pass breaks its ties,
// and with first-key-primary the first primary wins and name breaks its
// ties (the repeated primary is then a no-op). Rows that tie on the
// primary key (many datasets share a used value, many snapshots share a
// name across datasets) keep the same order between pages, so offset
// paging is stable. Sending only ["name", primary] or [primary, "name"]
// would page by name under one of the two rules.
func serverOrderWithTieBreak(primary string) []string {
	return []string{primary, "name", primary}
}

func datasetServerOrder(orderBy string) []string {
	// On 25.10 and 27.0, used and available are flattened to the top
	// level of each pool.dataset.query row. There is no properties
	// object, so -properties.used.parsed is ignored and limit returns
	// collection order. Snapshot rows still nest creation under
	// properties.creation.parsed; see snapshotServerOrder.
	switch orderBy {
	case "available":
		return serverOrderWithTieBreak("-available.parsed")
	case "name":
		return []string{"name"}
	default:
		return serverOrderWithTieBreak("-used.parsed")
	}
}

func snapshotServerOrder(orderBy string) []string {
	switch orderBy {
	case "dataset":
		return serverOrderWithTieBreak("dataset")
	case "created":
		// createtxg is a string and is not zero-padded, so lexical
		// -createtxg mis-orders values such as "9" and "10". Creation
		// time lives under properties.creation.parsed as a number.
		return serverOrderWithTieBreak("-properties.creation.parsed")
	default:
		return serverOrderWithTieBreak("-snapshot_name")
	}
}

// queryDatasetNames lists dataset names (and encryption) with a compact
// query so query_datasets can compute children_count and totals without
// fetching every property for every row.
//
// This listing is intentionally unbounded. children_count and the
// total_datasets figure are computed from the complete name list, so a
// cap would silently under-count on large systems. The query is already
// compact (select name, encrypted; no nested children; no full property
// set), and the client's 10 MiB response read limit still applies.
func queryDatasetNames(ctx context.Context, client *truenas.Client, filters []interface{}) ([]string, map[string]bool, error) {
	raw, err := client.Call(ctx, "pool.dataset.query", filters, map[string]interface{}{
		"select": []interface{}{"name", "encrypted"},
		"extra": map[string]interface{}{
			"retrieve_children":   false,
			"properties":          []interface{}{"encryption"},
			"retrieve_user_props": false,
		},
	})
	if err != nil {
		return nil, nil, err
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, nil, fmt.Errorf("failed to parse dataset names: %w", err)
	}
	names := make([]string, 0, len(rows))
	encrypted := make(map[string]bool, len(rows))
	for _, row := range rows {
		name, _ := row["name"].(string)
		if name == "" {
			continue
		}
		names = append(names, name)
		if enc, ok := row["encrypted"].(bool); ok && enc {
			encrypted[name] = true
		}
	}
	return names, encrypted, nil
}

func handleQueryDatasets(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	// Always include a structured filter. With retrieve_children=false and
	// no filters, 25.10 and 27.0 middleware do not recurse below pool roots.
	filters := []interface{}{datasetTypeFilter}
	if pool, ok := args["pool"].(string); ok && pool != "" {
		// Equality on the pool field: a name prefix of "tank" would also
		// match tank2/... datasets.
		filters = append(filters, []interface{}{"pool", "=", pool})
	}

	// Compact name listing for children_count and totals, so the
	// full-property query can be limited without losing hierarchy.
	names, encryptedByName, err := queryDatasetNames(ctx, client, filters)
	if err != nil {
		return "", err
	}

	orderBy := "used"
	if order, ok := args["order_by"].(string); ok && order != "" {
		orderBy = order
	}
	limit, capped := queryLimit(args)
	offset, err := queryOffset(args)
	if err != nil {
		return "", err
	}
	encryptedOnly, _ := args["encrypted_only"].(bool)

	heavyFilters := filters
	if encryptedOnly {
		heavyFilters = append(append([]interface{}{}, filters...), []interface{}{"encrypted", "=", true})
	}

	options := map[string]interface{}{
		"extra": map[string]interface{}{
			"retrieve_children":   false,
			"properties":          datasetQueryProperties,
			"retrieve_user_props": false,
		},
		"limit":    limit,
		"order_by": datasetServerOrder(orderBy),
	}
	if offset > 0 {
		options["offset"] = offset
	}

	result, err := client.Call(ctx, "pool.dataset.query", heavyFilters, options)
	if err != nil {
		return "", err
	}

	var datasets []map[string]interface{}
	if err := json.Unmarshal(result, &datasets); err != nil {
		return "", fmt.Errorf("failed to parse datasets: %w", err)
	}

	simplified := make([]map[string]interface{}, 0, len(datasets))
	for _, ds := range datasets {
		summary := simplifyDataset(ds)
		if name, ok := summary["name"].(string); ok {
			summary["children_count"] = datasetChildrenCount(name, names)
		}
		simplified = append(simplified, summary)
	}

	// Filter by encryption after children_count so the count reflects the
	// full hierarchy, not only encrypted neighbours.
	if encryptedOnly {
		filtered := make([]map[string]interface{}, 0)
		for _, ds := range simplified {
			if encrypted, ok := ds["encrypted"].(bool); ok && encrypted {
				filtered = append(filtered, ds)
			}
		}
		simplified = filtered
	}

	sortDatasets(simplified, orderBy)

	total := len(names)
	if encryptedOnly {
		total = 0
		for _, name := range names {
			if encryptedByName[name] {
				total++
			}
		}
	}
	if len(simplified) > limit {
		simplified = simplified[:limit]
	}

	poolFilter, _ := args["pool"].(string)
	return fitQueryResponse(simplified, func(slice []map[string]interface{}, outputTrimmed bool) map[string]interface{} {
		returned := len(slice)
		truncated := outputTrimmed || offset+returned < total
		response := map[string]interface{}{
			"datasets":       slice,
			"dataset_count":  returned,
			"returned_count": returned,
			"total_datasets": total,
			"total_count":    total,
			"limit":          limit,
			"offset":         offset,
			"truncated":      truncated,
		}
		if poolFilter != "" {
			response["pool_filter"] = poolFilter
		}
		if truncated {
			nextOffset := offset + returned
			if nextOffset < total {
				response["next_offset"] = nextOffset
			}
			if outputTrimmed {
				suggestLimit := returned
				if suggestLimit < 1 {
					suggestLimit = 10
				}
				response["truncation_reason"] = "output_size_limit"
				response["hint"] = fmt.Sprintf("Output trimmed to stay under the response size limit (%d of %d datasets returned). Pass offset=%d with a smaller limit (e.g. %d) to fetch the next page, or filter by pool or encrypted_only to narrow results.", returned, total, nextOffset, suggestLimit)
				response["note"] = fmt.Sprintf("Showing %d of %d datasets (trimmed to fit output size limit)", returned, total)
			} else {
				response["truncation_reason"] = "limit"
				response["hint"] = fmt.Sprintf("Pass offset=%d with limit=%d to fetch the next page, or filter by pool or encrypted_only to narrow results.", nextOffset, limit)
				response["note"] = fmt.Sprintf("Showing %d of %d datasets (limited)", returned, total)
			}
		} else if returned < total {
			response["note"] = fmt.Sprintf("Showing %d of %d datasets (offset %d)", returned, total, offset)
		}
		if capped {
			response["note"] = joinNote(response["note"], "limit was capped to 1000")
		}
		return response
	})
}

// simplifyDataset extracts the most relevant fields from a raw dataset object
func simplifyDataset(ds map[string]interface{}) map[string]interface{} {
	summary := map[string]interface{}{
		"name": ds["name"],
		"type": ds["type"],
		"pool": ds["pool"],
	}

	// Helper to extract parsed value from property object
	getParsed := func(prop interface{}) interface{} {
		if propMap, ok := prop.(map[string]interface{}); ok {
			return propMap["parsed"]
		}
		return nil
	}

	// Helper to extract human-readable value from property object
	getValue := func(prop interface{}) interface{} {
		if propMap, ok := prop.(map[string]interface{}); ok {
			if val := propMap["value"]; val != nil {
				return val
			}
			return propMap["parsed"]
		}
		return nil
	}

	// Mountpoint (direct field, not nested)
	if mp, ok := ds["mountpoint"].(string); ok && mp != "" {
		summary["mountpoint"] = mp
	}

	// Capacity fields (CRITICAL for user queries)
	if used := getParsed(ds["used"]); used != nil {
		summary["used_bytes"] = used
		summary["used"] = getValue(ds["used"]) // Human readable like "1008.3 GiB"
	}
	if avail := getParsed(ds["available"]); avail != nil {
		summary["available_bytes"] = avail
		summary["available"] = getValue(ds["available"]) // Human readable like "5.87 TiB"
	}

	// Usage breakdown (useful for understanding where space goes)
	if snapUsed := getParsed(ds["usedbysnapshots"]); snapUsed != nil {
		if bytes, ok := snapUsed.(float64); ok && bytes > 0 {
			summary["used_by_snapshots"] = getValue(ds["usedbysnapshots"])
		}
	}
	if dsUsed := getParsed(ds["usedbydataset"]); dsUsed != nil {
		summary["used_by_dataset"] = getValue(ds["usedbydataset"])
	}
	if childUsed := getParsed(ds["usedbychildren"]); childUsed != nil {
		if bytes, ok := childUsed.(float64); ok && bytes > 0 {
			summary["used_by_children"] = getValue(ds["usedbychildren"])
		}
	}

	// Compression
	if comp := getParsed(ds["compression"]); comp != nil {
		summary["compression"] = comp
		if ratio := getParsed(ds["compressratio"]); ratio != nil {
			summary["compression_ratio"] = ratio
		}
	}

	// Deduplication (only if enabled)
	if dedup := getParsed(ds["deduplication"]); dedup != nil {
		if dedupStr, ok := dedup.(string); ok && dedupStr != "off" {
			summary["deduplication"] = dedup
		}
	}

	// Quotas (only if set)
	if quota := getParsed(ds["quota"]); quota != nil {
		summary["quota"] = getValue(ds["quota"])
	}
	if refquota := getParsed(ds["refquota"]); refquota != nil {
		summary["refquota"] = getValue(ds["refquota"])
	}

	// Encryption
	if encrypted, ok := ds["encrypted"].(bool); ok {
		summary["encrypted"] = encrypted
		if encrypted {
			if locked, ok := ds["locked"].(bool); ok {
				summary["locked"] = locked
			}
			if keyLoaded, ok := ds["key_loaded"].(bool); ok && keyLoaded {
				summary["key_loaded"] = keyLoaded
			}
		}
	}

	// Creation time (from ZFS creation property, if returned by TrueNAS)
	if created, ts := snapshotCreated(ds); ts > 0 {
		summary["created"] = created
		summary["created_timestamp"] = ts
	} else if raw, ok := getValue(ds["creation"]).(string); ok && raw != "" && raw != "-" {
		summary["created"] = raw
	}

	// Clone origin (only present on cloned datasets)
	if origin, ok := getParsed(ds["origin"]).(string); ok && origin != "" && origin != "-" {
		summary["origin"] = origin
	} else if origin, ok := getValue(ds["origin"]).(string); ok && origin != "" && origin != "-" {
		summary["origin"] = origin
	}

	// Children count (useful for understanding hierarchy)
	if children, ok := ds["children"].([]interface{}); ok {
		summary["children_count"] = len(children)
	}

	return summary
}

// sortDatasets sorts a slice of simplified datasets by the specified field.
// used and available are descending (largest first); name is ascending.
// Ties, including equal used or available values, break by name so the
// order is deterministic.
func sortDatasets(datasets []map[string]interface{}, orderBy string) {
	sort.SliceStable(datasets, func(i, j int) bool {
		switch orderBy {
		case "used":
			iUsed, iOk := datasets[i]["used_bytes"].(float64)
			jUsed, jOk := datasets[j]["used_bytes"].(float64)
			if iOk && jOk && iUsed != jUsed {
				return iUsed > jUsed
			}
			if iOk != jOk {
				return iOk
			}
		case "available":
			iAvail, iOk := datasets[i]["available_bytes"].(float64)
			jAvail, jOk := datasets[j]["available_bytes"].(float64)
			if iOk && jOk && iAvail != jAvail {
				return iAvail > jAvail
			}
			if iOk != jOk {
				return iOk
			}
		case "name":
			// Fall through to the name comparison.
		}
		iName, _ := datasets[i]["name"].(string)
		jName, _ := datasets[j]["name"].(string)
		return iName < jName
	})
}

func handleQuerySnapshots(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	// Build query filters - initialize as empty array, not nil (API expects [] not null)
	filters := []interface{}{}
	if dataset, ok := args["dataset"].(string); ok && dataset != "" {
		filters = append(filters, []interface{}{"dataset", "=", dataset})
	}
	if pool, ok := args["pool"].(string); ok && pool != "" {
		filters = append(filters, []interface{}{"pool", "=", pool})
	}

	// Request creation time and sizes explicitly: TrueNAS 27.0 only returns
	// the properties named in extra.properties. Holds are only returned
	// with extra.holds, which costs one extra ZFS lookup per snapshot, so
	// they are requested only for holds_only or include_holds.
	holdsOnly, _ := args["holds_only"].(bool)
	includeHolds, _ := args["include_holds"].(bool)
	wantHolds := holdsOnly || includeHolds
	extra := map[string]interface{}{"properties": snapshotProperties}
	if wantHolds {
		extra["holds"] = true
	}
	// On 25.10, extra.retention requires a limit or an id filter; every
	// query below sends a limit.
	wantRetention, _ := args["include_retention"].(bool)
	if wantRetention {
		extra["retention"] = true
	}
	options := map[string]interface{}{"extra": extra}

	orderBy := "name"
	if order, ok := args["order_by"].(string); ok && order != "" {
		orderBy = order
	}
	limit, capped := queryLimit(args)
	offset, err := queryOffset(args)
	if err != nil {
		return "", err
	}

	var (
		simplified     []map[string]interface{}
		totalSnapshots int
		totalKnown     = true
		budgetHit      bool
		scanned        int
		baseNote       string
	)

	if holdsOnly {
		var err error
		simplified, totalSnapshots, totalKnown, budgetHit, scanned, err = queryHeldSnapshots(ctx, client, filters, extra, orderBy, limit, offset)
		if err != nil {
			return "", err
		}
		if budgetHit {
			baseNote = fmt.Sprintf("Stopped after scanning %d snapshots; more snapshots with holds may exist. Narrow the query with a pool or dataset filter", scanned)
		} else if !totalKnown && len(simplified) == limit {
			baseNote = fmt.Sprintf("Showing %d snapshots with holds (limited)", len(simplified))
		}
	} else {
		options["limit"] = limit
		options["order_by"] = snapshotServerOrder(orderBy)
		if offset > 0 {
			options["offset"] = offset
		}

		result, err := client.Call(ctx, "pool.snapshot.query", filters, options)
		if err != nil {
			return "", err
		}

		var snapshots []map[string]interface{}
		if err := json.Unmarshal(result, &snapshots); err != nil {
			return "", fmt.Errorf("failed to parse snapshots: %w", err)
		}

		simplified = make([]map[string]interface{}, 0, len(snapshots))
		for _, snap := range snapshots {
			simplified = append(simplified, simplifySnapshot(snap))
		}

		sortSnapshots(simplified, orderBy)

		totalSnapshots = len(simplified)
		if offset > 0 || len(snapshots) >= limit {
			if n, ok := queryCount(ctx, client, "pool.snapshot.query", filters); ok {
				totalSnapshots = n
			} else {
				totalKnown = false
				baseNote = "Snapshot total is unknown; the count query failed"
			}
		}
		if len(simplified) > limit {
			simplified = simplified[:limit]
		}
	}

	datasetFilter, _ := args["dataset"].(string)
	poolFilter, _ := args["pool"].(string)

	return fitQueryResponse(simplified, func(slice []map[string]interface{}, outputTrimmed bool) map[string]interface{} {
		returned := len(slice)
		truncated := outputTrimmed || budgetHit || (totalKnown && offset+returned < totalSnapshots) || (!totalKnown && returned == limit)
		response := map[string]interface{}{
			"snapshots":          slice,
			"snapshot_count":     returned,
			"returned_count":     returned,
			"holds_included":     wantHolds,
			"retention_included": wantRetention,
			"limit":              limit,
			"offset":             offset,
			"truncated":          truncated,
		}
		note := baseNote
		if totalKnown {
			response["total_snapshots"] = totalSnapshots
			response["total_count"] = totalSnapshots
		} else if note == "" {
			note = "Snapshot total is unknown; the count query failed"
		}
		if datasetFilter != "" {
			response["dataset_filter"] = datasetFilter
		}
		if poolFilter != "" {
			response["pool_filter"] = poolFilter
		}
		if holdsOnly {
			response["holds_filter"] = "only snapshots with holds"
		}
		if truncated {
			nextOffset := offset + returned
			if outputTrimmed {
				suggestLimit := returned
				if suggestLimit < 1 {
					suggestLimit = 10
				}
				response["truncation_reason"] = "output_size_limit"
				response["next_offset"] = nextOffset
				if totalKnown {
					response["hint"] = fmt.Sprintf("Output trimmed to stay under the response size limit (%d of %d snapshots returned). Pass offset=%d with a smaller limit (e.g. %d) to fetch the next page, or filter by dataset or pool to narrow results.", returned, totalSnapshots, nextOffset, suggestLimit)
					note = joinNote(note, fmt.Sprintf("Showing %d of %d snapshots (trimmed to fit output size limit)", returned, totalSnapshots))
				} else {
					response["hint"] = fmt.Sprintf("Output trimmed to stay under the response size limit (%d snapshots returned). Pass offset=%d with a smaller limit (e.g. %d) to fetch the next page, or filter by dataset or pool to narrow results.", returned, nextOffset, suggestLimit)
					note = joinNote(note, fmt.Sprintf("Showing %d snapshots (trimmed to fit output size limit)", returned))
				}
			} else if budgetHit {
				response["truncation_reason"] = "scan_budget"
				response["hint"] = fmt.Sprintf("Stopped after scanning %d snapshots for holds; narrow the query with a dataset or pool filter.", scanned)
			} else {
				response["truncation_reason"] = "limit"
				response["next_offset"] = nextOffset
				response["hint"] = fmt.Sprintf("Pass offset=%d with limit=%d to fetch the next page, or filter by dataset or pool to narrow results.", nextOffset, limit)
				if totalKnown && returned < totalSnapshots {
					note = joinNote(note, fmt.Sprintf("Showing %d of %d snapshots (limited)", returned, totalSnapshots))
				}
			}
		} else if totalKnown && returned < totalSnapshots {
			note = joinNote(note, fmt.Sprintf("Showing %d of %d snapshots (offset %d)", returned, totalSnapshots, offset))
		}
		if capped {
			note = joinNote(note, "limit was capped to 1000")
		}
		if note != "" {
			response["note"] = note
		}
		return response
	})
}

// queryHeldSnapshots pages through pool.snapshot.query with a server-side
// limit and order, keeping snapshots that have holds, up to
// snapshotHoldsScanBudget rows.
func queryHeldSnapshots(ctx context.Context, client *truenas.Client, filters []interface{}, extra map[string]interface{}, orderBy string, limit, startOffset int) (rows []map[string]interface{}, total int, known, budgetHit bool, scanned int, err error) {
	held := make([]map[string]interface{}, 0)
	scanOffset := 0
	exhausted := false
	need := startOffset + limit
	for scanned < snapshotHoldsScanBudget {
		remaining := snapshotHoldsScanBudget - scanned
		pageSize := limit
		if pageSize < defaultQueryLimit {
			pageSize = defaultQueryLimit
		}
		if pageSize > remaining {
			pageSize = remaining
		}
		options := map[string]interface{}{
			"extra":    extra,
			"limit":    pageSize,
			"order_by": snapshotServerOrder(orderBy),
		}
		if scanOffset > 0 {
			options["offset"] = scanOffset
		}
		result, callErr := client.Call(ctx, "pool.snapshot.query", filters, options)
		if callErr != nil {
			return nil, 0, false, false, scanned, callErr
		}
		var page []map[string]interface{}
		if err := json.Unmarshal(result, &page); err != nil {
			return nil, 0, false, false, scanned, fmt.Errorf("failed to parse snapshots: %w", err)
		}
		if len(page) == 0 {
			exhausted = true
			break
		}
		scanned += len(page)
		scanOffset += len(page)
		for _, snap := range page {
			summary := simplifySnapshot(snap)
			if holdsCount, ok := summary["holds_count"].(int); ok && holdsCount > 0 {
				held = append(held, summary)
			}
		}
		if len(page) < pageSize {
			exhausted = true
			break
		}
		if len(held) >= need {
			break
		}
	}
	budgetHit = !exhausted && scanned >= snapshotHoldsScanBudget
	sortSnapshots(held, orderBy)
	total = len(held)
	known = exhausted
	if startOffset >= len(held) {
		held = []map[string]interface{}{}
	} else {
		held = held[startOffset:]
		if len(held) > limit {
			held = held[:limit]
		}
	}
	return held, total, known, budgetHit, scanned, nil
}

// simplifySnapshot extracts the most relevant fields from a raw snapshot object
func simplifySnapshot(snap map[string]interface{}) map[string]interface{} {
	summary := map[string]interface{}{
		"snapshot_name": snap["snapshot_name"],
		"dataset":       snap["dataset"],
		"pool":          snap["pool"],
	}

	// Creation time: the ZFS "creation" property when present, else a
	// date parsed from the snapshot name.
	props, _ := snap["properties"].(map[string]interface{})
	if created, ts := snapshotCreated(props); ts > 0 {
		summary["created"] = created
		summary["created_timestamp"] = ts
		summary["created_source"] = "zfs_property"
	} else if snapName, ok := snap["snapshot_name"].(string); ok {
		if parsedDate := parseSnapshotDate(snapName); parsedDate != "" {
			summary["created_date"] = parsedDate
			summary["created_source"] = "snapshot_name"
		}
	}

	// Space: "used" is space unique to the snapshot, "referenced" the
	// data it refers to.
	for _, prop := range []string{"used", "referenced"} {
		if n, ok := snapshotPropertyBytes(props, prop); ok {
			summary[prop+"_bytes"] = n
			summary[prop] = formatBytes(n)
		}
	}

	// Add createtxg for reference
	if txg, ok := snap["createtxg"].(string); ok {
		summary["createtxg"] = txg
	}

	// Count holds and extract names
	if holds, ok := snap["holds"].(map[string]interface{}); ok {
		if len(holds) > 0 {
			summary["holds_count"] = len(holds)
			holdNames := make([]string, 0, len(holds))
			for name := range holds {
				holdNames = append(holdNames, name)
			}
			summary["holds"] = holdNames
		}
	}

	if r, ok := snap["retention"]; ok {
		summary["retention"] = simplifySnapshotRetention(r)
	}

	// Include full snapshot ID for reference
	if id, ok := snap["id"].(string); ok {
		summary["full_name"] = id
	}

	return summary
}

// simplifySnapshotRetention converts the middleware's retention annotation
// ({datetime, source, periodic_snapshot_task_id}, or null when nothing
// schedules removal). The removal date is ISO-8601 UTC when it parses.
func simplifySnapshotRetention(v interface{}) interface{} {
	m, ok := v.(map[string]interface{})
	if !ok {
		return nil
	}
	out := map[string]interface{}{}
	if date, ts := mwtime.Normalize(m["datetime"]); date != "" {
		out["removal_date"] = date
		if ts > 0 {
			out["removal_timestamp"] = ts
		}
	}
	if src, ok := m["source"].(string); ok {
		out["source"] = src
	}
	if id, ok := intID(m["periodic_snapshot_task_id"]); ok {
		out["periodic_snapshot_task_id"] = id
	}
	return out
}

// parseSnapshotDate attempts to extract date information from snapshot names
func parseSnapshotDate(name string) string {
	// Common patterns used by automatic snapshot tasks
	patterns := []struct {
		layout string
		prefix string
	}{
		{"2006-01-02_15-04", "auto-"},    // auto-YYYY-MM-DD_HH-MM
		{"2006-01-02", "auto-"},          // auto-YYYY-MM-DD
		{"2006-01-02_15-04", ""},         // YYYY-MM-DD_HH-MM
		{"2006-01-02", ""},               // YYYY-MM-DD
		{"20060102-1504", "auto-"},       // auto-YYYYMMDD-HHMM
		{"20060102", "auto-"},            // auto-YYYYMMDD
		{"2006-01-02_15-04-05", "auto-"}, // auto-YYYY-MM-DD_HH-MM-SS
		{"2006-01-02_1504", ""},          // YYYY-MM-DD_HHMM
	}

	for _, p := range patterns {
		// Try to extract date substring
		dateStr := name
		if p.prefix != "" && strings.HasPrefix(name, p.prefix) {
			dateStr = strings.TrimPrefix(name, p.prefix)
		}

		// Try parsing with this layout
		if t, err := time.Parse(p.layout, dateStr); err == nil {
			return t.Format("2006-01-02 15:04")
		}

		// Also try just the first part before any underscore
		if idx := strings.Index(dateStr, "_"); idx > 0 {
			if t, err := time.Parse("2006-01-02", dateStr[:idx]); err == nil {
				return t.Format("2006-01-02")
			}
		}
	}

	return "" // No date found
}

// sortSnapshots sorts a slice of simplified snapshots by the specified
// field. Ties are broken by the full snapshot name (dataset@snapshot),
// ascending, the same tie-breaker snapshotServerOrder sends, so the order is
// deterministic.
func sortSnapshots(snapshots []map[string]interface{}, orderBy string) {
	fullName := func(snap map[string]interface{}) string {
		ds, _ := snap["dataset"].(string)
		name, _ := snap["snapshot_name"].(string)
		return ds + "@" + name
	}
	sort.SliceStable(snapshots, func(i, j int) bool {
		si, sj := snapshots[i], snapshots[j]
		switch orderBy {
		case "dataset":
			// Dataset path ascending.
			iDataset, _ := si["dataset"].(string)
			jDataset, _ := sj["dataset"].(string)
			if iDataset != jDataset {
				return iDataset < jDataset
			}
		case "created":
			// Newest first: creation property timestamp, then the date
			// parsed from the name. Snapshots with a timestamp sort
			// before those without.
			iTS, iTSOk := si["created_timestamp"].(int64)
			jTS, jTSOk := sj["created_timestamp"].(int64)
			if iTSOk && jTSOk && iTS != jTS {
				return iTS > jTS
			}
			if iTSOk != jTSOk {
				return iTSOk
			}
			iCreated, _ := si["created_date"].(string)
			jCreated, _ := sj["created_date"].(string)
			if iCreated != jCreated {
				return iCreated > jCreated
			}
		default:
			// Snapshot name descending (newest automatic snapshots first).
			iName, _ := si["snapshot_name"].(string)
			jName, _ := sj["snapshot_name"].(string)
			if iName != jName {
				return iName > jName
			}
		}
		return fullName(si) < fullName(sj)
	})
}
