package tools

// Storage pool creation tool (create_pool).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/tasks"
	"github.com/truenas/truenas-mcp/truenas"
)

// Middleware method names used as writePlan.Method must be declared in
// this file (same-file contract for TestMiddlewareMethodContract).
const poolCreateMethod = "pool.create"

var (
	// poolCreateJobWait bounds how long create_pool waits for its pool.create job.
	poolCreateJobWait = 150 * time.Second
	// poolCreateJobPoll is how often create_pool polls core.get_jobs.
	poolCreateJobPoll = time.Second
)

// poolCreateTaskTTL is how long a pool.create job that outlived
// poolCreateJobWait is tracked as a task.
const poolCreateTaskTTL = 1 * time.Hour

const maxPoolNameLen = 50

var (
	poolNamePattern  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.:-]*$`)
	poolNameSolaris  = regexp.MustCompile(`^c[0-9]`)
	poolNameReserved = []string{"mirror", "raidz", "draid", "spare", "log"}
)

var createPoolVdevMinDisks = map[string]int{
	"STRIPE": 1,
	"MIRROR": 2,
	"RAIDZ1": 3,
	"RAIDZ2": 4,
	"RAIDZ3": 5,
}

func (r *Registry) registerPoolCreateTool() {
	r.tools["create_pool"] = Tool{
		Definition: mcp.Tool{
			Name:        "create_pool",
			Description: "Create a new ZFS storage pool with pool.create, wiping and reformatting every selected disk. Takes a pool name and topology.data as a list of data vdevs ({type: STRIPE|MIRROR|RAIDZ1|RAIDZ2|RAIDZ3, disks: [disk names]}). All data vdevs must have the same type; minimum disk counts are STRIPE >= 1, MIRROR >= 2, RAIDZ1 >= 3, RAIDZ2 >= 4 and RAIDZ3 >= 5. Cache, log, spare and special vdevs are not accepted. Validates before any write that the pool name is valid and unused, every disk exists on the system, no disk is listed twice, and no disk belongs to the boot pool or any imported pool (always refused, no override) or has a duplicate serial. Disks carrying labels from an exported (not-imported) pool are refused by default with a message naming that pool; set allow_wipe_exported_pool_disks=true to allow wiping and reusing them. The preview shows the pool name, each vdev's layout, every disk's name, size and serial/identifier, an approximate usable capacity estimate, and explicit erasure warnings. Waits for the pool.create job to complete, then queries the pool and returns its status, health and topology summary. Use dry_run to preview.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"name": map[string]interface{}{
						"type":        "string",
						"description": "Required: Name for the new ZFS pool (e.g. 'tank'). Must start with a letter, use only letters, digits, '_', '.', ':' or '-', be at most 50 characters, and not be a reserved ZFS keyword or an existing pool name.",
						"minLength":   1,
						"maxLength":   maxPoolNameLen,
					},
					"topology": map[string]interface{}{
						"type":                 "object",
						"description":          "Required: Pool topology. Only data vdevs are supported by this tool (cache, log, spare and special vdevs are not accepted).",
						"additionalProperties": false,
						"properties": map[string]interface{}{
							"data": map[string]interface{}{
								"type":        "array",
								"description": "Required: Non-empty list of data vdevs. All data vdevs must have the same type.",
								"items": map[string]interface{}{
									"type":                 "object",
									"additionalProperties": false,
									"properties": map[string]interface{}{
										"type": map[string]interface{}{
											"type":        "string",
											"description": "Required: Data vdev type. Minimum disks: STRIPE >= 1, MIRROR >= 2, RAIDZ1 >= 3, RAIDZ2 >= 4, RAIDZ3 >= 5.",
											"enum":        []string{"STRIPE", "MIRROR", "RAIDZ1", "RAIDZ2", "RAIDZ3"},
										},
										"disks": map[string]interface{}{
											"type":        "array",
											"description": "Required: Disk names for this vdev as query_disks lists them (e.g. ['sda', 'sdb', 'sdc', 'sdd']). All data on these disks will be permanently erased.",
											"items": map[string]interface{}{
												"type":      "string",
												"minLength": 1,
											},
										},
									},
									"required": []string{"type", "disks"},
								},
							},
						},
						"required": []string{"data"},
					},
					"allow_wipe_exported_pool_disks": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Allow wiping and reusing disks that belong to an exported (not-imported) pool (default: false). When false, disks carrying labels from an exported pool are refused with the exported pool's name. Disks in the boot pool or any imported pool are always refused, even when this is true.",
						"default":     false,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: Preview the pool layout, disks and erasure warnings without creating the pool (default: false).",
						"default":     false,
					},
				},
				"required": []string{"name", "topology"},
			},
		},
		Handler: r.handleCreatePool,
		Plan:    planCreatePool,
		Execute: r.executeCreatePool,
	}
}

type createPoolVdevSpec struct {
	Type  string
	Disks []string
}

type createPoolDisk struct {
	Name        string
	Serial      string
	Model       string
	Identifier  string
	Size        int64
	Unused      bool
	Used        bool
	Pool        string
	Exported    string
	Boot        bool
	DupSerial   []string
	InDiskQuery bool
}

func (d createPoolDisk) view() map[string]interface{} {
	v := map[string]interface{}{
		"name":       d.Name,
		"serial":     nilIfEmpty(d.Serial),
		"identifier": nilIfEmpty(d.Identifier),
		"model":      nilIfEmpty(d.Model),
		"unused":     d.Unused,
		"boot_disk":  d.Boot,
	}
	if d.Size > 0 {
		v["size_bytes"] = d.Size
		v["size"] = formatBytes(d.Size)
	} else {
		v["size_bytes"] = nil
	}
	if d.Pool != "" {
		v["pool"] = d.Pool
	}
	if d.Exported != "" {
		v["exported_pool"] = d.Exported
	}
	if len(d.DupSerial) > 0 {
		v["duplicate_serial"] = d.DupSerial
	}
	return v
}

func (d createPoolDisk) bind() map[string]interface{} {
	return map[string]interface{}{
		"name": d.Name, "serial": d.Serial, "identifier": d.Identifier, "size": d.Size,
		"unused": d.Unused, "used": d.Used, "pool": d.Pool, "exported_pool": d.Exported,
		"boot": d.Boot, "duplicate_serial": d.DupSerial, "known": d.InDiskQuery,
	}
}

func (d createPoolDisk) fact() string {
	parts := []string{d.Name}
	if d.Size > 0 {
		parts = append(parts, formatBytes(d.Size))
	}
	switch {
	case d.Serial != "":
		parts = append(parts, "serial "+d.Serial)
	case d.Identifier != "":
		parts = append(parts, "id "+d.Identifier)
	}
	if d.Exported != "" {
		parts = append(parts, "exported pool "+d.Exported)
	}
	return strings.Join(parts, ", ")
}

func validatePoolName(name string) error {
	if name == "" || strings.TrimSpace(name) != name {
		return fmt.Errorf("pool name is required and must not contain leading or trailing whitespace")
	}
	if len(name) > maxPoolNameLen {
		return fmt.Errorf("pool name must be at most %d characters long", maxPoolNameLen)
	}
	if !poolNamePattern.MatchString(name) {
		return fmt.Errorf("pool name '%s' is invalid: must start with a letter and contain only letters, digits, '_', '.', ':' or '-' (no spaces or '/')", name)
	}
	if poolNameSolaris.MatchString(name) {
		return fmt.Errorf("pool name '%s' is invalid: ZFS rejects pool names starting with 'c' followed by a digit", name)
	}
	lower := strings.ToLower(name)
	for _, kw := range poolNameReserved {
		if strings.HasPrefix(lower, kw) {
			if len(lower) == len(kw) {
				return fmt.Errorf("pool name '%s' is reserved by ZFS", name)
			}
			next := lower[len(kw)]
			if (next >= '0' && next <= '9') || next == '-' || next == '.' || next == ':' {
				return fmt.Errorf("pool name '%s' is reserved by ZFS", name)
			}
		}
	}
	for _, b := range bootPoolNames {
		if name == b {
			return fmt.Errorf("'%s' is reserved for the boot pool; choose a different pool name", name)
		}
	}
	return nil
}

func parseCreatePoolTopology(args map[string]interface{}) ([]createPoolVdevSpec, error) {
	topo, ok := args["topology"].(map[string]interface{})
	if !ok || topo == nil {
		return nil, fmt.Errorf("topology is required")
	}
	rawData, ok := topo["data"].([]interface{})
	if !ok || len(rawData) == 0 {
		return nil, fmt.Errorf("topology.data must contain at least one data vdev")
	}
	specs := make([]createPoolVdevSpec, 0, len(rawData))
	seenDisks := map[string]bool{}
	var firstType string
	for i, item := range rawData {
		m, ok := item.(map[string]interface{})
		if !ok || m == nil {
			return nil, fmt.Errorf("topology.data[%d] must be an object", i)
		}
		vType, _ := m["type"].(string)
		minDisks, ok := createPoolVdevMinDisks[vType]
		if !ok {
			return nil, fmt.Errorf("topology.data[%d] has unsupported vdev type %q (supported: STRIPE, MIRROR, RAIDZ1, RAIDZ2, RAIDZ3)", i, vType)
		}
		if firstType == "" {
			firstType = vType
		} else if vType != firstType {
			return nil, fmt.Errorf("all data vdevs must have the same type (got %s and %s)", firstType, vType)
		}
		var disks []string
		switch rawDisks := m["disks"].(type) {
		case []interface{}:
			for _, d := range rawDisks {
				s, _ := d.(string)
				disks = append(disks, s)
			}
		case []string:
			disks = append(disks, rawDisks...)
		default:
			return nil, fmt.Errorf("topology.data[%d].disks must be a list of disk names", i)
		}
		if len(disks) < minDisks {
			return nil, fmt.Errorf("data vdev %d (%s) has %d disk(s), but %s requires at least %d disk(s)", i, vType, len(disks), vType, minDisks)
		}
		for j, d := range disks {
			if strings.TrimSpace(d) == "" || strings.TrimSpace(d) != d || strings.ContainsAny(d, " \t\r\n") {
				return nil, fmt.Errorf("topology.data[%d].disks[%d] is not a valid disk name", i, j)
			}
			if seenDisks[d] {
				return nil, fmt.Errorf("disk '%s' is listed more than once in topology.data", d)
			}
			seenDisks[d] = true
		}
		specs = append(specs, createPoolVdevSpec{Type: vType, Disks: disks})
	}
	return specs, nil
}

func createPoolVdevParity(vdevType string, width int) int {
	switch vdevType {
	case "STRIPE":
		return 0
	case "MIRROR":
		return width - 1
	case "RAIDZ1":
		return 1
	case "RAIDZ2":
		return 2
	case "RAIDZ3":
		return 3
	}
	return 0
}

func createPoolVdevUsable(vdevType string, sizes []int64) (raw, usable int64, known, mismatched bool) {
	if len(sizes) == 0 {
		return 0, 0, false, false
	}
	minSize := sizes[0]
	maxSize := sizes[0]
	for _, s := range sizes {
		if s <= 0 {
			return 0, 0, false, false
		}
		raw += s
		if s < minSize {
			minSize = s
		}
		if s > maxSize {
			maxSize = s
		}
	}
	mismatched = minSize != maxSize
	switch vdevType {
	case "STRIPE":
		usable = raw
	case "MIRROR":
		usable = minSize
	case "RAIDZ1":
		usable = minSize * int64(len(sizes)-1)
	case "RAIDZ2":
		usable = minSize * int64(len(sizes)-2)
	case "RAIDZ3":
		usable = minSize * int64(len(sizes)-3)
	}
	return raw, usable, true, mismatched
}

func planCreatePool(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	poolName, _ := args["name"].(string)
	if err := validatePoolName(poolName); err != nil {
		return nil, err
	}
	vdevSpecs, err := parseCreatePoolTopology(args)
	if err != nil {
		return nil, err
	}
	allowWipeExported, _ := args["allow_wipe_exported_pool_disks"].(bool)

	bootName, bootDisks, err := bootPoolDisks(ctx, client)
	if err != nil {
		return nil, err
	}
	if poolName == bootName {
		return nil, fmt.Errorf("'%s' is the boot pool; choose a different pool name", poolName)
	}

	rawPools, err := client.Call(ctx, "pool.query", []interface{}{}, map[string]interface{}{
		"select": []interface{}{"id", "name", "status", "healthy", "topology"},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to query existing pools: %w", err)
	}
	var poolRows []map[string]interface{}
	if err := json.Unmarshal(rawPools, &poolRows); err != nil {
		return nil, fmt.Errorf("unexpected pool.query result")
	}
	existingPools := map[string]bool{}
	existingPoolNames := make([]string, 0, len(poolRows))
	importedPoolDisks := map[string]string{}
	for _, row := range poolRows {
		pName, _ := row["name"].(string)
		if pName == "" {
			continue
		}
		existingPools[pName] = true
		existingPoolNames = append(existingPoolNames, pName)
		if topo, ok := row["topology"].(map[string]interface{}); ok && topo != nil {
			for _, l := range topologyLeaves(pName, topo) {
				if d, _ := l.leaf["disk"].(string); d != "" {
					importedPoolDisks[d] = pName
				}
			}
		}
	}
	sort.Strings(existingPoolNames)

	diskRows, err := queryDiskRows(ctx, client)
	if err != nil {
		return nil, err
	}
	usedDetails, unusedDetails, err := diskDetailRows(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("could not check disk availability (disk.details failed: %w); nothing was changed", err)
	}

	var (
		allDisks          []createPoolDisk
		allDiskNames      []string
		diskBind          []interface{}
		diskViews         []interface{}
		reasons           []string
		exportedPoolDisks = map[string][]string{}
	)

	if existingPools[poolName] {
		reasons = append(reasons, fmt.Sprintf("pool '%s' already exists (query_pools lists existing pools)", poolName))
	}

	payloadData := make([]interface{}, 0, len(vdevSpecs))
	vdevViews := make([]interface{}, 0, len(vdevSpecs))
	vdevLayoutLines := make([]string, 0, len(vdevSpecs))

	var (
		totalRaw        int64
		totalUsable     int64
		allSizesKnown   = true
		mismatchedVdevs []string
		widthSet        = map[int]bool{}
		vdevWidths      []int
	)

	for i, spec := range vdevSpecs {
		widthSet[len(spec.Disks)] = true
		vdevWidths = append(vdevWidths, len(spec.Disks))
		vdevDiskViews := make([]interface{}, 0, len(spec.Disks))
		vdevSizes := make([]int64, 0, len(spec.Disks))

		for _, name := range spec.Disks {
			d := createPoolDisk{Name: name, Boot: bootDisks[name]}
			var detail map[string]interface{}
			if row, ok := unusedDetails[name]; ok {
				d.Unused, detail = true, row
			}
			if row, ok := usedDetails[name]; ok {
				d.Used, detail = true, row
			}
			q, inQuery := diskRows[name]
			d.InDiskQuery = inQuery
			d.Serial, _ = firstString("serial", q, detail)
			d.Model, _ = firstString("model", q, detail)
			d.Identifier, _ = firstString("identifier", q, detail)
			if n, ok := firstNumber("size", q, detail); ok {
				d.Size = int64(n)
			}
			if p := importedPoolDisks[name]; p != "" {
				d.Pool = p
			} else if p, ok := firstString("pool", q); ok {
				d.Pool = p
			} else if p, ok := firstString("imported_zpool", detail); ok {
				d.Pool = p
			}
			d.Exported, _ = firstString("exported_zpool", detail)
			d.DupSerial = stringList(detail["duplicate_serial"])

			switch {
			case d.Boot:
				reasons = append(reasons, fmt.Sprintf("disk '%s' is in the boot pool '%s' and cannot be used to create a data pool", name, bootName))
			case d.Pool != "":
				reasons = append(reasons, fmt.Sprintf("disk '%s' is already in imported pool '%s' and cannot be used", name, d.Pool))
			case !d.InDiskQuery && !d.Unused && !d.Used:
				reasons = append(reasons, fmt.Sprintf("disk '%s' was not found on the system (query_disks lists available disks)", name))
			case d.Exported != "":
				if !allowWipeExported {
					reasons = append(reasons, fmt.Sprintf("disk '%s' belongs to exported pool '%s', which could still be imported; set allow_wipe_exported_pool_disks=true if you intend to wipe and reuse it", name, d.Exported))
				} else {
					exportedPoolDisks[d.Exported] = append(exportedPoolDisks[d.Exported], name)
				}
			case d.Used:
				reasons = append(reasons, fmt.Sprintf("disk '%s' is reported in use by TrueNAS (disk.details) and cannot be used", name))
			case !d.Unused:
				reasons = append(reasons, fmt.Sprintf("disk '%s' is not reported as an unused disk by TrueNAS (query_disks with unused_only lists available disks)", name))
			}
			if len(d.DupSerial) > 0 {
				reasons = append(reasons, fmt.Sprintf("disk '%s' shares its serial with %s; TrueNAS refuses duplicate serials by default", name, strings.Join(d.DupSerial, ", ")))
			}

			allDisks = append(allDisks, d)
			allDiskNames = append(allDiskNames, name)
			diskBind = append(diskBind, d.bind())
			dv := d.view()
			diskViews = append(diskViews, dv)
			vdevDiskViews = append(vdevDiskViews, dv)
			vdevSizes = append(vdevSizes, d.Size)
		}

		layoutLine := fmt.Sprintf("%s (%d disk(s)): %s", spec.Type, len(spec.Disks), strings.Join(spec.Disks, ", "))
		vdevLayoutLines = append(vdevLayoutLines, layoutLine)
		vdevView := map[string]interface{}{
			"type":                   spec.Type,
			"width":                  len(spec.Disks),
			"layout":                 layoutLine,
			"tolerates_failed_disks": createPoolVdevParity(spec.Type, len(spec.Disks)),
			"disks":                  vdevDiskViews,
		}
		raw, usable, known, mismatched := createPoolVdevUsable(spec.Type, vdevSizes)
		if known {
			totalRaw += raw
			totalUsable += usable
			vdevView["raw_capacity_bytes"] = raw
			vdevView["raw_capacity"] = formatBytes(raw)
			vdevView["estimated_usable_bytes"] = usable
			vdevView["estimated_usable"] = formatBytes(usable)
			if mismatched && spec.Type != "STRIPE" {
				mismatchedVdevs = append(mismatchedVdevs, fmt.Sprintf("data vdev %d (%s)", i, spec.Type))
			}
		} else {
			allSizesKnown = false
		}
		vdevViews = append(vdevViews, vdevView)

		diskSlice := make([]interface{}, len(spec.Disks))
		for j, d := range spec.Disks {
			diskSlice[j] = d
		}
		payloadData = append(payloadData, map[string]interface{}{
			"type":  spec.Type,
			"disks": diskSlice,
		})
	}

	exportedPoolNames := make([]string, 0, len(exportedPoolDisks))
	for p := range exportedPoolDisks {
		exportedPoolNames = append(exportedPoolNames, p)
	}
	sort.Strings(exportedPoolNames)

	payload := map[string]interface{}{
		"name": poolName,
		"topology": map[string]interface{}{
			"data": payloadData,
		},
	}

	layoutSummary := strings.Join(vdevLayoutLines, "; ")
	headline := fmt.Sprintf("Create pool %s (%s); all data on %d disk(s) will be erased", poolName, layoutSummary, len(allDisks))
	if len(exportedPoolNames) > 0 {
		headline = fmt.Sprintf("Create pool %s (%s), wiping exported pool(s) %s; all data on %d disk(s) will be erased",
			poolName, layoutSummary, strings.Join(exportedPoolNames, ", "), len(allDisks))
	}

	facts := []string{
		confirmFact("pool", poolName),
	}
	for i, line := range vdevLayoutLines {
		facts = append(facts, confirmFact(fmt.Sprintf("data vdev %d", i), line))
	}
	for _, d := range allDisks {
		facts = append(facts, confirmFact("disk "+d.Name, d.fact()))
	}
	if allSizesKnown && totalRaw > 0 {
		facts = append(facts, confirmFact("estimated usable capacity", fmt.Sprintf("~%s usable (%s raw, before ZFS overhead)", formatBytes(totalUsable), formatBytes(totalRaw))))
	}
	if len(exportedPoolNames) > 0 {
		facts = append(facts, confirmFact("exported pools destroyed", strings.Join(exportedPoolNames, ", ")))
	}
	facts = append(facts, confirmFact("data erasure", "ALL DATA on the selected disks will be permanently erased"))

	current := map[string]interface{}{
		"existing_pools": existingPoolNames,
		"boot_pool":      bootName,
		"disks":          diskViews,
	}
	bind := map[string]interface{}{
		"pool_name":                      poolName,
		"boot_pool":                      bootName,
		"existing_pool_exists":           existingPools[poolName],
		"allow_wipe_exported_pool_disks": allowWipeExported,
		"disks":                          diskBind,
	}

	plan := &writePlan{
		Tool:           "create_pool",
		Method:         poolCreateMethod,
		CallParams:     []interface{}{payload},
		JobMethod:      poolCreateMethod,
		TargetName:     poolName,
		CurrentState:   current,
		Bind:           bind,
		ConfirmSummary: newConfirmSummary(headline, facts...),
	}

	if len(reasons) > 0 {
		return diskPlanBlocked(plan, reasons), nil
	}

	warnings := []string{
		fmt.Sprintf("DESTRUCTIVE: All existing data and partitions on disk(s) %s will be permanently erased and reformatted for ZFS.", strings.Join(allDiskNames, ", ")),
	}
	for _, ep := range exportedPoolNames {
		warnings = append(warnings, fmt.Sprintf("EXPORTED POOL DATA DESTROYED: Disk(s) %s still belong to exported pool '%s'; creating pool '%s' will permanently destroy '%s' and all data on it.",
			strings.Join(exportedPoolDisks[ep], ", "), ep, poolName, ep))
	}
	if vdevSpecs[0].Type == "STRIPE" {
		warnings = append(warnings, "No redundancy: STRIPE tolerates 0 failed disks; failure of any disk will lose the entire pool.")
	}
	for _, mv := range mismatchedVdevs {
		warnings = append(warnings, fmt.Sprintf("Disk sizes differ in %s; ZFS limits each vdev's usable space to its smallest disk.", mv))
	}
	if len(widthSet) > 1 && vdevSpecs[0].Type != "STRIPE" {
		warnings = append(warnings, fmt.Sprintf("Data vdevs have different disk counts (%v); newer TrueNAS releases refuse mismatched redundant vdev widths by default.", vdevWidths))
	}
	if allSizesKnown && totalRaw > 0 {
		warnings = append(warnings, "Estimated usable capacity is approximate before ZFS metadata, parity padding and slop-space overhead.")
	}

	details := map[string]interface{}{
		"name":            poolName,
		"topology":        map[string]interface{}{"data": vdevViews},
		"total_disks":     len(allDisks),
		"all_data_erased": true,
	}
	if allSizesKnown && totalRaw > 0 {
		details["raw_capacity_bytes"] = totalRaw
		details["raw_capacity"] = formatBytes(totalRaw)
		details["estimated_usable_bytes"] = totalUsable
		details["estimated_usable"] = formatBytes(totalUsable)
	}
	if len(exportedPoolNames) > 0 {
		details["exported_pools_wiped"] = exportedPoolNames
	}

	plan.Actions = []PlannedAction{{
		Step:        1,
		Description: fmt.Sprintf("Create ZFS pool '%s' (%s); all data on %d disk(s) will be permanently erased", poolName, layoutSummary, len(allDisks)),
		Operation:   "create",
		Target:      poolName,
		Details:     details,
	}}
	plan.Warnings = warnings
	plan.Result = map[string]interface{}{
		"name":        poolName,
		"layout":      layoutSummary,
		"total_disks": len(allDisks),
	}
	return plan, nil
}

func (r *Registry) handleCreatePool(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := planCreatePool(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		return plan.marshalDryRun()
	}
	return r.executeCreatePool(ctx, client, args, plan)
}

func (r *Registry) executeCreatePool(ctx context.Context, client *truenas.Client, args map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	poolName := plan.TargetName
	raw, err := callPlan(ctx, client, plan)
	if err != nil {
		return "", fmt.Errorf("failed to create pool '%s': %w; check query_pools and query_jobs before retrying", poolName, err)
	}
	jobID, err := parseJobID(raw)
	if err != nil {
		return "", fmt.Errorf("pool.create returned no job id for pool '%s'; check query_pools and query_jobs before retrying", poolName)
	}

	response := map[string]interface{}{
		"name":   poolName,
		"pool":   poolName,
		"job_id": jobID,
	}

	job, waitErr := waitForPoolCreateJob(ctx, client, jobID, poolCreateJobWait, poolCreateJobPoll)
	if job == nil {
		msg := fmt.Sprintf("TrueNAS accepted pool creation for '%s' (job %d), but the job was not seen to finish", poolName, jobID)
		if waitErr != nil {
			msg += ": " + boundedErr(waitErr)
		} else {
			msg += fmt.Sprintf(" within %s", poolCreateJobWait)
		}
		var lost *serviceJobLostError
		if errors.As(waitErr, &lost) {
			response["created"] = false
			response["status"] = "unknown"
			response["message"] = msg + ". Check query_pools before retrying"
			return marshalJSON(response)
		}
		response["created"] = false
		response["status"] = "running"
		if r.taskManager != nil && ctx.Err() == nil {
			task, taskErr := r.taskManager.CreateJobTask(ctx, "create_pool", args, jobID, poolCreateTaskTTL, tasks.WithExpectedMethod(poolCreateMethod))
			if taskErr == nil {
				response["task_id"] = task.TaskID
				response["task_status"] = task.Status
				msg += fmt.Sprintf(". Follow it with tasks_get task_id %s", task.TaskID)
			}
		}
		response["message"] = msg + ". Check query_pools before retrying"
		return marshalJSON(response)
	}

	state, _ := job["state"].(string)
	if state != "SUCCESS" {
		text, _ := job["error"].(string)
		text, _ = tasks.BoundText(strings.TrimSpace(text), tasks.MaxJobTextBytes)
		if text == "" {
			text = "no error text was recorded"
		}
		return "", fmt.Errorf("failed to create pool '%s': job %d %s: %s", poolName, jobID, strings.ToLower(state), text)
	}

	response["created"] = true

	poolRaw, readErr := client.Call(ctx, "pool.query",
		[]interface{}{[]interface{}{"name", "=", poolName}},
		map[string]interface{}{"select": []interface{}{"id", "name", "status", "healthy", "size", "allocated", "free", "scan", "topology"}},
	)
	if readErr != nil {
		response["note"] = "Pool creation job succeeded, but the pool could not be read back: " + boundedErr(readErr)
		response["message"] = fmt.Sprintf("Pool '%s' created (job %d); check query_pools for its status", poolName, jobID)
		return marshalJSON(response)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(poolRaw, &rows); err != nil {
		response["note"] = "Pool creation job succeeded, but pool.query returned an unexpected result"
		response["message"] = fmt.Sprintf("Pool '%s' created (job %d); check query_pools for its status", poolName, jobID)
		return marshalJSON(response)
	}
	var row map[string]interface{}
	for _, candidate := range rows {
		if n, _ := candidate["name"].(string); n == poolName {
			row = candidate
			break
		}
	}
	if row == nil {
		response["note"] = fmt.Sprintf("Pool creation job succeeded, but pool '%s' was not found when read back", poolName)
		response["message"] = fmt.Sprintf("Pool '%s' created (job %d), but could not be verified immediately; check query_pools", poolName, jobID)
		return marshalJSON(response)
	}

	diskRows, _ := queryDiskRows(ctx, client)
	poolState, parseErr := parsePoolDiskState(row, diskRows)
	if parseErr != nil {
		statusStr, _ := row["status"].(string)
		response["status"] = statusStr
		response["healthy"], _ = row["healthy"].(bool)
		response["note"] = "Pool creation job succeeded, but topology could not be parsed: " + boundedErr(parseErr)
		response["message"] = fmt.Sprintf("Pool '%s' created (job %d, status %s)", poolName, jobID, orUnknown(statusStr))
		return marshalJSON(response)
	}

	vdevSummaries := make([]interface{}, len(poolState.Vdevs))
	layoutLines := make([]string, len(poolState.Vdevs))
	for i, v := range poolState.Vdevs {
		vdevSummaries[i] = v.view()
		layoutLines[i] = v.layoutText(nil)
	}
	response["id"] = poolState.ID
	response["status"] = poolState.Status
	response["healthy"] = poolState.Healthy
	if sz, ok := firstNumber("size", row); ok {
		response["size_bytes"] = int64(sz)
		response["size"] = formatBytes(int64(sz))
	}
	if fr, ok := firstNumber("free", row); ok {
		response["free_bytes"] = int64(fr)
		response["free"] = formatBytes(int64(fr))
	}
	response["topology"] = map[string]interface{}{
		"vdevs":  vdevSummaries,
		"layout": layoutLines,
	}
	response["message"] = fmt.Sprintf("Pool '%s' created (%s, healthy=%v)", poolName, orUnknown(poolState.Status), poolState.Healthy)
	return marshalJSON(response)
}

// waitForPoolCreateJob polls core.get_jobs for jobID until it ends, wait
// passes or ctx ends. A row that is gone or runs another method, or a new
// login session, ends the wait with a *serviceJobLostError.
func waitForPoolCreateJob(ctx context.Context, client *truenas.Client, jobID int, wait, every time.Duration) (map[string]interface{}, error) {
	gen, genErr := client.SessionGeneration(ctx)
	deadline := time.Now().Add(wait)
	var lastErr error
	for {
		raw, err := client.Call(ctx, "core.get_jobs", []interface{}{[]interface{}{"id", "=", jobID}})
		var rows []map[string]interface{}
		if err == nil {
			err = json.Unmarshal(raw, &rows)
		}
		if err == nil && genErr == nil {
			if now, gerr := client.SessionGeneration(ctx); gerr == nil && now != gen {
				return nil, jobLost("the connection to TrueNAS was re-established, so job %d can no longer be identified", jobID)
			}
		}
		switch {
		case err != nil:
			lastErr = err
		case len(rows) == 0:
			return nil, jobLost("job %d is no longer listed (TrueNAS may have restarted)", jobID)
		default:
			job := rows[0]
			if m, _ := job["method"].(string); m != poolCreateMethod {
				return nil, jobLost("job %d is not a %s job (TrueNAS may have restarted)", jobID, poolCreateMethod)
			}
			switch job["state"] {
			case "SUCCESS", "FAILED", "ABORTED":
				return job, nil
			}
			lastErr = nil
		}
		if !time.Now().Before(deadline) {
			return nil, lastErr
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(every):
		}
	}
}
