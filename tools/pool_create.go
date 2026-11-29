package tools

// Storage pool creation tool (create_pool).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

// createPoolVdevMaxDisks is the per-vdev width cap TrueNAS 27.0 and later
// (and development builds) enforce for new data vdevs.
var createPoolVdevMaxDisks = map[string]int{
	"MIRROR": 4,
	"RAIDZ1": 15,
	"RAIDZ2": 15,
	"RAIDZ3": 15,
}

// createPoolStrictWidthsFrom is the first release that caps data vdev
// widths and refuses redundant data vdevs of different widths.
var createPoolStrictWidthsFrom = truenas.MustParseVersion("26.0")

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
			Description: "Create a new ZFS storage pool with pool.create, wiping and reformatting every selected disk. Takes a pool name and topology.data as a list of data vdevs ({type: STRIPE|MIRROR|RAIDZ1|RAIDZ2|RAIDZ3, disks: [disk names]}). All data vdevs must have the same type; minimum disk counts are STRIPE >= 1, MIRROR >= 2, RAIDZ1 >= 3, RAIDZ2 >= 4 and RAIDZ3 >= 5. Cache, log, spare and special vdevs are not accepted. Validates before any write that the pool name is valid and unused, every disk exists on the system, no disk is listed twice, and no disk belongs to the boot pool or any imported pool (always refused, no override) or has a duplicate serial, and that no disk is attached to a VM as a DISK/RAW device. On TrueNAS 26.0 and later, MIRROR vdevs are limited to 4 disks, RAIDZ vdevs to 15, and redundant data vdevs must all have the same width. Disks carrying labels from an exported (not-imported) pool are refused by default with a message naming that pool; set allow_wipe_exported_pool_disks=true to allow wiping and reusing them. The preview shows the pool name, each vdev's layout, every disk's name, size and serial/identifier, raw size and an approximate usable capacity estimate, and explicit erasure warnings. Waits for the pool.create job to complete, then queries the pool and its root dataset and returns its status, health, raw and usable capacity, and topology summary. If the job fails, the error says whether the pool exists and warns that the selected disks may already have been reformatted. Use dry_run to preview.",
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
	LunID       string
	Model       string
	Identifier  string
	PartUUIDs   []string
	Size        int64
	Unused      bool
	Used        bool
	Pool        string
	Exported    string
	Boot        bool
	DupSerial   []string
	InDiskQuery bool
	VMDevice    string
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
		"vm_device": d.VMDevice,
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

func isRAIDZVdevType(vdevType string) bool {
	return strings.HasPrefix(strings.ToUpper(vdevType), "RAIDZ")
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

// createPoolVMDevices lists the paths of VM DISK and RAW devices, keyed by
// path, with the owning VM id as the value.
func createPoolVMDevices(ctx context.Context, client *truenas.Client) (map[string]string, error) {
	raw, err := client.Call(ctx, "vm.device.query",
		[]interface{}{[]interface{}{"attributes.dtype", "in", []interface{}{"DISK", "RAW"}}},
	)
	if err != nil {
		return nil, err
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("unexpected vm.device.query result")
	}
	out := map[string]string{}
	for _, row := range rows {
		attrs, _ := row["attributes"].(map[string]interface{})
		path, _ := attrs["path"].(string)
		if path == "" {
			continue
		}
		vm := "unknown"
		if id, ok := extractZFSInt64(row["vm"]); ok {
			vm = fmt.Sprintf("%d", id)
		}
		out[path] = vm
	}
	return out, nil
}

// createPoolVMDeviceFor returns the VM device path that refers to disk d:
// /dev/<name>, a partition of it, a /dev/disk/by-* path carrying its serial
// or lunid (wwn-*, scsi-*, nvme-eui.*), or a /dev/disk/by-partuuid/* path
// matching one of its partition UUIDs.
func createPoolVMDeviceFor(d createPoolDisk, vmDevices map[string]string) (string, string) {
	paths := make([]string, 0, len(vmDevices))
	for p := range vmDevices {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	devPrefix := "/dev/" + d.Name
	lunLower := strings.ToLower(strings.TrimSpace(d.LunID))
	for _, p := range paths {
		if p == devPrefix {
			return p, vmDevices[p]
		}
		if rest, ok := strings.CutPrefix(p, devPrefix); ok && isPartitionSuffix(rest) {
			return p, vmDevices[p]
		}
		if strings.HasPrefix(p, "/dev/disk/by-") && len(d.Serial) >= 4 && strings.Contains(p, d.Serial) {
			return p, vmDevices[p]
		}
		if strings.HasPrefix(p, "/dev/disk/by-") && len(lunLower) >= 8 && strings.Contains(strings.ToLower(p), lunLower) {
			return p, vmDevices[p]
		}
		if rest, ok := strings.CutPrefix(p, "/dev/disk/by-partuuid/"); ok {
			for _, u := range d.PartUUIDs {
				if len(u) >= 8 && strings.EqualFold(rest, u) {
					return p, vmDevices[p]
				}
			}
		}
	}
	return "", ""
}

// diskPartUUIDs extracts partition UUIDs from a disk.details row when
// partitions were joined.
func diskPartUUIDs(detail map[string]interface{}) []string {
	if detail == nil {
		return nil
	}
	parts, ok := detail["partitions"].([]interface{})
	if !ok {
		return nil
	}
	var out []string
	for _, p := range parts {
		row, ok := p.(map[string]interface{})
		if !ok {
			continue
		}
		if u, ok := firstString("partition_uuid", row); ok && u != "" {
			out = append(out, u)
		} else if u, ok := firstString("uuid", row); ok && u != "" {
			out = append(out, u)
		}
	}
	return out
}

// diskLunID extracts a disk's lunid from disk.query / disk.details, falling
// back to the suffix of a {serial_lunid}<serial>_<lunid> identifier.
func diskLunID(serial, identifier string, rows ...map[string]interface{}) string {
	if lun, ok := firstString("lunid", rows...); ok && lun != "" {
		return lun
	}
	tryID := func(id string) string {
		if rest, ok := strings.CutPrefix(id, "{serial_lunid}"); ok && serial != "" {
			if lun, ok := strings.CutPrefix(rest, serial+"_"); ok && lun != "" {
				return lun
			}
		}
		return ""
	}
	if lun := tryID(identifier); lun != "" {
		return lun
	}
	for _, row := range rows {
		if row == nil {
			continue
		}
		if id, ok := row["identifier"].(string); ok {
			if lun := tryID(id); lun != "" {
				return lun
			}
		}
	}
	return ""
}

func isPartitionSuffix(s string) bool {
	s = strings.TrimPrefix(s, "p")
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// createPoolStrictWidthReasons returns the width refusals TrueNAS 27.0+
// applies to new data vdevs, so the plan can refuse them with a clear error.
func createPoolStrictWidthReasons(specs []createPoolVdevSpec, ver string) []string {
	var reasons []string
	for i, spec := range specs {
		if max, ok := createPoolVdevMaxDisks[spec.Type]; ok && len(spec.Disks) > max {
			reasons = append(reasons, fmt.Sprintf("data vdev %d (%s) has %d disks, but TrueNAS %s allows at most %d disks per %s vdev; split the disks into more vdevs", i, spec.Type, len(spec.Disks), ver, max, spec.Type))
		}
		if i > 0 && spec.Type != "STRIPE" && len(spec.Disks) != len(specs[i-1].Disks) {
			reasons = append(reasons, fmt.Sprintf("data vdevs %d and %d have different widths (%d and %d disks); TrueNAS %s requires every %s data vdev to have the same number of disks", i-1, i, len(specs[i-1].Disks), len(spec.Disks), ver, spec.Type))
		}
	}
	return reasons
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
	usedDetails, unusedDetails, err := diskDetailRowsWith(ctx, client, true)
	if err != nil {
		return nil, fmt.Errorf("could not check disk availability (disk.details failed: %w); nothing was changed", err)
	}
	vmDevices, vmErr := createPoolVMDevices(ctx, client)

	// Unknown versions get the stricter 26.0+ width rules.
	ver, verErr := client.ServerVersion(ctx)
	strictWidths := verErr != nil || ver.AtLeast(createPoolStrictWidthsFrom)
	verText := ver.String()
	if verErr != nil {
		verText = "26.0 and later"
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
	if strictWidths {
		reasons = append(reasons, createPoolStrictWidthReasons(vdevSpecs, verText)...)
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
			d.LunID = diskLunID(d.Serial, d.Identifier, q, detail)
			d.PartUUIDs = diskPartUUIDs(detail)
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
			vmPath, vmID := createPoolVMDeviceFor(d, vmDevices)
			d.VMDevice = vmPath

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
			if d.VMDevice != "" {
				reasons = append(reasons, fmt.Sprintf("disk '%s' is attached to VM %s as device %s; remove it from the VM before using it in a pool", name, vmID, d.VMDevice))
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
			vdevView["raw_size_bytes"] = raw
			vdevView["raw_size"] = formatBytes(raw)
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
		rawLabel := fmt.Sprintf("%s raw", formatBytes(totalRaw))
		if isRAIDZVdevType(vdevSpecs[0].Type) {
			rawLabel += " including parity"
		}
		facts = append(facts, confirmFact("capacity", fmt.Sprintf("~%s estimated usable (%s, before ZFS overhead)", formatBytes(totalUsable), rawLabel)))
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
		"vm_device_check_ok":             vmErr == nil,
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
	if vmErr != nil {
		warnings = append(warnings, "Could not check whether any selected disk is attached to a VM (vm.device.query failed: "+boundedErr(vmErr)+"); make sure no VM uses these disks as raw devices.")
	}
	if len(widthSet) > 1 && vdevSpecs[0].Type != "STRIPE" && !strictWidths {
		warnings = append(warnings, fmt.Sprintf("Data vdevs have different disk counts (%v); newer TrueNAS releases refuse mismatched redundant vdev widths by default.", vdevWidths))
	}
	if allSizesKnown && totalRaw > 0 {
		if isRAIDZVdevType(vdevSpecs[0].Type) {
			warnings = append(warnings, "raw_size is total disk capacity (including RAIDZ parity); estimated_usable is approximate before ZFS metadata, parity padding and slop-space overhead.")
		} else {
			warnings = append(warnings, "Estimated usable capacity is approximate before ZFS metadata, parity padding and slop-space overhead.")
		}
	}

	details := map[string]interface{}{
		"name":            poolName,
		"topology":        map[string]interface{}{"data": vdevViews},
		"total_disks":     len(allDisks),
		"all_data_erased": true,
	}
	if allSizesKnown && totalRaw > 0 {
		details["raw_size_bytes"] = totalRaw
		details["raw_size"] = formatBytes(totalRaw)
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
		"vdev_type":   vdevSpecs[0].Type,
	}
	if allSizesKnown && totalRaw > 0 {
		plan.Result["estimated_usable_bytes"] = totalUsable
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
		return "", createPoolJobFailure(ctx, client, plan, job, jobID, state)
	}

	response["created"] = true

	row, readNote := readCreatedPool(ctx, client, poolName)
	if row == nil {
		if res, ok := job["result"].(map[string]interface{}); ok {
			if n, _ := res["name"].(string); n == poolName {
				row = res
				readNote += "; status and topology below come from the pool.create job result"
			}
		}
	}
	if readNote != "" {
		response["note"] = readNote
	}
	if row == nil {
		response["message"] = fmt.Sprintf("Pool '%s' created (job %d), but could not be verified immediately; check query_pools", poolName, jobID)
		return marshalJSON(response)
	}

	diskRows, _ := queryDiskRows(ctx, client)
	poolState, parseErr := parsePoolDiskState(row, diskRows)
	if parseErr != nil {
		statusStr, _ := row["status"].(string)
		response["status"] = statusStr
		response["healthy"], _ = row["healthy"].(bool)
		note := "Pool creation job succeeded, but topology could not be parsed: " + boundedErr(parseErr)
		if readNote != "" {
			note = readNote + "; " + note
		}
		response["note"] = note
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
	addCreatedPoolCapacity(ctx, client, poolName, row, plan, poolState, response)
	response["topology"] = map[string]interface{}{
		"vdevs":  vdevSummaries,
		"layout": layoutLines,
	}
	response["message"] = fmt.Sprintf("Pool '%s' created (%s, healthy=%v)", poolName, orUnknown(poolState.Status), poolState.Healthy)
	return marshalJSON(response)
}

func addCreatedPoolCapacity(ctx context.Context, client *truenas.Client, poolName string, row map[string]interface{}, plan *writePlan, poolState poolDiskState, response map[string]interface{}) {
	hasRaw := false
	if sz, ok := firstNumber("size", row); ok {
		response["raw_size_bytes"] = int64(sz)
		response["raw_size"] = formatBytes(int64(sz))
		hasRaw = true
	}
	if fr, ok := firstNumber("free", row); ok {
		response["raw_free_bytes"] = int64(fr)
		response["raw_free"] = formatBytes(int64(fr))
		hasRaw = true
	}

	hasUsable := false
	hasEstimate := false
	usableSize, usableFree, usableErr, usableOK := readCreatedPoolUsable(ctx, client, poolName)
	if usableOK {
		response["usable_size_bytes"] = usableSize
		response["usable_size"] = formatBytes(usableSize)
		response["usable_free_bytes"] = usableFree
		response["usable_free"] = formatBytes(usableFree)
		hasUsable = true
	} else if estUsable, ok := createPoolEstimatedUsable(plan); ok {
		response["estimated_usable_bytes"] = estUsable
		response["estimated_usable"] = formatBytes(estUsable)
		hasEstimate = true
	}

	if note := createdPoolCapacityNote(createPoolHasRAIDZ(plan, poolState), hasRaw, hasUsable, hasEstimate, usableErr); note != "" {
		response["capacity_note"] = note
	}
}

func createPoolHasRAIDZ(plan *writePlan, poolState poolDiskState) bool {
	if plan != nil {
		if vt, _ := plan.Result["vdev_type"].(string); isRAIDZVdevType(vt) {
			return true
		}
	}
	for _, v := range poolState.Vdevs {
		if isRAIDZVdevType(v.Type) {
			return true
		}
	}
	return false
}

func createPoolEstimatedUsable(plan *writePlan) (int64, bool) {
	if plan == nil {
		return 0, false
	}
	if v, ok := plan.Result["estimated_usable_bytes"].(int64); ok && v > 0 {
		return v, true
	}
	return 0, false
}

func createdPoolCapacityNote(isRAIDZ, hasRaw, hasUsable, hasEstimate bool, usableErr string) string {
	var parts []string
	if hasRaw {
		if isRAIDZ {
			parts = append(parts, "raw_size and raw_free are ZFS pool-level figures from pool.query and include RAIDZ parity")
		} else {
			parts = append(parts, "raw_size and raw_free are ZFS pool-level figures from pool.query")
		}
	}
	errDetail := ""
	if usableErr != "" {
		errDetail = " (" + usableErr + ")"
	}
	switch {
	case hasUsable:
		if isRAIDZ {
			parts = append(parts, "usable_size and usable_free come from the root dataset (used + available) after parity and ZFS overhead")
		} else {
			parts = append(parts, "usable_size and usable_free come from the root dataset (used + available) after ZFS overhead")
		}
	case hasEstimate:
		parts = append(parts, "root dataset capacity could not be read"+errDetail+", so estimated_usable is the approximate pre-overhead estimate from the preview")
	case hasRaw:
		parts = append(parts, "root dataset usable capacity could not be read"+errDetail)
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + "."
}

// readCreatedPoolUsable reads the new pool's root dataset with
// pool.dataset.query and returns its usable capacity (used + available)
// and usable free space (available), or an error reason on failure.
func readCreatedPoolUsable(ctx context.Context, client *truenas.Client, poolName string) (usableSize, usableFree int64, reason string, ok bool) {
	raw, err := client.Call(ctx, "pool.dataset.query",
		[]interface{}{[]interface{}{"id", "=", poolName}},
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
		var apiErr *truenas.APICallError
		if errors.As(err, &apiErr) && apiErr.Message != "" {
			return 0, 0, boundedErr(errors.New(apiErr.Message)), false
		}
		return 0, 0, boundedErr(err), false
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return 0, 0, "unexpected pool.dataset.query result", false
	}
	for _, ds := range rows {
		id, _ := ds["id"].(string)
		name, _ := ds["name"].(string)
		if id != poolName && name != poolName {
			continue
		}
		used, usedOK := extractZFSInt64(ds["used"])
		avail, availOK := extractZFSInt64(ds["available"])
		if !usedOK || !availOK || used < 0 || avail < 0 || used > math.MaxInt64-avail || used+avail <= 0 {
			return 0, 0, "unexpected root dataset capacity values", false
		}
		return used + avail, avail, "", true
	}
	return 0, 0, "root dataset not found", false
}

// readCreatedPool reads pool poolName back with pool.query. It returns the
// row, or nil with a note saying why it could not be read.
func readCreatedPool(ctx context.Context, client *truenas.Client, poolName string) (map[string]interface{}, string) {
	poolRaw, readErr := client.Call(ctx, "pool.query",
		[]interface{}{[]interface{}{"name", "=", poolName}},
		map[string]interface{}{"select": []interface{}{"id", "name", "status", "healthy", "size", "allocated", "free", "scan", "topology"}},
	)
	if readErr != nil {
		return nil, "Pool creation job succeeded, but the pool could not be read back: " + boundedErr(readErr)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(poolRaw, &rows); err != nil {
		return nil, "Pool creation job succeeded, but pool.query returned an unexpected result"
	}
	for _, candidate := range rows {
		if n, _ := candidate["name"].(string); n == poolName {
			return candidate, ""
		}
	}
	return nil, fmt.Sprintf("Pool creation job succeeded, but pool '%s' was not found when read back", poolName)
}

// createPoolJobFailure builds the error for a FAILED or ABORTED pool.create
// job. pool.create formats the disks before it creates the pool, and a
// failure after its rollback step can leave the pool in place, so the error
// reads the pool back and warns that the disks may already be wiped.
func createPoolJobFailure(ctx context.Context, client *truenas.Client, plan *writePlan, job map[string]interface{}, jobID int, state string) error {
	poolName := plan.TargetName
	text, _ := job["error"].(string)
	text, _ = tasks.BoundText(strings.TrimSpace(text), tasks.MaxJobTextBytes)
	if text == "" {
		text = "no error text was recorded"
	}
	if state == "" {
		state = "ended"
	}
	msg := fmt.Sprintf("failed to create pool '%s': job %d %s: %s.", poolName, jobID, strings.ToLower(state), text)

	raw, err := client.Call(ctx, "pool.query",
		[]interface{}{[]interface{}{"name", "=", poolName}},
		map[string]interface{}{"select": []interface{}{"id", "name", "status", "healthy"}},
	)
	var rows []map[string]interface{}
	if err == nil {
		if uerr := json.Unmarshal(raw, &rows); uerr != nil {
			err = fmt.Errorf("unexpected pool.query result")
		}
	}
	var row map[string]interface{}
	for _, candidate := range rows {
		if n, _ := candidate["name"].(string); n == poolName {
			row = candidate
			break
		}
	}
	switch {
	case err != nil:
		msg += fmt.Sprintf(" Whether pool '%s' exists is unknown: it could not be read back (%s).", poolName, boundedErr(err))
	case row != nil:
		status, _ := row["status"].(string)
		msg += fmt.Sprintf(" Pool '%s' EXISTS despite the failed job (status %s); inspect it with query_pools before retrying or using it.", poolName, orUnknown(status))
	default:
		msg += fmt.Sprintf(" Pool '%s' does not exist (read back with pool.query).", poolName)
	}

	disks, exported := createPoolPlanDisks(plan)
	msg += fmt.Sprintf(" TrueNAS formats the disks before creating the pool, so the selected disk(s) %s may already have been reformatted and their previous contents lost", strings.Join(disks, ", "))
	if len(exported) > 0 {
		parts := make([]string, 0, len(exported))
		for _, p := range sortedKeys(exported) {
			parts = append(parts, fmt.Sprintf("'%s' (disk(s) %s)", p, strings.Join(exported[p], ", ")))
		}
		msg += ", including exported pool(s) " + strings.Join(parts, ", ")
	}
	msg += ". Check query_pools and query_disks before retrying."
	return errors.New(msg)
}

// createPoolPlanDisks returns the plan's disk names and, for each opted-in
// exported pool, the selected disks that carried it.
func createPoolPlanDisks(plan *writePlan) ([]string, map[string][]string) {
	var names []string
	exported := map[string][]string{}
	current, _ := plan.CurrentState.(map[string]interface{})
	views, _ := current["disks"].([]interface{})
	for _, v := range views {
		m, _ := v.(map[string]interface{})
		n, _ := m["name"].(string)
		if n == "" {
			continue
		}
		names = append(names, n)
		if p, _ := m["exported_pool"].(string); p != "" {
			exported[p] = append(exported[p], n)
		}
	}
	return names, exported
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
