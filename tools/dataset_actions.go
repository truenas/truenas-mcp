package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

const (
	poolDatasetDeleteMethod = "pool.dataset.delete"
	poolDatasetUpdateMethod = "pool.dataset.update"
	minDatasetQuotaBytes    = int64(1024 * 1024 * 1024) // 1 GiB, matching TrueNAS pool.dataset.update schema
)

// datasetUpdateRefusedArgs are arguments update_dataset refuses by name
// with a specific reason (wired into accountRefusedArgs / accountArgRefusal).
var datasetUpdateRefusedArgs = map[string]string{
	"encryption":         "encryption settings cannot be changed through update_dataset; manage encryption in the TrueNAS web UI",
	"encryption_options": "encryption settings cannot be changed through update_dataset; manage encryption in the TrueNAS web UI",
	"inherit_encryption": "encryption settings cannot be changed through update_dataset; manage encryption in the TrueNAS web UI",
	"casesensitivity":    "case sensitivity cannot be changed after dataset creation",
	"type":               "dataset type (FILESYSTEM vs VOLUME) cannot be changed after creation",
	"volblocksize":       "zvol block size cannot be changed after creation",
	"sparse":             "zvol thin provisioning cannot be changed after creation",
	"share_type":         "share_type can only be set when creating a dataset",
	"new_name":           "renaming a dataset is not supported by update_dataset",
	"force_size":         "shrinking a zvol or bypassing volsize checks is not supported by update_dataset",
}

func (r *Registry) registerDatasetActionTools() {
	r.tools["delete_dataset"] = Tool{
		Definition: mcp.Tool{
			Name: "delete_dataset",
			Description: "Permanently delete a ZFS dataset or zvol using pool.dataset.delete. Defaults to a dry-run preview showing the dataset, its used space, " +
				"and (when recursive=true) every child dataset, zvol, and snapshot that would be destroyed. " +
				"recursive and force are separate explicit opt-ins (both false by default): without recursive=true, any dataset with child datasets or snapshots is refused. " +
				"Always refuses pool root datasets, boot pool datasets, the system dataset, ix-apps / configured Apps dataset, hidden datasets, held snapshots, snapshots with external clones, " +
				"a recursive delete whose children's used space does not match the listed children (hidden TrueNAS-internal descendants), " +
				"and datasets with anything pool.dataset.attachments lists (shares, iSCSI/NVMe-oF, snapshot/replication/cloud sync/rsync/cloud backup tasks, running VMs and apps, Incus or container disks), disabled SMB/NFS shares or disabled snapshot/replication tasks, iSCSI extents, NVMe-oF namespaces or Incus disks on a zvol, or any VM disk or app host path (running or stopped), naming every consumer. " +
				"Use dry_run=true to preview without requesting confirmation.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]interface{}{
					"name": map[string]interface{}{
						"type":        "string",
						"description": "Full dataset or zvol path including pool (e.g., 'tank/shares/old' or 'tank/vms/disk0'). Pool root datasets are refused.",
					},
					"recursive": map[string]interface{}{
						"type":        "boolean",
						"description": "Also delete all child datasets, zvols, and snapshots under this dataset (default: false). Required if the dataset has children or snapshots.",
						"default":     false,
					},
					"force": map[string]interface{}{
						"type":        "boolean",
						"description": "Force unmount if the dataset is busy (default: false). Separate explicit opt-in.",
						"default":     false,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Only preview what would be deleted. Omitting it also only previews unless a valid confirmation_token is supplied.",
						"default":     false,
					},
				},
				"required": []string{"name"},
			},
		},
		Handler: r.handleDeleteDataset,
		Plan:    planDeleteDataset,
		Execute: executeDeleteDataset,
	}

	r.tools["update_dataset"] = Tool{
		Definition: mcp.Tool{
			Name: "update_dataset",
			Description: "Update editable ZFS properties on an existing dataset or zvol using pool.dataset.update, with a preview of current -> new values and confirmation bound to current state. " +
				"Supports comments, compression, sync, atime, readonly, exec, deduplication, checksum, snapdir, recordsize, aclmode, acltype, quota, refquota, reservation, refreservation, and volsize (VOLUME grow-only). " +
				"Refuses pool root datasets, boot pool / system / ix-apps / hidden datasets, locked datasets, shrinking a zvol, reservations that exceed available space, and immutable or high-risk settings such as encryption or casesensitivity. Use dry_run=true to preview.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]interface{}{
					"name": map[string]interface{}{
						"type":        "string",
						"description": "Full dataset or zvol path including pool (e.g., 'tank/shares/docs'). Pool root datasets are refused.",
					},
					"comments": map[string]interface{}{
						"type":        "string",
						"description": "Optional dataset description (empty string clears, 'INHERIT' inherits from parent).",
					},
					"compression": map[string]interface{}{
						"type":        "string",
						"description": "Compression algorithm or INHERIT.",
						"enum":        []string{"ON", "OFF", "LZ4", "ZSTD", "ZSTD-FAST", "GZIP", "GZIP-1", "GZIP-9", "ZLE", "LZJB", "INHERIT"},
					},
					"sync": map[string]interface{}{
						"type":        "string",
						"description": "Synchronous write behavior (STANDARD, ALWAYS, DISABLED, or INHERIT).",
						"enum":        []string{"STANDARD", "ALWAYS", "DISABLED", "INHERIT"},
					},
					"atime": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: update access times on reads (ON, OFF, or INHERIT).",
						"enum":        []string{"ON", "OFF", "INHERIT"},
					},
					"readonly": map[string]interface{}{
						"type":        "string",
						"description": "Read-only mode (ON, OFF, or INHERIT).",
						"enum":        []string{"ON", "OFF", "INHERIT"},
					},
					"exec": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: allow executing binaries from this dataset (ON, OFF, or INHERIT).",
						"enum":        []string{"ON", "OFF", "INHERIT"},
					},
					"deduplication": map[string]interface{}{
						"type":        "string",
						"description": "ZFS deduplication (OFF, ON, VERIFY, or INHERIT). Warning: uses significant RAM.",
						"enum":        []string{"OFF", "ON", "VERIFY", "INHERIT"},
					},
					"checksum": map[string]interface{}{
						"type":        "string",
						"description": "Checksum algorithm or INHERIT.",
						"enum":        []string{"ON", "OFF", "FLETCHER2", "FLETCHER4", "SHA256", "SHA512", "SKEIN", "EDONR", "BLAKE3", "INHERIT"},
					},
					"snapdir": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: .zfs snapshot directory visibility (DISABLED, VISIBLE, HIDDEN, or INHERIT).",
						"enum":        []string{"DISABLED", "VISIBLE", "HIDDEN", "INHERIT"},
					},
					"recordsize": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: maximum block size (512 through 16M, or INHERIT).",
						"enum":        []string{"512", "1K", "2K", "4K", "8K", "16K", "32K", "64K", "128K", "256K", "512K", "1M", "2M", "4M", "8M", "16M", "INHERIT"},
					},
					"aclmode": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: chmod interaction with ACLs (PASSTHROUGH, RESTRICTED, DISCARD, or INHERIT).",
						"enum":        []string{"PASSTHROUGH", "RESTRICTED", "DISCARD", "INHERIT"},
					},
					"acltype": map[string]interface{}{
						"type":        "string",
						"description": "FILESYSTEM only: ACL type (OFF, NFSV4, POSIX, or INHERIT).",
						"enum":        []string{"OFF", "NFSV4", "POSIX", "INHERIT"},
					},
					"quota": map[string]interface{}{
						"type":        "integer",
						"description": "FILESYSTEM only: quota in bytes for this dataset and children (0 removes quota; non-zero must be at least 1 GiB).",
						"minimum":     0,
					},
					"refquota": map[string]interface{}{
						"type":        "integer",
						"description": "FILESYSTEM only: quota in bytes for this dataset only (0 removes refquota; non-zero must be at least 1 GiB).",
						"minimum":     0,
					},
					"reservation": map[string]interface{}{
						"type":        "integer",
						"description": "Guaranteed space in bytes for this dataset and children (0 removes reservation).",
						"minimum":     0,
					},
					"refreservation": map[string]interface{}{
						"type":        "integer",
						"description": "Guaranteed space in bytes for this dataset only (0 removes refreservation).",
						"minimum":     0,
					},
					"volsize": map[string]interface{}{
						"type":        "integer",
						"description": "VOLUME only: new zvol size in bytes (must be greater than or equal to current size; shrinking is refused).",
						"minimum":     1,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Only preview the property changes. Omitting it also only previews unless a valid confirmation_token is supplied.",
						"default":     false,
					},
				},
				"required": []string{"name"},
			},
		},
		Handler: r.handleUpdateDataset,
		Plan:    planUpdateDataset,
		Execute: executeUpdateDataset,
	}
}

// --- Shared system/boot/apps/consumer inspection helpers ---

type systemDatasetInfo struct {
	Pool     string
	Basename string
	Path     string
}

type dockerConfigInfo struct {
	Pool    string
	Dataset string
}

func queryBootPoolName(ctx context.Context, client *truenas.Client) (string, error) {
	raw, err := client.Call(ctx, "boot.get_state")
	if err != nil {
		return "", fmt.Errorf("failed to check boot pool state: %w", err)
	}
	var state map[string]interface{}
	if err := json.Unmarshal(raw, &state); err != nil {
		return "", fmt.Errorf("unexpected boot.get_state result")
	}
	name, _ := state["name"].(string)
	return strings.TrimSpace(name), nil
}

func querySystemDatasetConfig(ctx context.Context, client *truenas.Client) (systemDatasetInfo, error) {
	raw, err := client.Call(ctx, "systemdataset.config")
	if err != nil {
		return systemDatasetInfo{}, fmt.Errorf("failed to check system dataset configuration: %w", err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return systemDatasetInfo{}, fmt.Errorf("unexpected systemdataset.config result")
	}
	info := systemDatasetInfo{}
	info.Pool, _ = cfg["pool"].(string)
	info.Basename, _ = cfg["basename"].(string)
	info.Path, _ = cfg["path"].(string)
	if info.Basename == "" && info.Pool != "" {
		info.Basename = info.Pool + "/.system"
	}
	return info, nil
}

func queryDockerConfig(ctx context.Context, client *truenas.Client) (dockerConfigInfo, error) {
	raw, err := client.Call(ctx, "docker.config")
	if err != nil {
		return dockerConfigInfo{}, fmt.Errorf("failed to check Apps (docker) configuration: %w", err)
	}
	var cfg map[string]interface{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return dockerConfigInfo{}, fmt.Errorf("unexpected docker.config result")
	}
	info := dockerConfigInfo{}
	info.Pool, _ = cfg["pool"].(string)
	info.Dataset, _ = cfg["dataset"].(string)
	if info.Dataset == "" && info.Pool != "" {
		info.Dataset = info.Pool + "/ix-apps"
	}
	return info, nil
}

func isBootPoolName(pool, liveBootPool string) bool {
	if liveBootPool != "" && pool == liveBootPool {
		return true
	}
	for _, b := range bootPoolNames {
		if pool == b {
			return true
		}
	}
	return false
}

func datasetOverlaps(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

// checkProtectedDataset returns an error if dataset is a pool root, boot pool
// dataset, managed/hidden dataset, the active system dataset, or the configured
// Apps dataset.
func checkProtectedDataset(name, liveBootPool string, sysds systemDatasetInfo, docker dockerConfigInfo, action string) error {
	if !strings.Contains(name, "/") {
		return fmt.Errorf("cannot %s pool root dataset %q", action, name)
	}
	pool := strings.SplitN(name, "/", 2)[0]
	if isBootPoolName(pool, liveBootPool) {
		return fmt.Errorf("cannot %s dataset %q on the boot pool %q", action, name, pool)
	}
	if part, managed := managedDatasetPart(strings.ToLower(name)); managed {
		return fmt.Errorf("cannot %s system or TrueNAS-managed dataset %q (%s)", action, name, part)
	}
	if sysds.Basename != "" && datasetOverlaps(name, sysds.Basename) {
		return fmt.Errorf("cannot %s dataset %q: it is or contains the TrueNAS system dataset (%s)", action, name, sysds.Basename)
	}
	if docker.Dataset != "" && datasetOverlaps(name, docker.Dataset) {
		return fmt.Errorf("cannot %s dataset %q: it is or contains the TrueNAS Apps dataset (%s)", action, name, docker.Dataset)
	}
	return nil
}

func pathMatchesMountpoint(p, mp string) bool {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	mp = strings.TrimRight(strings.TrimSpace(mp), "/")
	if p == "" || mp == "" || !strings.HasPrefix(mp, "/") {
		return false
	}
	return p == mp || strings.HasPrefix(p, mp+"/")
}

func pathMatchesAnyMountpoint(p string, mountpoints []string) bool {
	for _, mp := range mountpoints {
		if pathMatchesMountpoint(p, mp) {
			return true
		}
	}
	return false
}

// parseAttachments reads a pool.attachments (pool id) or
// pool.dataset.attachments (dataset name) reply as "Type: name" lines,
// sorted. These are exactly the items pool.export and pool.dataset.delete
// delete, disable or stop: shares, iSCSI and NVMe-oF, snapshot, replication,
// cloud sync, rsync and cloud backup tasks, running VMs and apps, Incus or
// container disks, and the Apps pool. A failed lookup is an error, never
// "nothing attached". Call it as parseAttachments(client.Call(...)).
func parseAttachments(raw json.RawMessage, err error) ([]string, error) {
	if err != nil {
		return nil, fmt.Errorf("failed to check what uses this storage (attachments): %w", err)
	}
	var rows []struct {
		Type        string        `json:"type"`
		Attachments []interface{} `json:"attachments"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || rows == nil {
		return nil, fmt.Errorf("unexpected attachments result")
	}
	seen := make(map[string]bool)
	out := []string{}
	for _, r := range rows {
		for _, a := range r.Attachments {
			entry := fmt.Sprintf("%s: %v", r.Type, a)
			if !seen[entry] {
				seen[entry] = true
				out = append(out, entry)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// stoppedStorageUsers names every VM, running or stopped, with a device on
// zvol root or below or on a file under one of mountpoints, and every
// installed app, running or stopped, with a host path under one of
// mountpoints. The attachments APIs list only running VMs and apps, and a
// stopped one would be left pointing at destroyed data. Any failed read is
// an error.
func stoppedStorageUsers(ctx context.Context, client *truenas.Client, root string, mountpoints []string) ([]string, error) {
	raw, err := client.Call(ctx, "vm.query", []interface{}{}, map[string]interface{}{"select": vmQuerySelect})
	if err != nil {
		return nil, fmt.Errorf("failed to check VMs: %w", err)
	}
	var vms []map[string]interface{}
	if err := json.Unmarshal(raw, &vms); err != nil {
		return nil, fmt.Errorf("unexpected vm.query result")
	}
	out := []string{}
	for _, vm := range vms {
		vmName, _ := vm["name"].(string)
		vmID, _ := extractZFSInt64(vm["id"])
		devs, _ := vm["devices"].([]interface{})
		seenPaths := make(map[string]bool)
		var paths []string
		for _, d := range devs {
			dm, _ := d.(map[string]interface{})
			attrs, _ := dm["attributes"].(map[string]interface{})
			p, _ := attrs["path"].(string)
			zn, isZvol := zvolPathToName(p)
			if (isZvol && (zn == root || strings.HasPrefix(zn, root+"/"))) || pathMatchesAnyMountpoint(p, mountpoints) {
				if !seenPaths[p] {
					seenPaths[p] = true
					paths = append(paths, p)
				}
			}
		}
		if len(paths) == 1 {
			out = append(out, fmt.Sprintf("VM %q (id %d, device %s)", vmName, vmID, paths[0]))
		} else if len(paths) > 1 {
			sort.Strings(paths)
			out = append(out, fmt.Sprintf("VM %q (id %d, devices %s)", vmName, vmID, strings.Join(paths, ", ")))
		}
	}

	if len(mountpoints) == 0 {
		sort.Strings(out)
		return out, nil
	}

	raw, err = client.Call(ctx, "app.query", []interface{}{}, map[string]interface{}{"select": []string{"name"}})
	if err != nil {
		return nil, fmt.Errorf("failed to check installed apps: %w", err)
	}
	var apps []map[string]interface{}
	if err := json.Unmarshal(raw, &apps); err != nil {
		return nil, fmt.Errorf("unexpected app.query result")
	}
	for _, app := range apps {
		appName, _ := app["name"].(string)
		if appName == "" {
			continue
		}
		cfgRaw, err := client.Call(ctx, "app.config", appName)
		if err != nil {
			return nil, fmt.Errorf("failed to check app %q storage configuration: %w", appName, err)
		}
		var cfg map[string]interface{}
		if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
			return nil, fmt.Errorf("unexpected app.config result for %q", appName)
		}
		seenPaths := make(map[string]bool)
		var paths []string
		for _, hp := range deleteAppHostPathStoragePaths(cfg) {
			if pathMatchesAnyMountpoint(hp, mountpoints) && !seenPaths[hp] {
				seenPaths[hp] = true
				paths = append(paths, hp)
			}
		}
		if len(paths) == 1 {
			out = append(out, fmt.Sprintf("app %q (host path %s)", appName, paths[0]))
		} else if len(paths) > 1 {
			sort.Strings(paths)
			out = append(out, fmt.Sprintf("app %q (host paths %s)", appName, strings.Join(paths, ", ")))
		}
	}
	sort.Strings(out)
	return out, nil
}

// dedupeStorageUsers removes duplicate consumer descriptions and drops bare
// attachment entries (such as "VM: foo" or "Apps: bar") when a detailed
// vm.query or app.config entry for the same consumer is already present.
func dedupeStorageUsers(entries []string) []string {
	detailedVMs := make(map[string]bool)
	detailedApps := make(map[string]bool)
	for _, e := range entries {
		if rest, ok := strings.CutPrefix(e, `VM "`); ok {
			if end := strings.Index(rest, `" (`); end >= 0 {
				detailedVMs[rest[:end]] = true
			}
		} else if rest, ok := strings.CutPrefix(e, `app "`); ok {
			if end := strings.Index(rest, `" (`); end >= 0 {
				detailedApps[rest[:end]] = true
			}
		}
	}
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if seen[e] {
			continue
		}
		if name, ok := strings.CutPrefix(e, "VM: "); ok && detailedVMs[name] {
			continue
		}
		if name, ok := strings.CutPrefix(e, "Virtual Machine: "); ok && detailedVMs[name] {
			continue
		}
		if name, ok := strings.CutPrefix(e, "Apps: "); ok && detailedApps[name] {
			continue
		}
		if name, ok := strings.CutPrefix(e, "App: "); ok && detailedApps[name] {
			continue
		}
		seen[e] = true
		out = append(out, e)
	}
	return out
}

func datasetOnOrUnder(ds, root string) bool {
	if ds == "" || root == "" {
		return false
	}
	return ds == root || strings.HasPrefix(ds, root+"/")
}

// disabledStorageUsers names disabled SMB/NFS shares whose path is on or under
// mountpoints and disabled periodic snapshot or replication tasks whose local
// dataset is root or a descendant. TrueNAS pool.dataset.attachments omits
// disabled shares and tasks, so deleting the dataset would otherwise leave
// them pointing at a missing path or dataset. Any failed read is an error.
func disabledStorageUsers(ctx context.Context, client *truenas.Client, root string, mountpoints []string) ([]string, error) {
	isDisabled := func(row map[string]interface{}) bool {
		enabled, ok := row["enabled"].(bool)
		return ok && !enabled
	}
	disabledFilter := []interface{}{[]interface{}{"enabled", "=", false}}
	out := []string{}

	if len(mountpoints) > 0 {
		smbRows, err := queryShareRows(ctx, client, false, disabledFilter, []interface{}{"id", "name", "path", "enabled"}, isDisabled)
		if err != nil {
			return nil, fmt.Errorf("failed to check disabled SMB shares: %w", err)
		}
		if smbRows == nil {
			return nil, fmt.Errorf("unexpected sharing.smb.query result")
		}
		for _, s := range smbRows {
			p, _ := s["path"].(string)
			if !pathMatchesAnyMountpoint(p, mountpoints) {
				continue
			}
			shareName, _ := s["name"].(string)
			id, _ := extractZFSInt64(s["id"])
			out = append(out, fmt.Sprintf("disabled SMB share %q (id %d, path %s)", shareName, id, p))
		}

		nfsRows, err := queryShareRows(ctx, client, true, disabledFilter, []interface{}{"id", "path", "enabled"}, isDisabled)
		if err != nil {
			return nil, fmt.Errorf("failed to check disabled NFS shares: %w", err)
		}
		if nfsRows == nil {
			return nil, fmt.Errorf("unexpected sharing.nfs.query result")
		}
		for _, s := range nfsRows {
			p, _ := s["path"].(string)
			if !pathMatchesAnyMountpoint(p, mountpoints) {
				continue
			}
			id, _ := extractZFSInt64(s["id"])
			out = append(out, fmt.Sprintf("disabled NFS share %q (id %d)", p, id))
		}
	}

	raw, err := client.Call(ctx, "pool.snapshottask.query", disabledFilter, map[string]interface{}{"order_by": []string{"id"}})
	if err != nil {
		return nil, fmt.Errorf("failed to check disabled periodic snapshot tasks: %w", err)
	}
	var snapTasks []map[string]interface{}
	if err := json.Unmarshal(raw, &snapTasks); err != nil || snapTasks == nil {
		return nil, fmt.Errorf("unexpected pool.snapshottask.query result")
	}
	for _, task := range snapTasks {
		if !isDisabled(task) {
			continue
		}
		ds, _ := task["dataset"].(string)
		if !datasetOnOrUnder(ds, root) {
			continue
		}
		id, _ := extractZFSInt64(task["id"])
		schema, _ := task["naming_schema"].(string)
		if schema != "" {
			out = append(out, fmt.Sprintf("disabled periodic snapshot task id %d (%s, %s)", id, ds, schema))
		} else {
			out = append(out, fmt.Sprintf("disabled periodic snapshot task id %d (%s)", id, ds))
		}
	}

	raw, err = client.Call(ctx, "replication.query", disabledFilter, map[string]interface{}{"order_by": []string{"id"}})
	if err != nil {
		return nil, fmt.Errorf("failed to check disabled replication tasks: %w", err)
	}
	var replTasks []map[string]interface{}
	if err := json.Unmarshal(raw, &replTasks); err != nil || replTasks == nil {
		return nil, fmt.Errorf("unexpected replication.query result")
	}
	for _, task := range replTasks {
		if !isDisabled(task) {
			continue
		}
		dir, _ := task["direction"].(string)
		transport, _ := task["transport"].(string)
		seen := map[string]bool{}
		var matched []string
		addDS := func(ds string) {
			if datasetOnOrUnder(ds, root) && !seen[ds] {
				seen[ds] = true
				matched = append(matched, ds)
			}
		}
		if dir == "PUSH" || transport == "LOCAL" {
			for _, src := range stringList(task["source_datasets"]) {
				addDS(src)
			}
		}
		if target, _ := task["target_dataset"].(string); target != "" && (dir == "PULL" || transport == "LOCAL") {
			addDS(target)
		}
		if len(matched) == 0 {
			continue
		}
		id, _ := extractZFSInt64(task["id"])
		taskName, _ := task["name"].(string)
		if taskName != "" {
			out = append(out, fmt.Sprintf("disabled replication task %q (id %d, dataset %s)", taskName, id, strings.Join(matched, ", ")))
		} else {
			out = append(out, fmt.Sprintf("disabled replication task id %d (dataset %s)", id, strings.Join(matched, ", ")))
		}
	}

	sort.Strings(out)
	return out, nil
}

// datasetIdentity is what tells a dataset apart from one deleted and
// recreated under the same name: guid and createtxg when the row has them,
// and the creation time, which pool.dataset.query always returns.
func datasetIdentity(row map[string]interface{}) map[string]interface{} {
	id := map[string]interface{}{}
	for _, k := range []string{"guid", "createtxg", "creation"} {
		switch v := row[k].(type) {
		case map[string]interface{}:
			if rv, ok := v["rawvalue"]; ok && rv != nil {
				id[k] = fmt.Sprint(rv)
			} else if pv, ok := v["parsed"]; ok && pv != nil {
				id[k] = fmt.Sprint(pv)
			}
		case string, float64:
			id[k] = fmt.Sprint(v)
		}
	}
	return id
}

// --- delete_dataset ---

func (r *Registry) handleDeleteDataset(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := planDeleteDataset(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		return plan.marshalDryRun()
	}
	return executeDeleteDataset(ctx, client, args, plan)
}

func planDeleteDataset(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	name, _ := args["name"].(string)
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("dataset name is required")
	}
	if strings.TrimSpace(name) != name {
		return nil, fmt.Errorf("dataset name must not have leading or trailing whitespace")
	}
	if !strings.Contains(name, "/") {
		return nil, fmt.Errorf("cannot delete pool root dataset %q; delete a child dataset or use export_pool to export/destroy a pool", name)
	}
	if err := validateDatasetName(name); err != nil {
		return nil, err
	}
	recursive, _ := args["recursive"].(bool)
	force, _ := args["force"].(bool)

	liveBootPool, err := queryBootPoolName(ctx, client)
	if err != nil {
		return nil, err
	}
	sysds, err := querySystemDatasetConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	docker, err := queryDockerConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedDataset(name, liveBootPool, sysds, docker, "delete"); err != nil {
		return nil, err
	}

	// Fetch target dataset and all descendants.
	raw, err := client.Call(ctx, "pool.dataset.query",
		[]interface{}{[]interface{}{"name", "^", name}},
		map[string]interface{}{"extra": map[string]interface{}{"retrieve_children": false}},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query dataset %q: %w", name, err)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("unexpected pool.dataset.query result")
	}

	var targetRow map[string]interface{}
	var childRows []map[string]interface{}
	for _, row := range rows {
		rn, _ := row["name"].(string)
		if rn == name {
			targetRow = row
		} else if strings.HasPrefix(rn, name+"/") {
			childRows = append(childRows, row)
		}
	}
	if targetRow == nil {
		return nil, fmt.Errorf("dataset %q not found", truncateErrValue(name))
	}
	sort.Slice(childRows, func(i, j int) bool {
		ni, _ := childRows[i]["name"].(string)
		nj, _ := childRows[j]["name"].(string)
		return ni < nj
	})

	var blocked []string
	affectedDatasets := map[string]bool{name: true}
	var mountpoints []string
	addMount := func(row map[string]interface{}) {
		if mp, _ := row["mountpoint"].(string); strings.HasPrefix(mp, "/") {
			mountpoints = append(mountpoints, mp)
		}
	}
	addMount(targetRow)

	childSummaries := make([]map[string]interface{}, 0, len(childRows))
	childBind := make([]map[string]interface{}, 0, len(childRows))
	for _, ch := range childRows {
		cn, _ := ch["name"].(string)
		ct, _ := ch["type"].(string)
		if err := checkProtectedDataset(cn, liveBootPool, sysds, docker, "delete"); err != nil {
			blocked = append(blocked, err.Error())
		}
		affectedDatasets[cn] = true
		addMount(ch)
		usedBytes, _ := extractZFSInt64(ch["used"])
		childSummaries = append(childSummaries, map[string]interface{}{
			"name":       cn,
			"type":       ct,
			"used":       usedBytes,
			"used_human": formatBytes(usedBytes),
		})
		childBind = append(childBind, map[string]interface{}{
			"name":     cn,
			"type":     ct,
			"identity": datasetIdentity(ch),
		})
	}

	// Fetch snapshots on target and children.
	snaps, err := querySnapshotDetails(ctx, client,
		[]interface{}{[]interface{}{"dataset", "^", name}},
		func(s snapDetail) bool {
			return s.Dataset == name || strings.HasPrefix(s.Dataset, name+"/")
		},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query snapshots for %q: %w", name, err)
	}
	if _, err := attachClones(ctx, client, snaps); err != nil {
		return nil, err
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].ID < snaps[j].ID })

	var ownSnaps []snapDetail
	for _, s := range snaps {
		if s.Dataset == name {
			ownSnaps = append(ownSnaps, s)
		}
	}

	if !recursive {
		if len(childRows) > 0 {
			names := make([]string, 0, len(childRows))
			for _, ch := range childRows {
				cn, _ := ch["name"].(string)
				names = append(names, cn)
			}
			blocked = append(blocked, fmt.Sprintf("dataset %q has %d child dataset(s)/zvol(s) (%s); set recursive=true to delete them as well",
				name, len(childRows), summarizeNames(names, 5)))
		}
		if len(ownSnaps) > 0 {
			ids := make([]string, 0, len(ownSnaps))
			for _, s := range ownSnaps {
				ids = append(ids, s.ID)
			}
			blocked = append(blocked, fmt.Sprintf("dataset %q has %d snapshot(s) (%s); set recursive=true to delete snapshots along with the dataset",
				name, len(ownSnaps), summarizeNames(ids, 5)))
		}
	}

	// Check snapshot holds and clones outside the deleted subtree.
	snapSummaries := make([]map[string]interface{}, 0, len(snaps))
	snapBind := make([]map[string]interface{}, 0, len(snaps))
	for _, s := range snaps {
		if s.held() {
			blocked = append(blocked, fmt.Sprintf("snapshot %s has ZFS hold(s); release holds before deleting", s.holdText()))
		}
		var extClones []string
		for _, cl := range s.Clones {
			if !affectedDatasets[cl] {
				extClones = append(extClones, cl)
			}
		}
		if len(extClones) > 0 {
			blocked = append(blocked, fmt.Sprintf("snapshot %s has clone(s) outside %q (%s); promote or delete those clones first",
				s.ID, name, strings.Join(extClones, ", ")))
		}
		snapSummaries = append(snapSummaries, map[string]interface{}{
			"id":        s.ID,
			"dataset":   s.Dataset,
			"createtxg": s.txgText(),
		})
		snapBind = append(snapBind, s.bind())
	}

	// pool.dataset.query hides TrueNAS-internal datasets (any name containing
	// /.system, /ix-applications, /ix-apps, /.ix-virt or, on 27,
	// .truenas_containers) and does not descend into them, but a recursive
	// delete destroys them too. At every listed level, usedbychildren must
	// equal what the listed direct children account for (their used space
	// plus the unused part of their reservation).
	if recursive {
		listed := append([]map[string]interface{}{targetRow}, childRows...)
		accounted := map[string]int64{}
		for _, ch := range childRows {
			cn, _ := ch["name"].(string)
			used, _ := extractZFSInt64(ch["used"])
			resv, _ := extractZFSInt64(ch["reservation"])
			accounted[cn[:strings.LastIndex(cn, "/")]] += used + max(0, resv-used)
		}
		for _, row := range listed {
			rn, _ := row["name"].(string)
			ubc, ok := extractZFSInt64(row["usedbychildren"])
			if !ok || ubc != accounted[rn] {
				blocked = append(blocked, fmt.Sprintf("dataset %q has %d bytes used by child datasets (usedbychildren read: %v), but its listed children account for %d bytes: "+
					"it may have hidden or TrueNAS-managed descendants (names containing /.system, /ix-applications, /ix-apps, /.ix-virt or .truenas_containers) "+
					"that a recursive delete would also destroy, or data was written during the check; retry, or delete the children individually instead",
					rn, ubc, ok, accounted[rn]))
			}
		}
	}

	// What pool.dataset.delete itself deletes or stops (shares, tasks, running
	// VMs and apps, Incus/container disks). That lookup skips stopped VMs and
	// apps and returns nothing for zvols, so those are checked here too.
	inUse, err := parseAttachments(client.Call(ctx, "pool.dataset.attachments", name))
	if err != nil {
		return nil, err
	}
	stopped, err := stoppedStorageUsers(ctx, client, name, mountpoints)
	if err != nil {
		return nil, err
	}
	inUse = append(inUse, stopped...)
	disabled, err := disabledStorageUsers(ctx, client, name, mountpoints)
	if err != nil {
		return nil, err
	}
	inUse = append(inUse, disabled...)
	var zvols []string
	for _, row := range append([]map[string]interface{}{targetRow}, childRows...) {
		if t, _ := row["type"].(string); t == "VOLUME" {
			zn, _ := row["name"].(string)
			zvols = append(zvols, zn)
		}
	}
	if len(zvols) > 0 {
		ver, err := client.ServerVersion(ctx)
		if err != nil {
			return nil, err
		}
		consumers, err := fetchZvolConsumers(ctx, client, ver)
		if err != nil {
			return nil, err
		}
		for _, zn := range zvols {
			for _, c := range consumers[zn] {
				inUse = append(inUse, fmt.Sprintf("%s (zvol %s)", c, zn))
			}
		}
	}
	inUse = dedupeStorageUsers(inUse)
	if len(inUse) > 0 {
		blocked = append(blocked, fmt.Sprintf("dataset %q is in use by %s; remove or detach those before deleting",
			name, strings.Join(inUse, "; ")))
	}

	dsType, _ := targetRow["type"].(string)
	mountpoint, _ := targetRow["mountpoint"].(string)
	usedBytes, _ := extractZFSInt64(targetRow["used"])
	usedByDS, _ := extractZFSInt64(targetRow["usedbydataset"])
	usedByChildren, _ := extractZFSInt64(targetRow["usedbychildren"])
	usedBySnaps, _ := extractZFSInt64(targetRow["usedbysnapshots"])
	encrypted, _ := targetRow["encrypted"].(bool)
	locked, _ := targetRow["locked"].(bool)

	currentState := map[string]interface{}{
		"name":              name,
		"type":              dsType,
		"mountpoint":        mountpoint,
		"used":              usedBytes,
		"used_human":        formatBytes(usedBytes),
		"used_by_dataset":   usedByDS,
		"used_by_snapshots": usedBySnaps,
		"used_by_children":  usedByChildren,
		"encrypted":         encrypted,
		"locked":            locked,
		"child_count":       len(childSummaries),
		"children":          childSummaries,
		"snapshot_count":    len(snapSummaries),
		"snapshots":         snapSummaries,
		"in_use":            nonNilStrings(inUse),
	}

	warnings := []string{
		fmt.Sprintf("Permanently destroys %s %q (%s used). This cannot be undone.", strings.ToLower(orDefault(dsType, "dataset")), name, formatBytes(usedBytes)),
	}
	if recursive && (len(childSummaries) > 0 || len(snapSummaries) > 0) {
		warnings = append(warnings, fmt.Sprintf("recursive=true will also permanently destroy %d child dataset(s)/zvol(s) and %d snapshot(s).", len(childSummaries), len(snapSummaries)))
	}
	if force {
		warnings = append(warnings, "force=true will forcibly unmount the dataset if it is busy.")
	}
	if len(mountpoints) > 0 {
		warnings = append(warnings, "Disabled cloud sync, rsync, and cloud backup tasks are not listed by TrueNAS and are not checked here; if any exist, they are left pointing at a missing path.")
	}

	actions := []PlannedAction{
		{
			Step:        1,
			Description: fmt.Sprintf("Delete %s %q (recursive=%v, force=%v)", strings.ToLower(orDefault(dsType, "dataset")), name, recursive, force),
			Operation:   "delete",
			Target:      name,
		},
	}

	headline := fmt.Sprintf("Delete %s %q (%s used)", strings.ToLower(orDefault(dsType, "dataset")), name, formatBytes(usedBytes))
	if recursive && (len(childSummaries) > 0 || len(snapSummaries) > 0) {
		headline = fmt.Sprintf("Recursively delete %s %q (%d child(ren), %d snapshot(s), %s used)",
			strings.ToLower(orDefault(dsType, "dataset")), name, len(childSummaries), len(snapSummaries), formatBytes(usedBytes))
	}

	facts := []string{
		confirmFact("dataset", name),
		confirmFact("type", orDefault(dsType, "UNKNOWN")),
		confirmFact("used", formatBytes(usedBytes)),
		confirmBoolFact("recursive", recursive),
		confirmBoolFact("force", force),
		confirmFact("child datasets", fmt.Sprintf("%d", len(childSummaries))),
		confirmFact("snapshots", fmt.Sprintf("%d", len(snapSummaries))),
	}

	bind := map[string]interface{}{
		"name":       name,
		"type":       dsType,
		"mountpoint": mountpoint,
		"encrypted":  encrypted,
		"locked":     locked,
		"identity":   datasetIdentity(targetRow),
		"recursive":  recursive,
		"force":      force,
		"children":   childBind,
		"snapshots":  snapBind,
		"in_use":     nonNilStrings(inUse),
	}

	return &writePlan{
		Tool:           "delete_dataset",
		Method:         poolDatasetDeleteMethod,
		CallParams:     []interface{}{name, map[string]interface{}{"recursive": recursive, "force": force}},
		ParamNames:     []string{"id", "options"},
		Description:    headline,
		Operation:      "delete",
		CurrentState:   currentState,
		Actions:        actions,
		Warnings:       warnings,
		Blocked:        blocked,
		Bind:           bind,
		TargetName:     name,
		ConfirmSummary: newConfirmSummary(headline, facts...),
		Result: map[string]interface{}{
			"type":                    dsType,
			"recursive":               recursive,
			"force":                   force,
			"deleted_children_count":  len(childSummaries),
			"deleted_snapshots_count": len(snapSummaries),
		},
	}, nil
}

func executeDeleteDataset(ctx context.Context, client *truenas.Client, _ map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if _, err := callPlan(ctx, client, plan); err != nil {
		return "", fmt.Errorf("failed to delete dataset %q: %w", plan.TargetName, err)
	}
	dsType, _ := plan.Result["type"].(string)
	recursive, _ := plan.Result["recursive"].(bool)
	force, _ := plan.Result["force"].(bool)
	childCount, _ := plan.Result["deleted_children_count"].(int)
	snapCount, _ := plan.Result["deleted_snapshots_count"].(int)

	resp := map[string]interface{}{
		"deleted":                 true,
		"name":                    plan.TargetName,
		"type":                    dsType,
		"recursive":               recursive,
		"force":                   force,
		"deleted_children_count":  childCount,
		"deleted_snapshots_count": snapCount,
		"message":                 fmt.Sprintf("Deleted dataset %q.", plan.TargetName),
	}
	return marshalJSON(resp)
}

func summarizeNames(names []string, limit int) string {
	if len(names) <= limit {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s, and %d more", strings.Join(names[:limit], ", "), len(names)-limit)
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// --- update_dataset ---

var datasetUpdateStringProps = []string{
	"comments",
	"compression",
	"sync",
	"atime",
	"readonly",
	"exec",
	"deduplication",
	"checksum",
	"snapdir",
	"recordsize",
	"aclmode",
	"acltype",
}

var datasetUpdateSizeProps = []string{
	"quota",
	"refquota",
	"reservation",
	"refreservation",
	"volsize",
}

var datasetFilesystemOnlyProps = map[string]bool{
	"atime":      true,
	"exec":       true,
	"snapdir":    true,
	"recordsize": true,
	"aclmode":    true,
	"acltype":    true,
	"quota":      true,
	"refquota":   true,
}

func (r *Registry) handleUpdateDataset(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := planUpdateDataset(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		return plan.marshalDryRun()
	}
	return executeUpdateDataset(ctx, client, args, plan)
}

func extractZFSPropDisplay(v interface{}) (val, source string) {
	switch m := v.(type) {
	case map[string]interface{}:
		if s, ok := m["value"].(string); ok {
			val = s
		} else if s, ok := m["rawvalue"].(string); ok {
			val = s
		}
		if src, ok := m["source"].(string); ok {
			source = src
		}
	case string:
		val = m
	}
	return val, source
}

func formatPropCurrent(val, source string) string {
	if val == "" {
		val = "(unset)"
	}
	if source != "" {
		return fmt.Sprintf("%s (%s)", val, source)
	}
	return val
}

func planUpdateDataset(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	name, _ := args["name"].(string)
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("dataset name is required")
	}
	if strings.TrimSpace(name) != name {
		return nil, fmt.Errorf("dataset name must not have leading or trailing whitespace")
	}
	if !strings.Contains(name, "/") {
		return nil, fmt.Errorf("cannot update pool root dataset %q; specify a child dataset path (<pool>/<dataset>)", name)
	}
	if err := validateDatasetName(name); err != nil {
		return nil, err
	}

	hasAnyProp := false
	for _, k := range datasetUpdateStringProps {
		if _, ok := args[k]; ok {
			hasAnyProp = true
			break
		}
	}
	if !hasAnyProp {
		for _, k := range datasetUpdateSizeProps {
			if _, ok := args[k]; ok {
				hasAnyProp = true
				break
			}
		}
	}
	if !hasAnyProp {
		return nil, fmt.Errorf("provide at least one dataset property to update")
	}

	liveBootPool, err := queryBootPoolName(ctx, client)
	if err != nil {
		return nil, err
	}
	sysds, err := querySystemDatasetConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	docker, err := queryDockerConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	if err := checkProtectedDataset(name, liveBootPool, sysds, docker, "update"); err != nil {
		return nil, err
	}

	raw, err := client.Call(ctx, "pool.dataset.query",
		[]interface{}{[]interface{}{"name", "=", name}},
		map[string]interface{}{"extra": map[string]interface{}{"retrieve_children": false}},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query dataset %q: %w", name, err)
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("unexpected pool.dataset.query result")
	}
	var row map[string]interface{}
	for _, r := range rows {
		if rn, _ := r["name"].(string); rn == name {
			row = r
			break
		}
	}
	if row == nil {
		return nil, fmt.Errorf("dataset %q not found", truncateErrValue(name))
	}

	dsType, _ := row["type"].(string)
	if locked, _ := row["locked"].(bool); locked {
		return nil, fmt.Errorf("dataset %q is locked; unlock it before updating properties", name)
	}

	payload := map[string]interface{}{}
	currentProps := map[string]interface{}{}
	changes := make([]map[string]interface{}, 0)
	var facts []string
	var warnings []string

	for _, key := range datasetUpdateStringProps {
		rawVal, ok := args[key]
		if !ok {
			continue
		}
		if dsType == "VOLUME" && datasetFilesystemOnlyProps[key] {
			return nil, fmt.Errorf("property %q applies only to FILESYSTEM datasets, not VOLUME %q", key, name)
		}
		newVal, _ := rawVal.(string)
		curVal, curSrc := extractZFSPropDisplay(row[key])

		// Determine if this actually changes anything.
		if newVal == "INHERIT" {
			if strings.EqualFold(curSrc, "INHERITED") || strings.EqualFold(curSrc, "DEFAULT") {
				continue
			}
		} else if key == "comments" {
			if curVal == newVal && (curSrc == "LOCAL" || (newVal == "" && curSrc == "")) {
				continue
			}
		} else {
			if strings.EqualFold(curVal, newVal) && strings.EqualFold(curSrc, "LOCAL") {
				continue
			}
		}

		payload[key] = newVal
		curDisplay := formatPropCurrent(curVal, curSrc)
		currentProps[key] = curDisplay
		changes = append(changes, map[string]interface{}{
			"property": key,
			"current":  curDisplay,
			"new":      newVal,
		})
		facts = append(facts, confirmFact(key, fmt.Sprintf("%s -> %s", curDisplay, newVal)))

		switch key {
		case "sync":
			if newVal == "DISABLED" {
				warnings = append(warnings, "sync=DISABLED ignores synchronous write requests and can lose recent data on power failure or crash.")
			}
		case "readonly":
			if newVal == "ON" {
				warnings = append(warnings, "readonly=ON will block all writes to this dataset.")
			}
		case "deduplication":
			if newVal == "ON" || newVal == "VERIFY" {
				warnings = append(warnings, "deduplication="+newVal+" can require roughly 5 GiB of RAM per TiB of deduplicated data.")
			}
		case "checksum":
			if newVal == "OFF" {
				warnings = append(warnings, "checksum=OFF disables ZFS data integrity verification for new writes.")
			} else if newVal == "FLETCHER2" {
				warnings = append(warnings, "checksum=FLETCHER2 is a weak legacy checksum with poor error detection; prefer FLETCHER4, SHA256, or BLAKE3.")
			}
		case "acltype":
			warnings = append(warnings, "Changing acltype can alter how existing permissions are interpreted and may adjust aclmode/aclinherit.")
		}
	}

	for _, key := range datasetUpdateSizeProps {
		rawVal, ok := args[key]
		if !ok {
			continue
		}
		if key == "volsize" && dsType != "VOLUME" {
			return nil, fmt.Errorf("property %q applies only to VOLUME (zvol) datasets, not %s %q", key, orDefault(dsType, "FILESYSTEM"), name)
		}
		if dsType == "VOLUME" && datasetFilesystemOnlyProps[key] {
			return nil, fmt.Errorf("property %q applies only to FILESYSTEM datasets, not VOLUME %q", key, name)
		}
		newBytes, ok := extractZFSInt64(rawVal)
		if !ok || newBytes < 0 {
			return nil, fmt.Errorf("property %q must be a non-negative integer byte count", key)
		}
		if (key == "quota" || key == "refquota") && newBytes > 0 && newBytes < minDatasetQuotaBytes {
			return nil, fmt.Errorf("property %q must be 0 (unlimited) or at least 1 GiB (%d bytes)", key, minDatasetQuotaBytes)
		}

		curBytes, _ := extractZFSInt64(row[key])
		if key == "volsize" && curBytes > 0 && newBytes < curBytes {
			return nil, fmt.Errorf("shrinking zvol %q from %s (%d bytes) to %s (%d bytes) is not supported",
				name, formatBytes(curBytes), curBytes, formatBytes(newBytes), newBytes)
		}
		if newBytes == curBytes {
			continue
		}

		payload[key] = newBytes
		curDisp := fmt.Sprintf("%s (%d bytes)", formatBytes(curBytes), curBytes)
		newDisp := fmt.Sprintf("%s (%d bytes)", formatBytes(newBytes), newBytes)
		if curBytes == 0 && key != "volsize" {
			curDisp = "unlimited (0)"
		}
		if newBytes == 0 && key != "volsize" {
			newDisp = "unlimited (0)"
		}
		if (key == "reservation" || key == "refreservation") && newBytes > curBytes {
			avail, ok := extractZFSInt64(row["available"])
			if !ok || avail < 0 {
				warnings = append(warnings, fmt.Sprintf("%s=%s: the free space on this pool could not be read; a large reservation can leave other datasets out of space.", key, formatBytes(newBytes)))
			} else {
				usedKey := "used"
				if key == "refreservation" {
					usedKey = "usedbydataset"
				}
				usedForProp, _ := extractZFSInt64(row[usedKey])
				if usedForProp < 0 {
					usedForProp = 0
				}
				base := curBytes
				if usedForProp > base {
					base = usedForProp
				}
				// ZFS clamps available to refquota - referenced, but its own
				// reservation checks ignore that clamp, so only refuse when no
				// refquota is in effect.
				effRefQuota, _ := extractZFSInt64(row["refquota"])
				if rq, ok := payload["refquota"].(int64); ok {
					effRefQuota = rq
				}
				if effRefQuota <= 0 && base <= math.MaxInt64-avail && newBytes > base+avail {
					return nil, fmt.Errorf(
						"%s=%s exceeds the available space for dataset %q (%s available; maximum %s)",
						key, formatBytes(newBytes), name, formatBytes(avail), formatBytes(base+avail),
					)
				}
				if newBytes-curBytes > avail/2 {
					warnings = append(warnings, fmt.Sprintf("%s=%s reserves more than half of the %s still free to this dataset; other datasets on the pool can run out of space.", key, formatBytes(newBytes), formatBytes(avail)))
				}
			}
		}
		currentProps[key] = curBytes
		changes = append(changes, map[string]interface{}{
			"property": key,
			"current":  curDisp,
			"new":      newDisp,
		})
		facts = append(facts, confirmFact(key, fmt.Sprintf("%s -> %s", curDisp, newDisp)))
	}

	if len(payload) == 0 {
		return nil, fmt.Errorf("no changes requested for dataset %q: supplied values match current configuration", name)
	}

	_, quotaChanged := payload["quota"]
	_, refquotaChanged := payload["refquota"]
	if quotaChanged || refquotaChanged {
		effQuota, _ := extractZFSInt64(row["quota"])
		if q, ok := payload["quota"].(int64); ok {
			effQuota = q
		}
		effRefQuota, _ := extractZFSInt64(row["refquota"])
		if rq, ok := payload["refquota"].(int64); ok {
			effRefQuota = rq
		}
		if effQuota > 0 && effRefQuota > 0 && effQuota < effRefQuota {
			warnings = append(warnings, fmt.Sprintf(
				"quota (%s) is below refquota (%s); quota applies to the dataset and its children, so the higher refquota has no effect.",
				formatBytes(effQuota), formatBytes(effRefQuota),
			))
		}
	}

	var consumers []string
	for _, k := range []string{"readonly", "exec", "acltype", "aclmode"} {
		if _, ok := payload[k]; ok {
			if consumers, err = parseAttachments(client.Call(ctx, "pool.dataset.attachments", name)); err != nil {
				return nil, err
			}
			if len(consumers) > 0 {
				warnings = append(warnings, fmt.Sprintf("Changing readonly, exec, acltype or aclmode affects what uses dataset %q: %s.", name, strings.Join(consumers, "; ")))
			}
			break
		}
	}

	headline := fmt.Sprintf("Update dataset %q (%d property change(s))", name, len(changes))
	allFacts := append([]string{
		confirmFact("dataset", name),
		confirmFact("type", orDefault(dsType, "UNKNOWN")),
	}, facts...)

	actions := make([]PlannedAction, 0, len(changes))
	for i, ch := range changes {
		actions = append(actions, PlannedAction{
			Step:        i + 1,
			Description: fmt.Sprintf("Set %s: %v -> %v", ch["property"], ch["current"], ch["new"]),
			Operation:   "update",
			Target:      name,
		})
	}

	currentState := map[string]interface{}{
		"name":    name,
		"type":    dsType,
		"current": currentProps,
		"changes": changes,
	}
	bind := map[string]interface{}{
		"name":      name,
		"type":      dsType,
		"current":   currentProps,
		"payload":   payload,
		"consumers": nonNilStrings(consumers),
	}

	return &writePlan{
		Tool:           "update_dataset",
		Method:         poolDatasetUpdateMethod,
		CallParams:     []interface{}{name, payload},
		ParamNames:     []string{"id", "data"},
		Description:    headline,
		Operation:      "update",
		CurrentState:   currentState,
		Actions:        actions,
		Warnings:       warnings,
		Bind:           bind,
		TargetName:     name,
		ConfirmSummary: newConfirmSummary(headline, allFacts...),
		Result: map[string]interface{}{
			"type":    dsType,
			"changes": changes,
		},
	}, nil
}

func executeUpdateDataset(ctx context.Context, client *truenas.Client, _ map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if _, err := callPlan(ctx, client, plan); err != nil {
		return "", fmt.Errorf("failed to update dataset %q: %w", plan.TargetName, err)
	}
	dsType, _ := plan.Result["type"].(string)
	changes, _ := plan.Result["changes"].([]map[string]interface{})
	resp := map[string]interface{}{
		"updated": true,
		"name":    plan.TargetName,
		"type":    dsType,
		"changes": changes,
		"message": fmt.Sprintf("Updated %d property change(s) on dataset %q.", len(changes), plan.TargetName),
	}
	return marshalJSON(resp)
}
