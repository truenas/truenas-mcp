package tools

import (
	"context"
	"encoding/json"
	"fmt"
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
				"and datasets in use by SMB/NFS shares, VMs, apps, iSCSI extents, or NVMe-oF namespaces, naming every consumer. Use dry_run=true to preview without requesting confirmation.",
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
						"description": "Preview what would be deleted without executing (default: false).",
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
				"Refuses pool root datasets, boot pool / system / ix-apps / hidden datasets, locked datasets, shrinking a zvol, and immutable or high-risk settings such as encryption or casesensitivity. Use dry_run=true to preview.",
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
						"description": "Preview the property changes without applying them (default: false).",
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

type storageConsumers struct {
	SMBShares []string
	NFSShares []string
	VMs       []string
	Apps      []string
	AppsPool  string
	ISCSI     []string
	NVMeOF    []string
}

func (c *storageConsumers) all() []string {
	var out []string
	if c.AppsPool != "" {
		out = append(out, c.AppsPool)
	}
	out = append(out, c.SMBShares...)
	out = append(out, c.NFSShares...)
	out = append(out, c.VMs...)
	out = append(out, c.Apps...)
	out = append(out, c.ISCSI...)
	out = append(out, c.NVMeOF...)
	sort.Strings(out)
	return out
}

func (c *storageConsumers) previewMap() map[string]interface{} {
	m := map[string]interface{}{
		"smb_shares":       nonNilStrings(c.SMBShares),
		"nfs_shares":       nonNilStrings(c.NFSShares),
		"vms":              nonNilStrings(c.VMs),
		"apps":             nonNilStrings(c.Apps),
		"iscsi_extents":    nonNilStrings(c.ISCSI),
		"nvmeof_namespaces": nonNilStrings(c.NVMeOF),
	}
	if c.AppsPool != "" {
		m["apps_pool"] = c.AppsPool
	}
	return m
}

func appendUniqueStr(dst []string, s string) []string {
	for _, existing := range dst {
		if existing == s {
			return dst
		}
	}
	return append(dst, s)
}

// findStorageConsumers checks SMB shares, NFS shares, VMs, installed apps,
// iSCSI extents, and NVMe-oF namespaces referencing any dataset in datasets,
// any mountpoint in mountpoints, or (when poolScope != "") the whole pool.
// Every query fails closed so active usage is never silently missed.
func findStorageConsumers(ctx context.Context, client *truenas.Client, datasets map[string]bool, mountpoints []string, poolScope string) (*storageConsumers, error) {
	out := &storageConsumers{}

	zvolHit := func(zn string) bool {
		if zn == "" {
			return false
		}
		if datasets[zn] {
			return true
		}
		if poolScope != "" && (zn == poolScope || strings.HasPrefix(zn, poolScope+"/")) {
			return true
		}
		return false
	}

	// 1. SMB shares
	raw, err := client.Call(ctx, "sharing.smb.query", []interface{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to check SMB shares: %w", err)
	}
	var smbShares []map[string]interface{}
	if err := json.Unmarshal(raw, &smbShares); err != nil {
		return nil, fmt.Errorf("unexpected sharing.smb.query result")
	}
	for _, sh := range smbShares {
		p, _ := sh["path"].(string)
		if pathMatchesAnyMountpoint(p, mountpoints) {
			name, _ := sh["name"].(string)
			id, _ := extractZFSInt64(sh["id"])
			out.SMBShares = appendUniqueStr(out.SMBShares, fmt.Sprintf("SMB share %q (id %d, path %s)", name, id, p))
		}
	}

	// 2. NFS shares
	raw, err = client.Call(ctx, "sharing.nfs.query", []interface{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to check NFS shares: %w", err)
	}
	var nfsShares []map[string]interface{}
	if err := json.Unmarshal(raw, &nfsShares); err != nil {
		return nil, fmt.Errorf("unexpected sharing.nfs.query result")
	}
	for _, sh := range nfsShares {
		id, _ := extractZFSInt64(sh["id"])
		var paths []string
		if p, ok := sh["path"].(string); ok && p != "" {
			paths = append(paths, p)
		}
		if list, ok := sh["paths"].([]interface{}); ok {
			for _, item := range list {
				if s, ok := item.(string); ok && s != "" {
					paths = append(paths, s)
				}
			}
		}
		for _, p := range paths {
			if pathMatchesAnyMountpoint(p, mountpoints) {
				out.NFSShares = appendUniqueStr(out.NFSShares, fmt.Sprintf("NFS share id %d (path %s)", id, p))
			}
		}
	}

	// 3. VMs (DISK zvols, CDROM/RAW file paths)
	raw, err = client.Call(ctx, "vm.query", []interface{}{}, map[string]interface{}{"select": vmQuerySelect})
	if err != nil {
		return nil, fmt.Errorf("failed to check VMs: %w", err)
	}
	var vms []map[string]interface{}
	if err := json.Unmarshal(raw, &vms); err != nil {
		return nil, fmt.Errorf("unexpected vm.query result")
	}
	for _, vm := range vms {
		vmName, _ := vm["name"].(string)
		vmID, _ := extractZFSInt64(vm["id"])
		devs, _ := vm["devices"].([]interface{})
		for _, d := range devs {
			dm, ok := d.(map[string]interface{})
			if !ok {
				continue
			}
			attrs, _ := dm["attributes"].(map[string]interface{})
			dtype, _ := attrs["dtype"].(string)
			p, _ := attrs["path"].(string)
			if p == "" {
				continue
			}
			if zn, ok := zvolPathToName(p); ok && zvolHit(zn) {
				out.VMs = appendUniqueStr(out.VMs, fmt.Sprintf("VM %q (id %d, %s %s)", vmName, vmID, dtype, p))
				continue
			}
			if pathMatchesAnyMountpoint(p, mountpoints) {
				out.VMs = appendUniqueStr(out.VMs, fmt.Sprintf("VM %q (id %d, %s %s)", vmName, vmID, dtype, p))
			}
		}
	}

	// 4. Installed apps host-path storage
	raw, err = client.Call(ctx, "app.query", []interface{}{}, map[string]interface{}{"select": []string{"name"}})
	if err != nil {
		return nil, fmt.Errorf("failed to check installed apps: %w", err)
	}
	var apps []map[string]interface{}
	if err := json.Unmarshal(raw, &apps); err != nil {
		return nil, fmt.Errorf("unexpected app.query result")
	}
	for _, appRow := range apps {
		appName, _ := appRow["name"].(string)
		if appName == "" {
			continue
		}
		cfgRaw, err := client.Call(ctx, "app.config", appName)
		if err != nil {
			return nil, fmt.Errorf("failed to check app %q storage configuration: %w", appName, err)
		}
		var appCfg map[string]interface{}
		if err := json.Unmarshal(cfgRaw, &appCfg); err != nil {
			return nil, fmt.Errorf("unexpected app.config result for %q", appName)
		}
		for _, hp := range deleteAppHostPathStoragePaths(appCfg) {
			if pathMatchesAnyMountpoint(hp, mountpoints) {
				out.Apps = appendUniqueStr(out.Apps, fmt.Sprintf("app %q (host path %s)", appName, hp))
			}
		}
	}

	// 5. iSCSI extents (both DISK zvols and FILE paths)
	raw, err = client.Call(ctx, "iscsi.extent.query", []interface{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to check iSCSI extents: %w", err)
	}
	var extents []map[string]interface{}
	if err := json.Unmarshal(raw, &extents); err != nil {
		return nil, fmt.Errorf("unexpected iscsi.extent.query result")
	}
	for _, e := range extents {
		name, _ := e["name"].(string)
		id, _ := extractZFSInt64(e["id"])
		matched := false
		for _, key := range []string{"path", "disk"} {
			p, _ := e[key].(string)
			if zn, ok := zvolFromSharePath(p); ok && zvolHit(zn) {
				out.ISCSI = appendUniqueStr(out.ISCSI, fmt.Sprintf("iSCSI extent %q (id %d, zvol %s)", name, id, zn))
				matched = true
				break
			}
		}
		if !matched {
			if p, _ := e["path"].(string); pathMatchesAnyMountpoint(p, mountpoints) {
				out.ISCSI = appendUniqueStr(out.ISCSI, fmt.Sprintf("iSCSI extent %q (id %d, path %s)", name, id, p))
			}
		}
	}

	// 6. NVMe-oF namespaces (ZVOL and FILE)
	raw, err = client.Call(ctx, "nvmet.namespace.query", []interface{}{})
	if err != nil {
		return nil, fmt.Errorf("failed to check NVMe-oF namespaces: %w", err)
	}
	var namespaces []map[string]interface{}
	if err := json.Unmarshal(raw, &namespaces); err != nil {
		return nil, fmt.Errorf("unexpected nvmet.namespace.query result")
	}
	for _, n := range namespaces {
		id, _ := extractZFSInt64(n["id"])
		p, _ := n["device_path"].(string)
		if zn, ok := zvolFromSharePath(p); ok && zvolHit(zn) {
			out.NVMeOF = appendUniqueStr(out.NVMeOF, fmt.Sprintf("NVMe-oF namespace id %d (zvol %s)", id, zn))
		} else if pathMatchesAnyMountpoint(p, mountpoints) {
			out.NVMeOF = appendUniqueStr(out.NVMeOF, fmt.Sprintf("NVMe-oF namespace id %d (path %s)", id, p))
		}
	}

	sort.Strings(out.SMBShares)
	sort.Strings(out.NFSShares)
	sort.Strings(out.VMs)
	sort.Strings(out.Apps)
	sort.Strings(out.ISCSI)
	sort.Strings(out.NVMeOF)
	return out, nil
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
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("dataset name is required")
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
		return nil, fmt.Errorf("dataset %q not found", name)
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
			mountpoints = appendUniqueStr(mountpoints, mp)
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
			"name": cn,
			"type": ct,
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

	// Check active consumers (shares, VMs, apps, iSCSI, NVMe-oF).
	consumers, err := findStorageConsumers(ctx, client, affectedDatasets, mountpoints, "")
	if err != nil {
		return nil, err
	}
	inUse := consumers.all()
	if len(inUse) > 0 {
		blocked = append(blocked, fmt.Sprintf("dataset %q is in use by %s; remove or detach those before deleting",
			name, strings.Join(inUse, "; ")))
	}

	dsType, _ := targetRow["type"].(string)
	mountpoint, _ := targetRow["mountpoint"].(string)
	usedBytes, _ := extractZFSInt64(targetRow["used"])
	usedByDS, _ := extractZFSInt64(targetRow["usedbydataset"])
	usedBySnaps, _ := extractZFSInt64(targetRow["usedbysnapshots"])
	usedByChildren, _ := extractZFSInt64(targetRow["usedbychildren"])
	encrypted, _ := targetRow["encrypted"].(bool)
	locked, _ := targetRow["locked"].(bool)

	currentState := map[string]interface{}{
		"name":                 name,
		"type":                 dsType,
		"mountpoint":           mountpoint,
		"used":                 usedBytes,
		"used_human":           formatBytes(usedBytes),
		"used_by_dataset":      usedByDS,
		"used_by_snapshots":    usedBySnaps,
		"used_by_children":     usedByChildren,
		"encrypted":            encrypted,
		"locked":               locked,
		"child_count":          len(childSummaries),
		"children":             childSummaries,
		"snapshot_count":       len(snapSummaries),
		"snapshots":            snapSummaries,
		"in_use":               nonNilStrings(inUse),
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
			"type":                   dsType,
			"recursive":              recursive,
			"force":                  force,
			"deleted_children_count": len(childSummaries),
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
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("dataset name is required")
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
		return nil, fmt.Errorf("dataset %q not found", name)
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
		"name":    name,
		"type":    dsType,
		"current": currentProps,
		"payload": payload,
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
