package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/tasks"
	"github.com/truenas/truenas-mcp/truenas"
)

const poolExportMethod = "pool.export"

var (
	poolExportJobWait = 30 * time.Second
	poolExportJobPoll = 500 * time.Millisecond
)

const poolExportTaskTTL = 30 * time.Minute

func (r *Registry) registerPoolExportTools() {
	r.tools["export_pool"] = Tool{
		Definition: mcp.Tool{
			Name: "export_pool",
			Description: "Export (disconnect) a ZFS storage pool using pool.export, with an optional separate destroy=true opt-in to wipe all data on the pool's disks. " +
				"Defaults to a dry-run preview listing the pool's datasets/zvols and every service consumer referencing the pool (SMB/NFS shares, apps / Apps pool, VMs, iSCSI extents, NVMe-oF namespaces). " +
				"destroy, cascade, and restart_services are separate explicit opt-ins (all false by default). " +
				"Always refuses the boot pool and the pool holding the TrueNAS system dataset. Use dry_run=true to preview without requesting confirmation.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]interface{}{
					"pool": map[string]interface{}{
						"type":        "string",
						"description": "Name of the ZFS pool to export (e.g., 'tank'). Boot pool and system-dataset pool are always refused.",
					},
					"destroy": map[string]interface{}{
						"type":        "boolean",
						"description": "Permanently wipe/destroy all data on the pool's disks (default: false). When false, the pool is exported intact for later re-import.",
						"default":     false,
					},
					"cascade": map[string]interface{}{
						"type":        "boolean",
						"description": "Delete TrueNAS configuration items (such as shares) associated with this pool (default: false).",
						"default":     false,
					},
					"restart_services": map[string]interface{}{
						"type":        "boolean",
						"description": "Restart services that hold open files on this pool (default: false).",
						"default":     false,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Preview what uses the pool and what would happen without executing (default: false).",
						"default":     false,
					},
				},
				"required": []string{"pool"},
			},
		},
		Handler: r.handleExportPool,
		Plan:    planExportPool,
		Execute: r.executeExportPool,
	}
}

func (r *Registry) handleExportPool(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := planExportPool(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, ok := args["dry_run"].(bool); ok && dryRun {
		return plan.marshalDryRun()
	}
	return r.executeExportPool(ctx, client, args, plan)
}

func planExportPool(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	poolName, _ := args["pool"].(string)
	poolName = strings.TrimSpace(poolName)
	if poolName == "" {
		return nil, fmt.Errorf("pool name is required")
	}
	if strings.Contains(poolName, "/") || datasetNameInvalidChars.MatchString(poolName) {
		return nil, fmt.Errorf("invalid pool name %q", poolName)
	}

	destroy, _ := args["destroy"].(bool)
	cascade, _ := args["cascade"].(bool)
	restartServices, _ := args["restart_services"].(bool)

	liveBootPool, err := queryBootPoolName(ctx, client)
	if err != nil {
		return nil, err
	}
	if isBootPoolName(poolName, liveBootPool) {
		return nil, fmt.Errorf("cannot export boot pool %q", poolName)
	}

	sysds, err := querySystemDatasetConfig(ctx, client)
	if err != nil {
		return nil, err
	}
	if sysds.Pool == poolName || strings.HasPrefix(sysds.Basename, poolName+"/") {
		return nil, fmt.Errorf("cannot export pool %q: it holds the TrueNAS system dataset (%s); move the system dataset to another pool first",
			poolName, orDefault(sysds.Basename, poolName+"/.system"))
	}

	docker, err := queryDockerConfig(ctx, client)
	if err != nil {
		return nil, err
	}

	// Look up the pool.
	raw, err := client.Call(ctx, "pool.query", []interface{}{[]interface{}{"name", "=", poolName}})
	if err != nil {
		return nil, fmt.Errorf("failed to query pool %q: %w", poolName, err)
	}
	var pools []map[string]interface{}
	if err := json.Unmarshal(raw, &pools); err != nil {
		return nil, fmt.Errorf("unexpected pool.query result")
	}
	var poolRow map[string]interface{}
	for _, p := range pools {
		if pn, _ := p["name"].(string); pn == poolName {
			poolRow = p
			break
		}
	}
	if poolRow == nil {
		return nil, fmt.Errorf("pool %q not found", poolName)
	}
	poolID, ok := extractZFSInt64(poolRow["id"])
	if !ok || poolID <= 0 {
		return nil, fmt.Errorf("pool %q has no valid numeric id in pool.query", poolName)
	}
	poolGUID, _ := poolRow["guid"].(string)
	poolStatus, _ := poolRow["status"].(string)
	poolHealthy, _ := poolRow["healthy"].(bool)
	poolPath, _ := poolRow["path"].(string)
	if poolPath == "" {
		poolPath = "/mnt/" + poolName
	}

	// List all datasets and zvols on the pool.
	dsRaw, err := client.Call(ctx, "pool.dataset.query",
		[]interface{}{[]interface{}{"name", "^", poolName}},
		map[string]interface{}{"extra": map[string]interface{}{"retrieve_children": false}},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query datasets on pool %q: %w", poolName, err)
	}
	var dsRows []map[string]interface{}
	if err := json.Unmarshal(dsRaw, &dsRows); err != nil {
		return nil, fmt.Errorf("unexpected pool.dataset.query result")
	}

	var matchedDS []map[string]interface{}
	for _, row := range dsRows {
		rn, _ := row["name"].(string)
		if rn == poolName || strings.HasPrefix(rn, poolName+"/") {
			matchedDS = append(matchedDS, row)
		}
	}
	sort.Slice(matchedDS, func(i, j int) bool {
		ni, _ := matchedDS[i]["name"].(string)
		nj, _ := matchedDS[j]["name"].(string)
		return ni < nj
	})

	datasetNames := map[string]bool{poolName: true}
	mountpoints := []string{poolPath}
	dsSummaries := make([]map[string]interface{}, 0, len(matchedDS))
	dsBind := make([]map[string]interface{}, 0, len(matchedDS))
	for _, row := range matchedDS {
		rn, _ := row["name"].(string)
		rt, _ := row["type"].(string)
		datasetNames[rn] = true
		if mp, _ := row["mountpoint"].(string); strings.HasPrefix(mp, "/") {
			mountpoints = appendUniqueStr(mountpoints, mp)
		}
		usedBytes, _ := extractZFSInt64(row["used"])
		dsSummaries = append(dsSummaries, map[string]interface{}{
			"name":       rn,
			"type":       rt,
			"used":       usedBytes,
			"used_human": formatBytes(usedBytes),
		})
		dsBind = append(dsBind, map[string]interface{}{
			"name": rn,
			"type": rt,
		})
	}

	consumers, err := findStorageConsumers(ctx, client, datasetNames, mountpoints, poolName)
	if err != nil {
		return nil, err
	}
	if docker.Pool == poolName || strings.HasPrefix(docker.Dataset, poolName+"/") {
		consumers.AppsPool = fmt.Sprintf("Apps pool (docker.pool=%s, dataset=%s)", orDefault(docker.Pool, poolName), orDefault(docker.Dataset, poolName+"/ix-apps"))
	}
	allConsumers := consumers.all()

	var warnings []string
	if destroy {
		warnings = append(warnings, fmt.Sprintf("destroy=true: permanently wipes all data on every disk in pool %q. The pool CANNOT be re-imported afterwards.", poolName))
	} else {
		warnings = append(warnings, fmt.Sprintf("Exports pool %q; data remains on disks for later re-import, and all datasets on the pool become unavailable until re-imported.", poolName))
	}
	if consumers.AppsPool != "" {
		warnings = append(warnings, fmt.Sprintf("Pool %q is configured as the TrueNAS Apps pool (%s).", poolName, consumers.AppsPool))
	}
	if len(allConsumers) > 0 {
		warnings = append(warnings, fmt.Sprintf("Pool %q is referenced by %d consumer(s): %s.", poolName, len(allConsumers), summarizeNames(allConsumers, 6)))
	}
	if cascade {
		warnings = append(warnings, "cascade=true will delete TrueNAS configuration items (such as shares) associated with this pool.")
	}
	if restartServices {
		warnings = append(warnings, "restart_services=true will restart services holding open files on this pool.")
	}

	actions := []PlannedAction{
		{
			Step:        1,
			Description: fmt.Sprintf("Export pool %q (id %d, destroy=%v, cascade=%v, restart_services=%v)", poolName, poolID, destroy, cascade, restartServices),
			Operation:   "export",
			Target:      poolName,
		},
	}

	headline := fmt.Sprintf("Export pool %q (%d dataset(s), keep data on disks)", poolName, len(dsSummaries))
	if destroy {
		headline = fmt.Sprintf("Export and DESTROY pool %q (wipes all data on disks, %d dataset(s))", poolName, len(dsSummaries))
	}

	shareCount := len(consumers.SMBShares) + len(consumers.NFSShares)
	appsSummary := fmt.Sprintf("%d", len(consumers.Apps))
	if consumers.AppsPool != "" {
		appsSummary += " (configured as Apps pool)"
	}
	blockCount := len(consumers.ISCSI) + len(consumers.NVMeOF)

	facts := []string{
		confirmFact("pool", poolName),
		confirmFact("pool id", fmt.Sprintf("%d", poolID)),
		confirmFact("status", orDefault(poolStatus, "UNKNOWN")),
		confirmBoolFact("destroy", destroy),
		confirmBoolFact("cascade", cascade),
		confirmBoolFact("restart_services", restartServices),
		confirmFact("datasets", fmt.Sprintf("%d", len(dsSummaries))),
		confirmFact("shares", fmt.Sprintf("%d", shareCount)),
		confirmFact("apps", appsSummary),
		confirmFact("VMs", fmt.Sprintf("%d", len(consumers.VMs))),
		confirmFact("iSCSI/NVMe-oF", fmt.Sprintf("%d", blockCount)),
	}

	currentState := map[string]interface{}{
		"id":             poolID,
		"name":           poolName,
		"guid":           poolGUID,
		"status":         poolStatus,
		"healthy":        poolHealthy,
		"path":           poolPath,
		"dataset_count":  len(dsSummaries),
		"datasets":       dsSummaries,
		"consumer_count": len(allConsumers),
		"consumers":      consumers.previewMap(),
	}

	bind := map[string]interface{}{
		"id":               poolID,
		"name":             poolName,
		"guid":             poolGUID,
		"status":           poolStatus,
		"destroy":          destroy,
		"cascade":          cascade,
		"restart_services": restartServices,
		"datasets":         dsBind,
		"consumers":        nonNilStrings(allConsumers),
	}

	return &writePlan{
		Tool:   "export_pool",
		Method: poolExportMethod,
		CallParams: []interface{}{poolID, map[string]interface{}{
			"cascade":          cascade,
			"restart_services": restartServices,
			"destroy":          destroy,
		}},
		ParamNames:     []string{"id", "options"},
		Description:    headline,
		Operation:      "export",
		CurrentState:   currentState,
		Actions:        actions,
		Warnings:       warnings,
		Bind:           bind,
		TargetName:     poolName,
		ConfirmSummary: newConfirmSummary(headline, facts...),
		Result: map[string]interface{}{
			"id":               poolID,
			"destroy":          destroy,
			"cascade":          cascade,
			"restart_services": restartServices,
		},
	}, nil
}

func (r *Registry) executeExportPool(ctx context.Context, client *truenas.Client, args map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	poolName := plan.TargetName
	poolID, _ := plan.Result["id"].(int64)
	destroy, _ := plan.Result["destroy"].(bool)
	cascade, _ := plan.Result["cascade"].(bool)
	restartServices, _ := plan.Result["restart_services"].(bool)

	raw, err := callPlan(ctx, client, plan)
	if err != nil {
		return "", fmt.Errorf("failed to export pool %q: %w; check query_pools and query_jobs before retrying", poolName, err)
	}
	jobID, err := parseJobID(raw)
	if err != nil {
		return "", fmt.Errorf("pool.export returned no job id for pool %q; check query_pools and query_jobs before retrying", poolName)
	}

	response := map[string]interface{}{
		"pool":             poolName,
		"id":               poolID,
		"job_id":           jobID,
		"destroy":          destroy,
		"cascade":          cascade,
		"restart_services": restartServices,
	}

	job, waitErr := waitForPoolExportJob(ctx, client, jobID, poolExportJobWait, poolExportJobPoll)
	if job == nil {
		msg := fmt.Sprintf("TrueNAS accepted pool export for %q (job %d), but the job did not finish", poolName, jobID)
		if waitErr != nil {
			msg += ": " + boundedErr(waitErr)
		} else {
			msg += fmt.Sprintf(" within %s", poolExportJobWait)
		}
		var lost *serviceJobLostError
		if errors.As(waitErr, &lost) {
			response["exported"] = false
			response["status"] = "unknown"
			response["message"] = msg + ". Check query_pools before retrying"
			return marshalJSON(response)
		}
		response["exported"] = false
		response["status"] = "running"
		if r.taskManager != nil && ctx.Err() == nil {
			task, taskErr := r.taskManager.CreateJobTask(ctx, "export_pool", args, jobID, poolExportTaskTTL, tasks.WithExpectedMethod(poolExportMethod))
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
		errMsg, _ := job["error"].(string)
		if errMsg != "" {
			return "", fmt.Errorf("pool.export job %d for pool %q ended with state %s: %s", jobID, poolName, state, errMsg)
		}
		return "", fmt.Errorf("pool.export job %d for pool %q ended with state %s", jobID, poolName, state)
	}

	response["exported"] = true
	response["destroyed"] = destroy
	if destroy {
		response["message"] = fmt.Sprintf("Exported and destroyed pool %q (job %d).", poolName, jobID)
	} else {
		response["message"] = fmt.Sprintf("Exported pool %q (job %d). Data remains on the disks for later re-import.", poolName, jobID)
	}
	return marshalJSON(response)
}

func waitForPoolExportJob(ctx context.Context, client *truenas.Client, jobID int, wait, every time.Duration) (map[string]interface{}, error) {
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
			if m, _ := job["method"].(string); m != poolExportMethod {
				return nil, jobLost("job %d is not a %s job (TrueNAS may have restarted)", jobID, poolExportMethod)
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
