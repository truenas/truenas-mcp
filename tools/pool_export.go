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
			Description: "Export (disconnect) a ZFS storage pool using pool.export. The data stays on the disks for a later re-import; this tool never destroys a pool. " +
				"Defaults to a preview listing the pool's datasets/zvols and everything pool.attachments reports (shares, iSCSI/NVMe-oF, snapshot/replication/cloud sync/rsync/cloud backup tasks, running VMs and apps, Incus or containers, the Apps pool). " +
				"Without cascade those are disabled until re-import; with cascade=true they are deleted and the Apps pool is unset. Processes holding files open on the pool are terminated. " +
				"cascade and restart_services are separate explicit opt-ins (both false by default). " +
				"Always refuses the boot pool and the pool holding the TrueNAS system dataset. Use dry_run=true to preview without requesting confirmation.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]interface{}{
					"pool": map[string]interface{}{
						"type":        "string",
						"description": "Name of the ZFS pool to export (e.g., 'tank'). Boot pool and system-dataset pool are always refused.",
					},
					"cascade": map[string]interface{}{
						"type":        "boolean",
						"description": "Delete everything pool.attachments lists for this pool (shares, tasks, iSCSI/NVMe-oF, ...) and unset the Apps pool if it is this pool, instead of disabling them until re-import (default: false).",
						"default":     false,
					},
					"restart_services": map[string]interface{}{
						"type":        "boolean",
						"description": "Restart services that hold open files on this pool instead of only terminating their processes (default: false).",
						"default":     false,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Only preview what uses the pool and what would happen. Omitting it also only previews unless a valid confirmation_token is supplied.",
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
	sort.Slice(dsRows, func(i, j int) bool {
		ni, _ := dsRows[i]["name"].(string)
		nj, _ := dsRows[j]["name"].(string)
		return ni < nj
	})
	dsSummaries := []map[string]interface{}{}
	dsBind := []map[string]interface{}{}
	for _, row := range dsRows {
		rn, _ := row["name"].(string)
		if rn != poolName && !strings.HasPrefix(rn, poolName+"/") {
			continue
		}
		rt, _ := row["type"].(string)
		usedBytes, _ := extractZFSInt64(row["used"])
		dsSummaries = append(dsSummaries, map[string]interface{}{"name": rn, "type": rt, "used": usedBytes, "used_human": formatBytes(usedBytes)})
		dsBind = append(dsBind, map[string]interface{}{"name": rn, "type": rt, "identity": datasetIdentity(row)})
	}

	// Exactly what pool.export disables (or, with cascade, deletes).
	attachments, err := parseAttachments(client.Call(ctx, "pool.attachments", poolID))
	if err != nil {
		return nil, err
	}
	appsPool := docker.Pool == poolName || strings.HasPrefix(docker.Dataset, poolName+"/")

	warnings := []string{
		fmt.Sprintf("Exports pool %q; data remains on the disks for later re-import, and every dataset on the pool is unavailable until then.", poolName),
		fmt.Sprintf("pool.export terminates every process holding files open on pool %q (restart_services=%v only decides whether the affected services are restarted).", poolName, restartServices),
	}
	if len(attachments) > 0 {
		verb := "disabled until the pool is re-imported"
		if cascade {
			verb = "permanently DELETED from the TrueNAS configuration (cascade=true)"
		}
		warnings = append(warnings, fmt.Sprintf("These %d item(s) using pool %q will be %s: %s.", len(attachments), poolName, verb, strings.Join(attachments, "; ")))
	}
	if appsPool {
		if cascade {
			warnings = append(warnings, fmt.Sprintf("Pool %q is the Apps pool; cascade=true unsets it (docker.update pool=null), so apps stop until an Apps pool is chosen again.", poolName))
		} else {
			warnings = append(warnings, fmt.Sprintf("Pool %q is the Apps pool; the Apps service is stopped until the pool is re-imported.", poolName))
		}
	}

	headline := fmt.Sprintf("Export pool %q (%d dataset(s), %d attachment(s), keep data on disks)", poolName, len(dsSummaries), len(attachments))
	if cascade {
		headline = fmt.Sprintf("Export pool %q and DELETE its %d attachment(s) (%d dataset(s) kept on disks)", poolName, len(attachments), len(dsSummaries))
	}
	facts := []string{
		confirmFact("pool", poolName),
		confirmFact("pool id", fmt.Sprintf("%d", poolID)),
		confirmFact("status", orDefault(poolStatus, "UNKNOWN")),
		confirmBoolFact("cascade", cascade),
		confirmBoolFact("restart_services", restartServices),
		confirmFact("datasets", fmt.Sprintf("%d", len(dsSummaries))),
		confirmFact("attachments", fmt.Sprintf("%d", len(attachments))),
		confirmBoolFact("Apps pool", appsPool),
	}

	return &writePlan{
		Tool:   "export_pool",
		Method: poolExportMethod,
		CallParams: []interface{}{poolID, map[string]interface{}{
			"cascade":          cascade,
			"restart_services": restartServices,
			"destroy":          false,
		}},
		ParamNames:  []string{"id", "options"},
		Description: headline,
		Operation:   "export",
		CurrentState: map[string]interface{}{
			"id": poolID, "name": poolName, "guid": poolGUID, "status": poolStatus, "healthy": poolHealthy,
			"dataset_count": len(dsSummaries), "datasets": dsSummaries,
			"attachments": attachments, "apps_pool": appsPool,
		},
		Actions: []PlannedAction{{
			Step:        1,
			Description: fmt.Sprintf("Export pool %q (id %d, cascade=%v, restart_services=%v)", poolName, poolID, cascade, restartServices),
			Operation:   "export",
			Target:      poolName,
		}},
		Warnings: warnings,
		Bind: map[string]interface{}{
			"id": poolID, "name": poolName, "guid": poolGUID, "status": poolStatus,
			"cascade": cascade, "restart_services": restartServices,
			"datasets": dsBind, "attachments": attachments, "apps_pool": appsPool,
		},
		TargetName:     poolName,
		ConfirmSummary: newConfirmSummary(headline, facts...),
		Result:         map[string]interface{}{"id": poolID, "cascade": cascade, "restart_services": restartServices},
	}, nil
}

func (r *Registry) executeExportPool(ctx context.Context, client *truenas.Client, args map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	poolName := plan.TargetName
	poolID, _ := plan.Result["id"].(int64)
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
		"cascade":          cascade,
		"restart_services": restartServices,
	}

	job, waitErr := waitForPoolJob(ctx, client, poolExportMethod, jobID, poolExportJobWait, poolExportJobPoll)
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
	response["message"] = fmt.Sprintf("Exported pool %q (job %d). Data remains on the disks for later re-import.", poolName, jobID)
	return marshalJSON(response)
}
