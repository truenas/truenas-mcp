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
)

// Access classifies what a tool does to the TrueNAS system.
type Access int

const (
	// Unclassified is the zero value; registered tools must never use it.
	Unclassified Access = iota
	// Read tools only query state.
	Read
	// Write tools change state in a way that is additive or recoverable.
	Write
	// Destructive tools reboot the system, delete data or configuration,
	// cut off users, make one-way changes, interrupt running services, or
	// replace configuration in place. They execute only with a
	// confirmation_token from a preview of the same call
	// (tools/confirm_token.go).
	Destructive
)

func (a Access) String() string {
	switch a {
	case Read:
		return "read"
	case Write:
		return "write"
	case Destructive:
		return "destructive"
	}
	return "unclassified"
}

// Safety is a tool's entry in the central classification table.
type Safety struct {
	Access Access
	// Idempotent reports that repeating a call with the same arguments has
	// no further effect. Read tools are always idempotent.
	Idempotent bool
	// Overwrites marks a write tool that replaces existing state in place.
	// It advertises destructiveHint (MCP: "may perform destructive,
	// non-additive updates") without requiring a confirmation token.
	// Destructive tools always advertise destructiveHint. No tool uses it
	// now: update_app, the only one that did, is destructive.
	Overwrites bool
	// OpenWorld marks a tool that reaches outside the TrueNAS system
	// (upload_file downloads arbitrary URLs); it advertises openWorldHint.
	OpenWorld bool
}

// toolSafety classifies every registered tool. A tool missing from this
// table fails TestEveryToolIsClassified and is treated as destructive at
// runtime. Any tool that deletes data or configuration, interrupts a
// running service, reboots, replaces configuration in place or makes a
// one-way change must be Destructive.
var toolSafety = map[string]Safety{
	// System
	"system_info":        {Access: Read},
	"system_health":      {Access: Read},
	"get_ui_certificate": {Access: Read},
	"check_updates":      {Access: Read},
	"update_status":      {Access: Read},
	"download_update":    {Access: Write},
	"apply_update":       {Access: Destructive},
	"system_reboot":      {Access: Destructive},

	// Boot environments
	"query_boot_environments":      {Access: Read},
	"get_current_boot_environment": {Access: Read},
	"delete_boot_environment":      {Access: Destructive, Idempotent: true},

	// Scrubs
	"query_scrub_schedules": {Access: Read},
	"get_scrub_status":      {Access: Read},
	"create_scrub_schedule": {Access: Write},
	"run_scrub":             {Access: Write},
	"delete_scrub_schedule": {Access: Destructive, Idempotent: true},

	// Replication and periodic snapshot tasks
	"query_replications":   {Access: Read},
	"query_snapshot_tasks": {Access: Read},
	"run_snapshot_task":    {Access: Destructive},
	"run_replication":      {Access: Destructive},

	// Directory services
	"get_directory_service_status": {Access: Read},
	"query_directory_services":     {Access: Read},
	"list_directory_certificates":  {Access: Read},
	"refresh_directory_cache":      {Access: Write, Idempotent: true},
	"configure_directory_service":  {Access: Destructive, Idempotent: true},
	"leave_directory_service":      {Access: Destructive, Idempotent: true},

	// Storage and shares
	"query_pools": {Access: Read},
	// Creating a pool wipes and reformats every selected disk; it executes
	// only after confirmation bound to the pool name, topology and disk state.
	"create_pool":     {Access: Destructive},
	"export_pool":     {Access: Destructive},
	"query_datasets":  {Access: Read},
	"query_snapshots": {Access: Read},
	// Creating a snapshot only adds data, but a recursive one covers every
	// child dataset, so recursive=true needs confirmation (confirmWhen).
	"create_snapshot":     {Access: Write},
	"clone_snapshot":      {Access: Write},
	"hold_snapshot":       {Access: Write, Idempotent: true},
	"release_snapshot":    {Access: Destructive},
	"rollback_snapshot":   {Access: Destructive},
	"delete_snapshot":     {Access: Destructive},
	"query_shares":        {Access: Read},
	"query_iscsi_extents": {Access: Read},
	"query_vms":           {Access: Read},
	"get_vm_guest_ips":    {Access: Read},
	// Creating a VM allocates host RAM/CPUs and can create zvols or expose a
	// display console; power operations can stop, reboot, or forcibly cut
	// power to a running guest; device update/delete and VM delete can
	// change boot order, detach devices, or permanently destroy zvols. All
	// nine execute only after confirmation.
	"create_vm":        {Access: Destructive},
	"start_vm":         {Access: Destructive},
	"stop_vm":          {Access: Destructive},
	"poweroff_vm":      {Access: Destructive},
	"restart_vm":       {Access: Destructive},
	"reset_vm":         {Access: Destructive},
	"update_vm_device": {Access: Destructive},
	"delete_vm_device": {Access: Destructive},
	"delete_vm":        {Access: Destructive},
	// Opening a VM serial console lets keystrokes execute arbitrary commands
	// inside the guest, so opening is destructive and sending/closing are
	// writes (all hidden and refused under --read-only). Reading the screen
	// of an already-opened session is read-only.
	"open_vm_console":      {Access: Destructive},
	"read_vm_console":      {Access: Read},
	"send_vm_console_keys": {Access: Write},
	"close_vm_console":     {Access: Write},
	// Creating a dataset allocates storage (and may create missing ancestor
	// datasets or permanent encryption), so it executes only after
	// confirmation bound to its payload and missing ancestors. Share
	// creation (create_smb_share, create_nfs_share) remains Write because it
	// only adds a reversible share entry without modifying existing shares
	// or data.
	"create_dataset":   {Access: Destructive},
	"update_dataset":   {Access: Destructive, Idempotent: true},
	"delete_dataset":   {Access: Destructive},
	"create_smb_share": {Access: Write},
	"create_nfs_share": {Access: Write},
	// Changing or deleting a share, or replacing its share ACL, can cut
	// clients off or widen access in place, so these execute only after
	// confirmation bound to the share's current settings.
	"update_smb_share":   {Access: Destructive},
	"delete_smb_share":   {Access: Destructive},
	"update_nfs_share":   {Access: Destructive},
	"delete_nfs_share":   {Access: Destructive},
	"set_share_acl":      {Access: Destructive},
	"get_share_acl":      {Access: Read},
	"get_filesystem_acl": {Access: Read},
	"stat_file":          {Access: Read},
	// Replacing a filesystem ACL can lock users out or widen access, and a
	// recursive change rewrites every ACL below the path; it executes only
	// after confirmation bound to the path and its current ACL.
	"set_filesystem_acl":        {Access: Destructive},
	"analyze_capacity":          {Access: Read},
	"get_pool_capacity_details": {Access: Read},
	// Uploading a file writes data onto a dataset, and with overwrite
	// replaces an existing file in place; it executes only after
	// confirmation bound to the source and the target's current state.
	"upload_file": {Access: Destructive, OpenWorld: true},

	// Accounts. The write tools are destructive so that they execute only
	// after confirmation, bound to the account's current settings: a new
	// account can sign in, and an update replaces settings in place.
	"query_users":  {Access: Read},
	"query_groups": {Access: Read},
	"create_user":  {Access: Destructive},
	"update_user":  {Access: Destructive},
	"create_group": {Access: Destructive},
	"update_group": {Access: Destructive},
	"delete_user":  {Access: Destructive},
	"delete_group": {Access: Destructive},

	// Disks and services
	"query_disks":     {Access: Read},
	"get_disk_health": {Access: Read},
	// Taking a disk offline or replacing it reduces a vdev's redundancy
	// or destroys the replacement disk's contents; bringing one online
	// starts a resilver. All three execute only after confirmation bound
	// to the pool topology and the disks involved.
	"offline_disk":   {Access: Destructive},
	"online_disk":    {Access: Destructive},
	"replace_disk":   {Access: Destructive},
	"query_services": {Access: Read},
	// control_service is one tool for every verb, so it takes the class
	// of its most disruptive ones (STOP, RESTART, and RELOAD that falls
	// back to a restart).
	"control_service":     {Access: Destructive},
	"set_service_enabled": {Access: Write, Idempotent: true},

	// Alerts
	"list_alerts":   {Access: Read},
	"dismiss_alert": {Access: Write, Idempotent: true},
	"restore_alert": {Access: Write, Idempotent: true},

	// Metrics
	"get_system_metrics":  {Access: Read},
	"get_network_metrics": {Access: Read},
	"get_disk_metrics":    {Access: Read},
	"get_arc_metrics":     {Access: Read},
	"get_ups_metrics":     {Access: Read},

	// Network configuration. update_network_config applies at once with no
	// rollback; update_network_interface can cut connectivity and is only
	// kept if checked in. Both are destructive. checkin and rollback are
	// the window's two exits and must stay fast, so they take no token.
	"get_network_config":          {Access: Read},
	"query_network_interfaces":    {Access: Read},
	"get_pending_network_changes": {Access: Read},
	"update_network_config":       {Access: Destructive, Idempotent: true},
	"update_network_interface":    {Access: Destructive},
	"checkin_network_changes":     {Access: Write},
	"rollback_network_changes":    {Access: Write},

	// Apps
	"query_apps":              {Access: Read},
	"get_app_config":          {Access: Read},
	"search_app_catalog":      {Access: Read},
	"get_app_catalog_details": {Access: Read},
	"install_app":             {Access: Write},
	"update_app":              {Access: Destructive, Idempotent: true},
	"upgrade_app":             {Access: Destructive},
	"start_app":               {Access: Write, Idempotent: true},
	"stop_app":                {Access: Destructive, Idempotent: true},
	"delete_app":              {Access: Destructive, Idempotent: true},

	// Jobs and local task tracking
	"query_jobs": {Access: Read},
	"tasks_list": {Access: Read},
	"tasks_get":  {Access: Read},
}

// readOnlyDryRunTools are the write and destructive tools that --read-only
// still lists, for dry runs only: a call without dry_run=true is refused
// before anything runs. A tool belongs here only if its dry-run path queries
// the system and never changes it (TestReadOnlyDryRunMakesNoWrites).
var readOnlyDryRunTools = map[string]bool{
	"upgrade_app": true, // dry run: app.query and app.upgrade_summary only
}

// destructiveNote is appended to the description of every destructive tool.
const destructiveNote = " **DESTRUCTIVE: requires confirmation.** If the client supports MCP elicitation, the server asks the user to approve a short preview in the client and executes only if they accept. Otherwise it changes nothing and returns a preview plus a single-use confirmation_token, valid for 5 minutes and only for these exact arguments; after explicit approval, call again with the same arguments plus confirmation_token."

// confirmWhen lists write tools that need the destructive confirmation flow
// only for some arguments. They stay Write in toolSafety (no
// destructiveHint), declare confirmation_token, and CallTool routes a call
// for which the function returns true through callDestructive.
var confirmWhen = map[string]func(args map[string]interface{}) bool{
	// A recursive snapshot covers every child dataset, bound in the token.
	// Any non-boolean recursive value also requires confirmation (fail closed)
	// rather than relying on argument validation running first.
	"create_snapshot": func(args map[string]interface{}) bool {
		v, ok := args["recursive"]
		if !ok {
			return false
		}
		recursive, isBool := v.(bool)
		return !isBool || recursive
	},
}

// needsConfirmation reports whether this call of a tool executes only after
// confirmation: every destructive tool, and confirmWhen tools for the
// arguments that need it.
func needsConfirmation(name string, args map[string]interface{}) bool {
	if safetyOf(name).Access == Destructive {
		return true
	}
	when, ok := confirmWhen[name]
	return ok && when(args)
}

// safetyOf returns a tool's classification, failing closed for tools that
// are missing from the table.
func safetyOf(name string) Safety {
	if s, ok := toolSafety[name]; ok && s.Access != Unclassified {
		return s
	}
	return Safety{Access: Destructive}
}

// Policy restricts which tools the server exposes.
type Policy struct {
	// ReadOnly hides and refuses every write and destructive tool, except
	// that readOnlyDryRunTools stay listed for dry runs only.
	ReadOnly bool
	// Allow, when non-empty, exposes only the named tools.
	Allow []string
	// Deny hides and refuses the named tools.
	Deny []string
	// RequireHumanConfirm refuses destructive tools on clients that did
	// not declare form elicitation, instead of falling back to the
	// confirmation-token flow. Dry runs and --read-only are unchanged.
	RequireHumanConfirm bool
}

// ParseToolList splits a comma-separated tool list, dropping blanks.
func ParseToolList(s string) []string {
	var names []string
	for _, n := range strings.Split(s, ",") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// SetPolicy validates p against the registered tools and applies it.
func (r *Registry) SetPolicy(p Policy) error {
	var unknown, readOnlyConflict []string
	allow := map[string]bool{}
	for _, n := range p.Allow {
		if _, ok := r.tools[n]; !ok {
			unknown = append(unknown, n)
		} else if p.ReadOnly && safetyOf(n).Access != Read && !readOnlyDryRunTools[n] {
			readOnlyConflict = append(readOnlyConflict, n)
		}
		allow[n] = true
	}
	deny := map[string]bool{}
	for _, n := range p.Deny {
		if _, ok := r.tools[n]; !ok {
			unknown = append(unknown, n)
		}
		deny[n] = true
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return fmt.Errorf("unknown tool name(s) in tool list: %s", strings.Join(unknown, ", "))
	}
	if len(readOnlyConflict) > 0 {
		sort.Strings(readOnlyConflict)
		return fmt.Errorf("--allow-tools lists write tool(s) %s, which --read-only disables", strings.Join(readOnlyConflict, ", "))
	}
	r.readOnly, r.allow, r.deny, r.requireHumanConfirm = p.ReadOnly, nil, deny, p.RequireHumanConfirm
	if len(allow) > 0 {
		r.allow = allow
	}
	return nil
}

// checkPolicy reports why a registered tool may not be listed or called.
func (r *Registry) checkPolicy(name string) error {
	switch {
	case r.readOnly && safetyOf(name).Access != Read && !readOnlyDryRunTools[name]:
		return fmt.Errorf("tool %s is disabled: the server is running in read-only mode (--read-only / TRUENAS_MCP_READ_ONLY)", name)
	case r.allow != nil && !r.allow[name]:
		return fmt.Errorf("tool %s is disabled: it is not in --allow-tools / TRUENAS_MCP_ALLOW_TOOLS", name)
	case r.deny[name]:
		return fmt.Errorf("tool %s is disabled by --deny-tools / TRUENAS_MCP_DENY_TOOLS", name)
	}
	return nil
}

// validateSafetyBooleans rejects a dry_run or confirm value that is present
// but is not a JSON boolean (confirm is the pre-token flag that destructive
// tools still accept and ignore). A string such as "true" or a number must not
// fall through to a real write. The error names the argument, never echoes
// the value, and states that nothing was executed.
func validateSafetyBooleans(name string, args map[string]interface{}) error {
	for _, key := range []string{"dry_run", "confirm"} {
		v, present := args[key]
		if !present {
			continue
		}
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("invalid arguments for tool %s: %s must be a JSON boolean (true or false); nothing was executed", name, key)
		}
	}
	return nil
}

// checkReadOnlyDryRun refuses a call to a readOnlyDryRunTools tool in
// read-only mode unless it is an explicit dry run (dry_run is the boolean
// true). It runs before anything else, so a refused call executes nothing.
func (r *Registry) checkReadOnlyDryRun(name string, args map[string]interface{}) error {
	if !r.readOnly || !readOnlyDryRunTools[name] {
		return nil
	}
	if dryRun, _ := args["dry_run"].(bool); dryRun {
		return nil
	}
	return fmt.Errorf("tool %s was NOT executed: the server is running in read-only mode (--read-only / TRUENAS_MCP_READ_ONLY), which allows only dry runs of %s; call it with dry_run=true to preview the change", name, name)
}

// readOnlyDryRunDefinition is how a readOnlyDryRunTools tool is listed in
// read-only mode: dry_run is required and must be true, confirmation_token
// is dropped (read-only mode issues no tokens),
// the description says only dry runs are allowed, and the annotations
// describe what the server will actually do (read only).
func readOnlyDryRunDefinition(def mcp.Tool) mcp.Tool {
	schema := make(map[string]interface{}, len(def.InputSchema))
	for k, v := range def.InputSchema {
		schema[k] = v
	}
	oldProps, _ := def.InputSchema["properties"].(map[string]interface{})
	props := make(map[string]interface{}, len(oldProps))
	for k, v := range oldProps {
		props[k] = v
	}
	delete(props, "confirm")
	delete(props, "confirmation_token")
	props["dry_run"] = map[string]interface{}{
		"type":        "boolean",
		"const":       true,
		"description": "Must be true: the server is in read-only mode and only previews the change without executing it.",
	}
	schema["properties"] = props
	required := []string{}
	switch req := def.InputSchema["required"].(type) {
	case []string:
		required = append(required, req...)
	case []interface{}:
		for _, v := range req {
			if s, ok := v.(string); ok {
				required = append(required, s)
			}
		}
	}
	schema["required"] = append(required, "dry_run")
	def.InputSchema = schema
	def.Description = "**READ-ONLY MODE: only dry runs are allowed.** Call with dry_run=true to preview; any other call is refused and nothing is executed. " +
		strings.TrimSuffix(def.Description, destructiveNote)
	def.Annotations = &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true}
	return def
}

// applySafety adds MCP annotations to every tool and the confirmation_token
// parameter to destructive tools, so the table above is the single source
// of truth.
func (r *Registry) applySafety() {
	for name, tool := range r.tools {
		s := safetyOf(name)
		tool.Definition.Annotations = &mcp.ToolAnnotations{
			ReadOnlyHint:    s.Access == Read,
			DestructiveHint: s.Access == Destructive || s.Overwrites,
			IdempotentHint:  s.Access == Read || s.Idempotent,
			OpenWorldHint:   s.OpenWorld,
		}
		if _, ok := confirmWhen[name]; ok {
			props, _ := tool.Definition.InputSchema["properties"].(map[string]interface{})
			props["confirmation_token"] = map[string]interface{}{
				"type":        "string",
				"description": "Required to execute a call that needs confirmation (see the description). Omit it first: the server returns a preview and a confirmation_token and changes nothing. After the user has explicitly approved the preview, repeat the call with exactly the same arguments plus this token. Single use, valid for 5 minutes.",
			}
		}
		if s.Access == Destructive {
			props, _ := tool.Definition.InputSchema["properties"].(map[string]interface{})
			if props == nil {
				props = map[string]interface{}{}
				tool.Definition.InputSchema["properties"] = props
			}
			props["confirmation_token"] = map[string]interface{}{
				"type":        "string",
				"description": "Required to execute. Omit it first: the server returns a preview and a confirmation_token and changes nothing. After the user has explicitly approved the preview, repeat the call with exactly the same arguments plus this token. Single use, valid for 5 minutes.",
			}
			tool.Definition.Description += destructiveNote
		}
		r.tools[name] = tool
	}
	r.checkPlanExecute()
}

// checkPlanExecute panics when a destructive tool has a Plan but no
// Execute. That combination used to issue a token and then refuse after
// redeem; catching it at registration fails earlier.
func (r *Registry) checkPlanExecute() {
	for name, tool := range r.tools {
		if tool.Plan != nil && tool.Execute == nil && safetyOf(name).Access == Destructive {
			panic(name + ": destructive plan-backed tool must register Execute")
		}
	}
}

// hasParam reports whether a tool's input schema declares the parameter.
func hasParam(tool Tool, name string) bool {
	props, _ := tool.Definition.InputSchema["properties"].(map[string]interface{})
	_, ok := props[name]
	return ok
}

// callDestructive runs a destructive tool. dry_run=true (on a tool that
// declares it) only previews: on token-flow clients it returns the same
// confirmation_required preview and confirmation_token as the default preview
// path (and never executes even if a token was also passed); in read-only
// mode, under --require-human-confirm, or on elicitation-capable clients it
// returns a plain preview without a prompt or token. When the client supports
// form elicitation, a call without a valid token (or, under
// --require-human-confirm, any call that still needs confirmation) starts an
// elicitation prompt. A valid confirmation_token executes the call once only
// when --require-human-confirm is off. Under that flag, tokens are never
// issued or redeemed: a supplied token is ignored and the call is either
// prompted or refused. With the flag off, a rejected token on an
// elicitation-capable client re-prompts instead of minting a new token.
// Clients without elicitation and with the flag off keep the
// confirmation-token flow. legacyConfirm reports that the caller sent the old
// confirm=true.
func (r *Registry) callDestructive(ctx context.Context, name string, tool Tool, args map[string]interface{}, legacyConfirm bool) (string, error) {
	explicitDryRun := false
	if dryRun, _ := args["dry_run"].(bool); dryRun && hasParam(tool, "dry_run") {
		explicitDryRun = true
	}
	sink := elicitFrom(ctx)
	supportsForm := sink != nil && sink.e.SupportsForm
	_, tokenSent := args["confirmation_token"]
	if explicitDryRun && (r.readOnly || r.requireHumanConfirm || supportsForm) {
		out, err := tool.Handler(ctx, r.client, withoutKeys(args, "confirmation_token"))
		if err == nil && tokenSent {
			out = withDryRunTokenNote(out, r.dryRunTokenNoteFor())
		}
		return out, err
	}
	argsHash, err := confirmationArgsHash(args)
	if err != nil {
		return "", fmt.Errorf("%s was NOT executed: its arguments could not be encoded; nothing was executed", name)
	}
	if tool.Plan != nil && tool.Execute == nil {
		return "", fmt.Errorf("%s was NOT executed: it has a plan but no Execute path; nothing was executed", name)
	}
	var planHash [32]byte
	var plan *writePlan
	if tool.Plan != nil {
		plan, err = tool.Plan(ctx, r.client, withoutKeys(args, "confirmation_token", "dry_run"))
		if err != nil {
			return "", fmt.Errorf("%s was NOT executed: %w; nothing was executed", name, err)
		}
		if err := requireConfirmSummary(name, plan); err != nil {
			return "", err
		}
		planHash, err = plan.planHash()
		if err != nil {
			return "", fmt.Errorf("%s was NOT executed: %w; nothing was executed", name, err)
		}
	}
	previewArgs := withoutKeys(args, "confirmation_token", "dry_run")
	// An explicit dry run never executes, however the request is put
	// together: it is handled before an elicitation response or request
	// state (from an earlier prompt) could be redeemed.
	if explicitDryRun {
		out, err := r.confirmationRequired(ctx, name, tool, previewArgs, argsHash, planHash, nil, legacyConfirm, true)
		if err == nil && tokenSent {
			out = withDryRunTokenNote(out, r.dryRunTokenNoteFor())
		}
		return out, err
	}
	if sink != nil && (sink.e.HasResponse || sink.e.RequestState != "") {
		return r.completeElicit(ctx, name, tool, previewArgs, argsHash, planHash, plan, sink)
	}

	// --require-human-confirm: never issue a token and never redeem one.
	// A supplied token is ignored. Form-capable clients get a prompt;
	// everyone else is refused.
	if r.requireHumanConfirm {
		if supportsForm {
			return r.startElicit(ctx, name, tool, previewArgs, argsHash, planHash, plan, sink, legacyConfirm, "")
		}
		return "", requireHumanConfirmError(name)
	}

	if tokenSent {
		tok, _ := args["confirmation_token"].(string)
		var rejected error
		if tool.Plan != nil {
			rejected = r.confirmTokens.redeemWithPlan(tok, name, argsHash, planHash)
		} else {
			rejected = r.confirmTokens.redeem(tok, name, argsHash)
		}
		if rejected == nil {
			if err := plan.blockedReply(); err != nil {
				return "", err
			}
			callArgs := previewArgs
			if tool.Plan != nil {
				if tool.Execute == nil {
					return "", fmt.Errorf("%s was NOT executed: it has a plan but no Execute path; nothing was executed", name)
				}
				return tool.Execute(ctx, r.client, callArgs, plan)
			}
			return tool.Handler(ctx, r.client, callArgs)
		}
		// A rejected token must not mint a new one when the client can
		// be prompted instead; that was how the prompt could be skipped.
		if supportsForm {
			return r.startElicit(ctx, name, tool, previewArgs, argsHash, planHash, plan, sink, legacyConfirm, "")
		}
		return r.confirmationRequired(ctx, name, tool, previewArgs, argsHash, planHash, rejected, legacyConfirm, false)
	}

	if supportsForm {
		return r.startElicit(ctx, name, tool, previewArgs, argsHash, planHash, plan, sink, legacyConfirm, "")
	}
	return r.confirmationRequired(ctx, name, tool, previewArgs, argsHash, planHash, nil, legacyConfirm, false)
}

// dryRunTokenNote explains that a confirmation_token sent together with
// dry_run=true was ignored: it was neither checked nor consumed.
const dryRunTokenNote = "the supplied confirmation_token was not used because dry_run was set: it was neither checked nor consumed, " +
	"and nothing was executed"

// dryRunTokenRedeemNote is added when tokens can be redeemed.
const dryRunTokenRedeemNote = ". A token that is still valid can be redeemed later by repeating the call without dry_run"

// dryRunTokenHumanConfirmNote replaces dryRunTokenRedeemNote under
// --require-human-confirm, where tokens are never redeemed.
const dryRunTokenHumanConfirmNote = ". Under --require-human-confirm confirmation tokens are never redeemed: " +
	"the operation runs only after the user approves a prompt in an MCP client that supports form elicitation"

// dryRunTokenReadOnlyNote replaces dryRunTokenRedeemNote under
// --read-only, where the tool runs only as a dry run.
const dryRunTokenReadOnlyNote = ". Under --read-only this tool runs only as a dry run, so no confirmation token is redeemed"

// dryRunTokenNoteFor returns the note for this server's mode: only when
// tokens can actually be redeemed does it say a valid token still works.
func (r *Registry) dryRunTokenNoteFor() string {
	if r.readOnly {
		return dryRunTokenNote + dryRunTokenReadOnlyNote
	}
	if r.requireHumanConfirm {
		return dryRunTokenNote + dryRunTokenHumanConfirmNote
	}
	return dryRunTokenNote + dryRunTokenRedeemNote
}

// withDryRunTokenNote adds note to a dry-run reply. A JSON object gets a
// confirmation_token_note key; any other reply gets the note appended.
func withDryRunTokenNote(out, note string) string {
	dec := json.NewDecoder(strings.NewReader(out))
	dec.UseNumber()
	var obj map[string]interface{}
	if err := dec.Decode(&obj); err == nil && obj != nil && !dec.More() {
		obj["confirmation_token_note"] = note
		if body, err := marshalJSON(obj); err == nil {
			return body
		}
	}
	return out + "\n\nNote: " + note + "."
}

// confirmationRequired runs the tool's dry-run preview and returns it with a
// new confirmation token for these arguments. A preview that fails, or that
// reports the operation cannot proceed, is an error and issues no token. When
// a presented token was rejected, the reply (with the fresh preview and
// token) is an error that gives the reason.
func (r *Registry) confirmationRequired(ctx context.Context, name string, tool Tool, args map[string]interface{}, argsHash, planHash [32]byte, rejected error, legacyConfirm, explicitDryRun bool) (string, error) {
	reply := map[string]interface{}{
		"status":   "confirmation_required",
		"tool":     name,
		"executed": false,
	}
	rejectedNote := ""
	if rejected != nil {
		rejectedNote = rejected.Error() + ". "
	}
	if hasParam(tool, "dry_run") {
		preview := make(map[string]interface{}, len(args)+1)
		for k, v := range args {
			preview[k] = v
		}
		preview["dry_run"] = true
		out, err := tool.Handler(ctx, r.client, preview)
		if err != nil {
			var re *mcp.ReplyError
			// A blocked plan returns a ReplyError whose body is the
			// structured preview. Surface that preview (status blocked,
			// no token) instead of wrapping it as "Preview failed".
			if errors.As(err, &re) && len(blockedReasons(re.Reply)) > 0 {
				out = re.Reply
			} else {
				return "", fmt.Errorf("%s%s was NOT executed. Preview failed: %w. Resolve this before confirming; "+
					"the user must see a successful preview and explicitly approve it first", rejectedNote, name, err)
			}
		}
		// The preview is a dry run: say so explicitly, next to executed.
		reply["dry_run"] = true
		if json.Valid([]byte(out)) {
			reply["preview"] = json.RawMessage(out)
		} else {
			reply["preview"] = out
		}
		if reasons := blockedReasons(out); len(reasons) > 0 {
			msg := fmt.Sprintf("%s%s cannot proceed: %s; nothing was executed and no confirmation token was issued. "+
				"Do not ask the user to confirm this call; resolve the problem shown in the preview first", rejectedNote, name, strings.Join(reasons, "; "))
			reply["status"] = "blocked"
			reply["error"] = msg
			body, err := marshalJSON(reply)
			if err != nil {
				return "", errors.New(msg)
			}
			return "", &mcp.ReplyError{Message: msg, Reply: body}
		}
	}
	if tool.Plan != nil && tool.Execute == nil {
		return "", fmt.Errorf("%s%s was NOT executed: it has a plan but no Execute path; nothing was executed", rejectedNote, name)
	}
	var tok string
	var err error
	if tool.Plan != nil {
		tok, err = r.confirmTokens.issueWithPlan(name, argsHash, planHash)
	} else {
		tok, err = r.confirmTokens.issue(name, argsHash)
	}
	if err != nil {
		return "", fmt.Errorf("%s%s was NOT executed: %w; nothing was executed", rejectedNote, name, err)
	}
	reply["confirmation_token"] = tok
	reply["expires_in_seconds"] = int(confirmationTokenTTL / time.Second)
	var msg string
	if explicitDryRun {
		msg = fmt.Sprintf("%s is a destructive operation and was NOT executed (dry_run=true). Show the user the preview, ask them to explicitly approve it, "+
			"and only then call %s again with the same arguments (omitting dry_run or setting dry_run=false) plus confirmation_token. The token is single use, "+
			"expires in %d minutes and works only for these arguments; any change needs a new preview.", name, name, int(confirmationTokenTTL/time.Minute))
	} else {
		msg = fmt.Sprintf("%s is a destructive operation and was NOT executed. Show the user the preview, ask them to explicitly approve it, "+
			"and only then call %s again with exactly the same arguments plus confirmation_token. The token is single use, "+
			"expires in %d minutes and works only for these arguments; any change needs a new preview.", name, name, int(confirmationTokenTTL/time.Minute))
	}
	if legacyConfirm {
		msg = "confirm=true no longer executes destructive tools: they need the confirmation_token returned with a preview. " + msg
	}
	reply["message"] = msg
	body, err := marshalJSON(reply)
	if err != nil {
		return "", err
	}
	if rejected != nil {
		errMsg := fmt.Sprintf("%s: %s; nothing was executed. A fresh preview and confirmation_token are attached: show the preview to the user "+
			"and only after they approve it call %s again with the same arguments plus the new confirmation_token", name, rejected, name)
		reply["error"] = errMsg
		if withErr, err := marshalJSON(reply); err == nil {
			body = withErr
		}
		return "", &mcp.ReplyError{Message: errMsg, Reply: body}
	}
	return body, nil
}

// destructivePreview runs the tool's dry-run preview and issues no token.
// A failed or blocked preview is an error; the operation cannot be confirmed.
func (r *Registry) destructivePreview(ctx context.Context, name string, tool Tool, args map[string]interface{}, rejectedNote string) (string, error) {
	if !hasParam(tool, "dry_run") {
		return "", nil
	}
	preview := make(map[string]interface{}, len(args)+1)
	for k, v := range args {
		preview[k] = v
	}
	preview["dry_run"] = true
	out, err := tool.Handler(ctx, r.client, preview)
	if err != nil {
		var re *mcp.ReplyError
		if errors.As(err, &re) && len(blockedReasons(re.Reply)) > 0 {
			out = re.Reply
		} else {
			return "", fmt.Errorf("%s%s was NOT executed. Preview failed: %w. Resolve this before confirming; "+
				"the user must see a successful preview and explicitly approve it first", rejectedNote, name, err)
		}
	}
	if reasons := blockedReasons(out); len(reasons) > 0 {
		msg := fmt.Sprintf("%s%s cannot proceed: %s; nothing was executed and no confirmation token was issued. "+
			"Do not ask the user to confirm this call; resolve the problem shown in the preview first", rejectedNote, name, strings.Join(reasons, "; "))
		reply := map[string]interface{}{
			"status":   "blocked",
			"tool":     name,
			"executed": false,
			"dry_run":  true,
			"error":    msg,
		}
		if json.Valid([]byte(out)) {
			reply["preview"] = json.RawMessage(out)
		} else {
			reply["preview"] = out
		}
		body, err := marshalJSON(reply)
		if err != nil {
			return "", errors.New(msg)
		}
		return "", &mcp.ReplyError{Message: msg, Reply: body}
	}
	return out, nil
}

// blockedReasons returns the reasons a dry-run preview says the operation
// cannot proceed. It prefers the plan's blocked list, and also honours
// warnings that start with "BLOCKED:" (as in delete_boot_environment on
// the running boot environment) for tools not yet on the plan.
func blockedReasons(preview string) []string {
	var p struct {
		Blocked  []interface{} `json:"blocked"`
		Warnings []interface{} `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(preview), &p); err != nil {
		return nil
	}
	var reasons []string
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		reasons = append(reasons, s)
	}
	for _, b := range p.Blocked {
		if s, ok := b.(string); ok {
			add(strings.TrimSpace(s))
		}
	}
	for _, w := range p.Warnings {
		if s, ok := w.(string); ok && strings.HasPrefix(s, "BLOCKED:") {
			add(strings.TrimSpace(strings.TrimPrefix(s, "BLOCKED:")))
		}
	}
	return reasons
}
