package tools

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

func (r *Registry) registerStatFileTools() {
	r.tools["stat_file"] = Tool{
		Definition: mcp.Tool{
			Name: "stat_file",
			Description: "Return read-only file or directory metadata (type, size, timestamps, owner, group, mode, inode, link count, and ACL presence) " +
				"for a path under /mnt/<pool> using filesystem.stat. Walks path components to refuse paths outside /mnt/<pool>, hidden /mnt/.* paths, " +
				"and symlinks that escape /mnt/<pool>. Server-side file hashing is not included because TrueNAS middleware does not expose a server-side hash RPC.",
			InputSchema: map[string]interface{}{
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": "Canonical absolute path under /mnt/<pool> (e.g., '/mnt/tank/isos/debian.iso').",
					},
				},
				"required": []string{"path"},
			},
		},
		Handler: handleStatFile,
	}
}

func handleStatFile(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	requested, _ := args["path"].(string)
	p, err := validateACLPath(requested)
	if err != nil {
		return "", err
	}

	target, st, err := resolveACLPath(ctx, client, p)
	if err != nil {
		return "", err
	}

	out := map[string]interface{}{
		"path": p,
	}
	if target != p {
		out["resolved_path"] = target
	}
	if t, ok := st["type"].(string); ok && t != "" {
		out["type"] = t
	}
	if sz, ok := statInt64(st["size"]); ok && sz >= 0 {
		out["size"] = sz
		out["size_human"] = formatBytes(sz)
	}
	if alloc, ok := statInt64(st["allocation_size"]); ok && alloc >= 0 {
		out["allocation_size"] = alloc
	}
	if mode, ok := statInt64(st["mode"]); ok {
		out["mode"] = fmt.Sprintf("%04o", mode&0o7777)
	}
	out["owner"] = aclPrincipal("uid", nil, st["uid"], firstNonEmptyString(st["user"]))
	out["group"] = aclPrincipal("gid", nil, st["gid"], firstNonEmptyString(st["group"]))

	for _, key := range []string{"mtime", "atime", "ctime", "btime"} {
		if ts, ok := formatStatTimestamp(st[key]); ok {
			out[key] = ts
		}
	}
	if inode, ok := statInt64(st["inode"]); ok {
		out["inode"] = inode
	}
	if nlink, ok := statInt64(st["nlink"]); ok {
		out["nlink"] = nlink
	}
	if acl, ok := st["acl"].(bool); ok {
		out["acl"] = acl
	}
	if mp, ok := st["is_mountpoint"].(bool); ok {
		out["is_mountpoint"] = mp
	}
	if ctl, ok := st["is_ctldir"].(bool); ok {
		out["is_ctldir"] = ctl
	}
	if rawAttrs, ok := st["attributes"].([]interface{}); ok && len(rawAttrs) > 0 {
		attrs := make([]string, 0, len(rawAttrs))
		for _, a := range rawAttrs {
			if s, ok := a.(string); ok && s != "" {
				attrs = append(attrs, s)
			}
		}
		if len(attrs) > 0 {
			out["attributes"] = attrs
		}
	}

	return marshalJSON(out)
}

func statInt64(v interface{}) (int64, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return int64(f), true
}

func formatStatTimestamp(v interface{}) (string, bool) {
	f, ok := v.(float64)
	if !ok || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return "", false
	}
	sec, frac := math.Modf(f)
	nsec := int64(math.Round(frac * float64(time.Second)))
	return time.Unix(int64(sec), nsec).UTC().Format(time.RFC3339), true
}
