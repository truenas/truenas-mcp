package tools

import (
	"strings"
	"testing"
)

// addCustomAdmin adds carl, a custom administrator whose own primary group
// grants nothing by itself.
func addCustomAdmin(af *accountWriteFake) {
	af.mu.Lock()
	defer af.mu.Unlock()
	carl := accountUser(17, 3006, "carl", 28, []interface{}{})
	carl["roles"] = []interface{}{"FULL_ADMIN"}
	af.users = append(af.users, carl)
	af.groups = append(af.groups, accountGroup(28, 3006, "carl", []interface{}{}))
}

func TestPersonalGroupMembershipRefused(t *testing.T) {
	r, fake, af := accountRegistry(t)
	addCustomAdmin(af)
	for _, tc := range []struct {
		tool, method string
		args         map[string]interface{}
		want         string
	}{
		{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"alice"}}, "group 'alice' is the primary group of user 'alice'"},
		{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "group": "alice"}, "group 'alice' is the primary group of user 'alice'"},
		{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"carl"}}, "group 'carl' is the primary group of user 'carl'"},
		{"update_user", userUpdateMethod, map[string]interface{}{"username": "bob", "add_groups": []interface{}{"alice"}}, "group 'alice' is the primary group of user 'alice'"},
		{"update_user", userUpdateMethod, map[string]interface{}{"username": "bob", "group": "alice"}, "group 'alice' is the primary group of user 'alice'"},
		{"update_user", userUpdateMethod, map[string]interface{}{"username": "alice", "add_groups": []interface{}{"carl"}}, "group 'carl' is the primary group of user 'carl'"},
		{"update_group", groupUpdateMethod, map[string]interface{}{"name": "alice", "add_members": []interface{}{"bob"}}, "group 'alice' is the primary group of user 'alice'"},
		{"update_group", groupUpdateMethod, map[string]interface{}{"name": "carl", "add_members": []interface{}{"alice"}}, "group 'carl' is the primary group of user 'carl'"},
	} {
		assertRefused(t, r, fake, tc.tool, tc.method, tc.args, tc.want)
	}
	assertNoAccountWrites(t, fake)
}

// A user's own primary group, a group nobody has as primary group, and
// leaving another user's personal group are all allowed.
func TestPersonalGroupRuleAllows(t *testing.T) {
	r, fake, _ := accountRegistry(t)
	confirmAndRun(t, r, fake, "update_group", groupUpdateMethod,
		map[string]interface{}{"name": "alice", "add_members": []interface{}{"alice"}})

	r, fake, _ = accountRegistry(t)
	confirmAndRun(t, r, fake, "create_user", userCreateMethod,
		map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"staff"}})
	if payload := writePayload(t, fake, userCreateMethod, 0); payload["group_create"] != true {
		t.Errorf("payload = %v", payload)
	}

	r, fake, af := accountRegistry(t)
	af.set(true, "bob", "groups", []interface{}{20, 42})
	confirmAndRun(t, r, fake, "update_user", userUpdateMethod,
		map[string]interface{}{"username": "bob", "remove_groups": []interface{}{"alice"}})
	if groups, _ := writePayload(t, fake, userUpdateMethod, 1)["groups"].([]interface{}); len(groups) != 1 || groups[0] != 42.0 {
		t.Errorf("groups = %v", groups)
	}

	r, fake, af = accountRegistry(t)
	af.set(false, "alice", "users", []interface{}{11})
	confirmAndRun(t, r, fake, "update_group", groupUpdateMethod,
		map[string]interface{}{"name": "alice", "remove_members": []interface{}{"bob"}})
}

// A group that becomes another user's personal group between the preview and
// the confirmation is refused when the confirmation re-plans; a shared group
// whose primary-group owners change between preview and confirm rejects the
// stale token, while a fresh preview allows it with a warning.
func TestPersonalGroupRefusedAtConfirm(t *testing.T) {
	// Shared group 'staff' becoming dave's primary group invalidates the stale
	// token, and a fresh preview warns rather than refusing.
	staffPrimary := map[string]interface{}{"id": 42, "bsdgrp_group": "staff"}
	for _, tc := range []struct {
		tool   string
		method string
		args   map[string]interface{}
	}{
		{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"staff"}}},
		{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "group": "staff"}},
		{"update_user", userUpdateMethod, map[string]interface{}{"username": "alice", "add_groups": []interface{}{"staff"}}},
		{"update_user", userUpdateMethod, map[string]interface{}{"username": "alice", "group": "staff"}},
		{"update_group", groupUpdateMethod, map[string]interface{}{"name": "staff", "add_members": []interface{}{"alice"}}},
	} {
		r, fake, af := accountRegistry(t)
		tok := destroyPreviewToken(t, r, tc.tool, tc.args)
		af.set(true, "dave", "group", staffPrimary)
		_, err := r.CallTool(t.Context(), tc.tool, mergeArgs(tc.args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil || !strings.Contains(err.Error(), "changed since the preview") {
			t.Errorf("%s %v stale token: err = %v", tc.tool, tc.args, err)
		}
		assertNoAccountWrites(t, fake)

		// Fresh preview and confirmed run succeed with a warning naming dave.
		preview, _ := confirmAndRun(t, r, fake, tc.tool, tc.method, tc.args)
		assertContainsAll(t, tc.tool+" shared primary group preview", previewText(t, preview),
			"Group 'staff' is the primary group of dave",
		)
	}

	// A group named 'dave' becoming dave's sole primary group is a personal
	// group and is refused at confirm.
	davePrimary := map[string]interface{}{"id": 43, "bsdgrp_group": "dave"}
	for _, tc := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"create_user", map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"dave"}}},
		{"update_user", map[string]interface{}{"username": "alice", "add_groups": []interface{}{"dave"}}},
		{"update_user", map[string]interface{}{"username": "alice", "group": "dave"}},
		{"update_group", map[string]interface{}{"name": "dave", "add_members": []interface{}{"alice"}}},
	} {
		r, fake, af := accountRegistry(t)
		af.mu.Lock()
		af.groups = append(af.groups, accountGroup(43, 3043, "dave", []interface{}{}))
		af.mu.Unlock()
		tok := destroyPreviewToken(t, r, tc.tool, tc.args)
		af.set(true, "dave", "group", davePrimary)
		_, err := r.CallTool(t.Context(), tc.tool, mergeArgs(tc.args, map[string]interface{}{"confirmation_token": tok}))
		if err == nil || !strings.Contains(err.Error(), "group 'dave' is the primary group of user 'dave'") {
			t.Errorf("%s %v: err = %v", tc.tool, tc.args, err)
		}
		assertNoAccountWrites(t, fake)
	}
}

// Removing a user from their primary group (personal or shared) in
// update_group is refused with a hint to change their primary group via
// update_user first, whether or not they are also in group.users.
func TestUpdateGroupRemovePrimaryGroupMemberRefused(t *testing.T) {
	t.Run("personal primary group (not in group.users)", func(t *testing.T) {
		r, fake, _ := accountRegistry(t)
		assertRefused(t, r, fake, "update_group", groupUpdateMethod,
			map[string]interface{}{"name": "alice", "remove_members": []interface{}{"alice"}},
			"cannot remove user 'alice' from 'alice' because it is their primary group (membership comes from the user's primary group); change the primary group of 'alice' with update_user first")
	})

	t.Run("personal primary group (also listed in group.users)", func(t *testing.T) {
		r, fake, af := accountRegistry(t)
		af.set(false, "alice", "users", []interface{}{10})
		assertRefused(t, r, fake, "update_group", groupUpdateMethod,
			map[string]interface{}{"name": "alice", "remove_members": []interface{}{"alice"}},
			"cannot remove user 'alice' from 'alice' because it is their primary group (membership comes from the user's primary group); change the primary group of 'alice' with update_user first")
	})

	t.Run("shared primary group", func(t *testing.T) {
		r, fake, af := accountRegistry(t)
		af.set(true, "alice", "group", map[string]interface{}{"id": 42, "bsdgrp_group": "staff"})
		af.set(false, "staff", "users", []interface{}{10, 11})
		assertRefused(t, r, fake, "update_group", groupUpdateMethod,
			map[string]interface{}{"name": "staff", "remove_members": []interface{}{"alice"}},
			"cannot remove user 'alice' from 'staff' because it is their primary group (membership comes from the user's primary group); change the primary group of 'alice' with update_user first")
	})
}

// Only the personal-group owner lookup fails or answers unexpectedly; every
// other user.query works. Each tool that checks personal groups refuses
// rather than treating the group as nobody's primary group.
func TestPersonalGroupOwnerLookupFailureRefuses(t *testing.T) {
	local := func(name string, group interface{}) map[string]interface{} {
		row := accountUser(30, 3030, name, 20, []interface{}{})
		row["group"] = group
		return row
	}
	remote := accountUser(31, 200001, "remote2", 20, []interface{}{})
	remote["local"] = false
	nameless := accountUser(32, 3032, "x", 20, []interface{}{})
	delete(nameless, "username")
	for _, lookup := range []struct {
		name   string
		answer func() (interface{}, map[string]interface{})
		want   string
	}{
		{"query fails", func() (interface{}, map[string]interface{}) { return nil, rpcErr("database is locked") }, "database is locked"},
		{"not a list", func() (interface{}, map[string]interface{}) { return map[string]interface{}{"id": 1}, nil }, "unexpected user.query result"},
		{"primary group missing", func() (interface{}, map[string]interface{}) {
			return []interface{}{local("ghost", nil)}, nil
		}, "unexpected user.query result while checking primary groups"},
		{"primary group id unreadable", func() (interface{}, map[string]interface{}) {
			return []interface{}{local("ghost", map[string]interface{}{"id": "20"})}, nil
		}, "unexpected user.query result while checking primary groups"},
		{"user not local", func() (interface{}, map[string]interface{}) { return []interface{}{remote}, nil }, "unexpected user.query result while checking primary groups"},
		{"user name missing", func() (interface{}, map[string]interface{}) { return []interface{}{nameless}, nil }, "unexpected user.query result while checking primary groups"},
	} {
		for _, tc := range []struct {
			tool, method string
			args         map[string]interface{}
		}{
			{"create_user", userCreateMethod, map[string]interface{}{"username": "carol", "full_name": "Carol", "add_groups": []interface{}{"staff"}}},
			{"update_user", userUpdateMethod, map[string]interface{}{"username": "alice", "add_groups": []interface{}{"staff"}}},
			{"update_group", groupUpdateMethod, map[string]interface{}{"name": "staff", "add_members": []interface{}{"alice"}}},
			{"delete_group", groupDeleteMethod, map[string]interface{}{"name": "staff"}},
		} {
			t.Run(lookup.name+" "+tc.tool, func(t *testing.T) {
				r, fake, af := accountRegistry(t)
				// The same call goes through with a working owner lookup.
				dryRunOf(t, r, tc.tool, tc.args)
				af.mu.Lock()
				af.ownerLookup = lookup.answer
				af.mu.Unlock()
				assertRefused(t, r, fake, tc.tool, tc.method, tc.args, lookup.want)
				assertNoAccountWrites(t, fake)
			})
		}
	}
}
