package tools

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
)

// Documentation-range addresses only (RFC 3849, RFC 5737).
const (
	netTestSLAAC   = "2001:db8:1:0:a00:27ff:fe00:1"
	netTestStatic6 = "2001:db8:1::10/64"
	netTestGW6     = "2001:db8:1::1"
	netTestRAGW    = "fe80::1"
	netTestStatic4 = "192.0.2.10/24"
)

func networkConfigFixture(ipv4gw, ipv6gw string) map[string]interface{} {
	return map[string]interface{}{
		"id": 1.0, "hostname": "nas", "hostname_local": "nas", "domain": "example.org", "domains": []interface{}{},
		"ipv4gateway": ipv4gw, "ipv6gateway": ipv6gw,
		"nameserver1": "192.0.2.53", "nameserver2": "", "nameserver3": "",
		"httpproxy": "http://user:hunter2@proxy.example.org:3128", "hosts": []interface{}{},
		"state": map[string]interface{}{
			"ipv4gateway": ipv4gw, "ipv6gateway": ipv6gw,
			"nameserver1": "192.0.2.53", "nameserver2": "", "nameserver3": "", "hosts": []interface{}{},
		},
	}
}

func aliasEntry(cidr string) map[string]interface{} {
	addr, bits, _ := strings.Cut(cidr, "/")
	typ := "INET"
	if strings.Contains(addr, ":") {
		typ = "INET6"
	}
	n := 0
	for _, c := range bits {
		n = n*10 + int(c-'0')
	}
	return map[string]interface{}{"type": typ, "address": addr, "netmask": float64(n)}
}

// netIfaceFixture is an interface.query entry. static are configured
// aliases; applied adds the addresses on the interface beyond those.
func netIfaceFixture(name string, ipv6Auto bool, static, extraApplied []string) map[string]interface{} {
	configured := []interface{}{}
	stateAliases := []interface{}{map[string]interface{}{"type": "LINK", "address": "00:00:5e:00:53:01"}}
	for _, c := range static {
		configured = append(configured, aliasEntry(c))
		stateAliases = append(stateAliases, aliasEntry(c))
	}
	for _, c := range extraApplied {
		stateAliases = append(stateAliases, aliasEntry(c))
	}
	if ipv6Auto {
		stateAliases = append(stateAliases, aliasEntry(netTestSLAAC+"/64"))
	}
	stateAliases = append(stateAliases, aliasEntry("fe80::a00:27ff:fe00:1/64"))
	return map[string]interface{}{
		"id": name, "name": name, "type": "PHYSICAL", "fake": false, "description": "", "mtu": nil,
		"ipv4_dhcp": false, "ipv6_auto": ipv6Auto, "aliases": configured,
		"state": map[string]interface{}{
			"name": name, "link_state": "LINK_STATE_UP", "link_address": "00:00:5e:00:53:01", "aliases": stateAliases,
		},
	}
}

type simIface struct {
	static   []string
	ipv4DHCP bool
	dhcpAddr string
	ipv6Auto bool
}

// netSim models the middleware's interface staging: interface.update
// saves the original tables once and changes the saved config,
// interface.commit applies it and arms the rollback timer, checkin
// clears the snapshot, rollback (or expire) restores it.
type netSim struct {
	mu      sync.Mutex
	db      map[string]simIface
	applied map[string]simIface
	saved   map[string]simIface
	timer   int
	cfg     map[string]interface{}
	localIP string
	// commitErr fails interface.commit; commitRollsBack makes the
	// failure roll back (an apply failure) rather than leave the change
	// staged (a validation error).
	commitErr       map[string]interface{}
	commitRollsBack bool
	// commitOverride, when set, mutates db right after interface.commit
	// applies it, simulating middleware that silently drops or ignores
	// requested fields.
	commitOverride func(db map[string]simIface)
	// rollbackErr fails interface.rollback.
	rollbackErr map[string]interface{}
	// armAfter, when > 0, makes interface.commit apply the change but arm
	// the check-in timer only after that many interface.checkin_waiting
	// reads, like a commit that is still applying.
	armAfter   int
	armPending int
	// pendingErr fails interface.has_pending_changes.
	pendingErr map[string]interface{}
	// stateOverride replaces values of the applied network state, like
	// a gateway TrueNAS saved but did not install.
	stateOverride map[string]interface{}
	// sysInfo overrides system.info when non-nil (for multi-system tests).
	sysInfo map[string]interface{}
}

func newNetSim() *netSim {
	eth0 := simIface{static: []string{netTestStatic4}, ipv6Auto: true}
	return &netSim{
		db:      map[string]simIface{"eth0": eth0},
		applied: map[string]simIface{"eth0": eth0},
		cfg:     networkConfigFixture("192.0.2.1", ""),
		localIP: "192.0.2.10",
	}
}

func copyIfaces(m map[string]simIface) map[string]simIface {
	out := make(map[string]simIface, len(m))
	for k, v := range m {
		v.static = append([]string{}, v.static...)
		out[k] = v
	}
	return out
}

// appliedStatic is what the middleware applies of an interface's static
// aliases: the first one is saved as the interface's own address and is
// not applied while DHCP is on.
func (i simIface) appliedStatic() []string {
	if i.ipv4DHCP && len(i.static) > 0 {
		return i.static[1:]
	}
	return i.static
}

// visibleStatic is what interface.query reports as aliases: the first one
// is left out while both DHCP and SLAAC are on.
func (i simIface) visibleStatic() []string {
	if i.ipv4DHCP && i.ipv6Auto && len(i.static) > 0 {
		return i.static[1:]
	}
	return i.static
}

func (s *netSim) iface(name string) map[string]interface{} {
	db, applied := s.db[name], s.applied[name]
	on := append([]string{}, applied.appliedStatic()...)
	if applied.ipv4DHCP && applied.dhcpAddr != "" && !containsString(on, applied.dhcpAddr) {
		on = append(on, applied.dhcpAddr)
	}
	f := netIfaceFixture(name, applied.ipv6Auto, on, nil)
	f["ipv4_dhcp"] = db.ipv4DHCP
	f["ipv6_auto"] = db.ipv6Auto
	configured := []interface{}{}
	for _, a := range db.visibleStatic() {
		configured = append(configured, aliasEntry(a))
	}
	f["aliases"] = configured
	return f
}

func (s *netSim) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rollbackLocked()
}

func (s *netSim) rollbackLocked() {
	s.timer = 0
	if s.saved != nil {
		s.db = s.saved
		s.saved = nil
	}
	s.applied = copyIfaces(s.db)
}

func (s *netSim) dbAliases(name string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.db[name].static...)
}

func (s *netSim) handle(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
	var params []interface{}
	_ = json.Unmarshal(raw, &params)
	s.mu.Lock()
	defer s.mu.Unlock()
	switch method {
	case "system.info":
		if s.sysInfo != nil {
			return s.sysInfo, nil, true
		}
		return nil, nil, false
	case "interface.query":
		names := []string{}
		for n := range s.db {
			names = append(names, n)
		}
		sort.Strings(names)
		if len(params) > 0 {
			if filters, _ := params[0].([]interface{}); len(filters) > 0 {
				f, _ := filters[0].([]interface{})
				want, _ := f[2].(string)
				names = []string{}
				if _, ok := s.db[want]; ok {
					names = []string{want}
				}
			}
		}
		out := []interface{}{}
		for _, n := range names {
			out = append(out, s.iface(n))
		}
		return out, nil, true
	case "interface.has_pending_changes":
		if s.pendingErr != nil {
			return nil, s.pendingErr, true
		}
		return s.saved != nil, nil, true
	case "interface.checkin_waiting":
		if s.armPending > 0 && s.armAfter > 0 {
			if s.armAfter--; s.armAfter == 0 {
				s.timer, s.armPending = s.armPending, 0
			}
		}
		if s.timer > 0 {
			return s.timer, nil, true
		}
		return nil, nil, true
	case "interface.websocket_local_ip":
		return s.localIP, nil, true
	case "interface.update":
		name, _ := params[0].(string)
		data, _ := params[1].(map[string]interface{})
		if s.saved == nil {
			s.saved = copyIfaces(s.db)
		}
		cur := s.db[name]
		// Like the middleware, the saved addresses are rewritten from the
		// aliases interface.query reports when none are sent.
		cur.static = append([]string{}, cur.visibleStatic()...)
		if list, ok := data["aliases"].([]interface{}); ok {
			cur.static = nil
			for _, a := range list {
				m, _ := a.(map[string]interface{})
				cur.static = append(cur.static, ifaceAlias{Address: m["address"].(string), Netmask: int(m["netmask"].(float64))}.cidr())
			}
		}
		if v, ok := data["ipv4_dhcp"].(bool); ok {
			cur.ipv4DHCP = v
		}
		if v, ok := data["ipv6_auto"].(bool); ok {
			cur.ipv6Auto = v
		}
		s.db[name] = cur
		return s.iface(name), nil, true
	case "interface.commit":
		if s.commitErr != nil {
			if s.commitRollsBack {
				s.rollbackLocked()
			}
			return nil, s.commitErr, true
		}
		opts, _ := params[0].(map[string]interface{})
		if s.commitOverride != nil {
			s.commitOverride(s.db)
		}
		s.applied = copyIfaces(s.db)
		if rb, _ := opts["rollback"].(bool); rb && s.armAfter > 0 {
			s.armPending = int(opts["checkin_timeout"].(float64))
		} else if rb {
			s.timer = int(opts["checkin_timeout"].(float64))
		} else {
			s.saved = nil
		}
		return nil, nil, true
	case "interface.checkin":
		s.timer = 0
		s.saved = nil
		return nil, nil, true
	case "interface.rollback":
		if s.rollbackErr != nil {
			return nil, s.rollbackErr, true
		}
		s.rollbackLocked()
		return nil, nil, true
	case "network.configuration.config":
		return s.configLocked(), nil, true
	case "network.configuration.update":
		data, _ := params[0].(map[string]interface{})
		for k, v := range data {
			s.cfg[k] = v
		}
		return s.configLocked(), nil, true
	case "route.system_routes":
		st := s.configLocked()["state"].(map[string]interface{})
		routes := []interface{}{}
		if gw, _ := st["ipv4gateway"].(string); gw != "" {
			routes = append(routes, map[string]interface{}{"network": "0.0.0.0", "netmask": "0.0.0.0", "gateway": gw, "interface": "eth0"})
		}
		if gw, _ := st["ipv6gateway"].(string); gw != "" {
			routes = append(routes, map[string]interface{}{"network": "::", "netmask": "::", "gateway": gw, "interface": "eth0"})
		}
		return routes, nil, true
	}
	return nil, nil, false
}

func (s *netSim) configLocked() map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range s.cfg {
		out[k] = v
	}
	state := map[string]interface{}{}
	for _, k := range []string{"ipv4gateway", "ipv6gateway", "nameserver1", "nameserver2", "nameserver3"} {
		state[k] = s.cfg[k]
	}
	if gw, _ := s.cfg["ipv6gateway"].(string); gw == "" && s.applied["eth0"].ipv6Auto {
		state["ipv6gateway"] = netTestRAGW
	}
	for k, v := range s.stateOverride {
		state[k] = v
	}
	out["state"] = state
	return out
}

func netRegistry(t *testing.T) (*Registry, *netSim, *fakeMiddleware) {
	t.Helper()
	sim := newNetSim()
	fake := &fakeMiddleware{handle: sim.handle}
	client, _ := newFakeClientFrom(t, fake)
	return NewRegistry(client, nil), sim, fake
}

func replyBody(t *testing.T, err error) map[string]interface{} {
	t.Helper()
	var re *mcp.ReplyError
	if !errors.As(err, &re) {
		t.Fatalf("err = %v, want a structured reply error", err)
	}
	return decode(t, re.Reply)
}

func blockedText(body map[string]interface{}) string {
	if p, ok := body["preview"].(map[string]interface{}); ok {
		body = p
	}
	return strings.Join(toStrings(body["blocked"]), "; ")
}

func callParams(t *testing.T, fake *fakeMiddleware, method string) [][]interface{} {
	t.Helper()
	var out [][]interface{}
	for _, c := range fake.called(method) {
		var p []interface{}
		if err := json.Unmarshal(c.Params, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func withFastProbe(t *testing.T) {
	t.Helper()
	b, i, to, mb, ri, rd := networkProbeBudget, networkProbeInterval, networkProbeTimeout, migrationProbeBudget, rollbackProbeInterval, rollbackProbeDeadline
	wc, rm := dropWaitCap, dropReplyMargin
	cw, mcw := commitWaitCap, migrationCommitWaitCap
	networkProbeBudget, networkProbeInterval, networkProbeTimeout = 400*time.Millisecond, 50*time.Millisecond, 200*time.Millisecond
	migrationProbeBudget = 200 * time.Millisecond
	rollbackProbeInterval = 100 * time.Millisecond
	rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(300 * time.Millisecond) }
	dropReplyMargin = 100 * time.Millisecond
	t.Cleanup(func() {
		networkProbeBudget, networkProbeInterval, networkProbeTimeout, migrationProbeBudget, rollbackProbeInterval, rollbackProbeDeadline = b, i, to, mb, ri, rd
		dropWaitCap, dropReplyMargin = wc, rm
		commitWaitCap, migrationCommitWaitCap = cw, mcw
	})
}

func TestNetworkToolClassification(t *testing.T) {
	want := map[string]Access{
		"get_network_config": Read, "query_network_interfaces": Read, "get_pending_network_changes": Read,
		"update_network_config": Destructive, "update_network_interface": Destructive,
		"checkin_network_changes": Write, "rollback_network_changes": Write,
	}
	r := NewRegistry(nil, nil)
	for name, access := range want {
		if _, ok := r.tools[name]; !ok {
			t.Errorf("%s not registered", name)
		}
		if got := safetyOf(name).Access; got != access {
			t.Errorf("%s classified %v, want %v", name, got, access)
		}
	}
	for _, name := range []string{"update_network_interface", "checkin_network_changes"} {
		if !strings.Contains(r.tools[name].Definition.Description, "60") {
			t.Errorf("%s description does not state the 60-second window", name)
		}
	}
}

func TestNetworkWritesRefusedInReadOnlyMode(t *testing.T) {
	r, sim, fake := netRegistry(t)
	if err := r.SetPolicy(Policy{ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	names := listed(r)
	for _, name := range []string{"update_network_config", "update_network_interface", "checkin_network_changes", "rollback_network_changes"} {
		if names[name] {
			t.Errorf("read-only lists %s", name)
		}
		args := toolArgsForSafetyFlagTest(name)
		args["dry_run"] = true
		if _, err := r.CallTool(t.Context(), name, args); err == nil || !strings.Contains(err.Error(), "read-only mode") {
			t.Errorf("read-only %s: err = %v", name, err)
		}
	}
	for _, name := range []string{"get_network_config", "query_network_interfaces", "get_pending_network_changes"} {
		if !names[name] {
			t.Errorf("read-only hides %s", name)
		}
		if _, err := r.CallTool(t.Context(), name, map[string]interface{}{}); err != nil {
			t.Errorf("read-only %s: %v", name, err)
		}
	}
	for _, m := range []string{"interface.update", "interface.commit", "interface.checkin", "interface.rollback", "network.configuration.update"} {
		if n := len(fake.called(m)); n != 0 {
			t.Errorf("read-only sent %s %d times", m, n)
		}
	}
	_ = sim
}

func TestGetNetworkConfigConfiguredVsApplied(t *testing.T) {
	r, _, _ := netRegistry(t)
	out, err := r.CallTool(t.Context(), "get_network_config", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "hunter2") || strings.Contains(out, "httpproxy") {
		t.Errorf("httpproxy leaked: %s", out)
	}
	m := decode(t, out)
	gs := m["gateway_status"].(map[string]interface{})
	if s := gs["ipv4"].(map[string]interface{})["status"]; s != "applied" {
		t.Errorf("ipv4 status = %v", s)
	}
	v6 := gs["ipv6"].(map[string]interface{})
	if v6["status"] != "dynamic" || v6["applied"] != netTestRAGW {
		t.Errorf("ipv6 status = %v", v6)
	}
	if routes := m["default_routes"].([]interface{}); len(routes) != 2 {
		t.Errorf("default_routes = %v", routes)
	}
	if m["connection_local_ip"] != "192.0.2.10" {
		t.Errorf("connection_local_ip = %v", m["connection_local_ip"])
	}
}

func TestQueryNetworkInterfacesShowsAppliedAddresses(t *testing.T) {
	r, _, _ := netRegistry(t)
	out, err := r.CallTool(t.Context(), "query_network_interfaces", map[string]interface{}{"name": "eth0"})
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	iface := m["interfaces"].([]interface{})[0].(map[string]interface{})
	if iface["this_server_connection"] != true || iface["ipv6_auto"] != true {
		t.Errorf("iface = %v", iface)
	}
	sources := map[string]string{}
	for _, a := range iface["applied_addresses"].([]interface{}) {
		e := a.(map[string]interface{})
		sources[e["address"].(string)] = e["source"].(string)
	}
	if sources[netTestStatic4] != "static" || sources[netTestSLAAC+"/64"] != "dynamic" || sources["fe80::a00:27ff:fe00:1/64"] != "link_local" {
		t.Errorf("sources = %v", sources)
	}
	if st := m["pending_changes"].(map[string]interface{}); st["state"] != "none" {
		t.Errorf("pending_changes = %v", st)
	}
	if _, err := r.CallTool(t.Context(), "query_network_interfaces", map[string]interface{}{"name": "eth9"}); err == nil {
		t.Error("unknown interface accepted")
	}
}

func TestUpdateNetworkConfigDryRunTokenAndVerify(t *testing.T) {
	r, _, fake := netRegistry(t)
	args := map[string]interface{}{"ipv6gateway": netTestGW6}

	out, err := r.CallTool(t.Context(), "update_network_config", map[string]interface{}{"ipv6gateway": netTestGW6, "dry_run": true})
	if err != nil {
		t.Fatal(err)
	}
	env := decode(t, out)
	if env["status"] != "confirmation_required" || env["dry_run"] != true || env["executed"] != false || env["confirmation_token"] == nil {
		t.Errorf("preview envelope: %s", out)
	}
	preview := env["preview"].(map[string]interface{})
	if preview["dry_run"] != true || preview["executed"] != false {
		t.Errorf("preview flags: %s", out)
	}
	if !strings.Contains(out, "not roll this back automatically") || !strings.Contains(out, "IPv6 autoconfiguration is on for eth0") {
		t.Errorf("preview warnings: %s", out)
	}
	if cs := preview["confirm_summary"].(map[string]interface{}); !strings.Contains(strings.Join(toStrings(cs["facts"]), "\n"), `ipv6gateway: "" -> "2001:db8:1::1"`) {
		t.Errorf("confirm_summary = %v", cs)
	}

	out, err = r.CallTool(t.Context(), "update_network_config", args)
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, out); m["status"] != "confirmation_required" || m["confirmation_token"] == nil {
		t.Fatalf("no token: %s", out)
	}
	if n := len(fake.called("network.configuration.update")); n != 0 {
		t.Fatalf("update sent before confirmation (%d)", n)
	}

	// A token for other arguments is refused.
	bad := approve(t, r, "update_network_config", args)
	bad["ipv6gateway"] = "2001:db8:1::2"
	if _, err := r.CallTool(t.Context(), "update_network_config", bad); err == nil {
		t.Error("token accepted for other arguments")
	}

	out, err = r.CallTool(t.Context(), "update_network_config", approve(t, r, "update_network_config", args))
	if err != nil {
		t.Fatal(err)
	}
	calls := callParams(t, fake, "network.configuration.update")
	if len(calls) != 1 {
		t.Fatalf("update calls = %d", len(calls))
	}
	if sent := calls[0][0].(map[string]interface{}); len(sent) != 1 || sent["ipv6gateway"] != netTestGW6 {
		t.Errorf("sent %v, want only ipv6gateway", sent)
	}
	m := decode(t, out)
	if m["status"] != "applied" {
		t.Errorf("reply: %s", out)
	}
	if v6 := m["gateway_status"].(map[string]interface{})["ipv6"].(map[string]interface{}); v6["status"] != "applied" {
		t.Errorf("ipv6 after update: %v", v6)
	}
	if prev := m["previous"].(map[string]interface{}); prev["ipv6gateway"] != "" {
		t.Errorf("previous = %v", prev)
	}
}

func TestUpdateNetworkConfigRefusals(t *testing.T) {
	r, sim, fake := netRegistry(t)
	for _, args := range []map[string]interface{}{
		{"ipv6gateway": "192.0.2.1"},
		{"ipv4gateway": "2001:db8::1"},
		{"ipv6gateway": "2001:db8::1%eth0"},
		{"nameserver1": "not-an-ip"},
		{"nameserver1": "::1"},
		{"hostname": " "},
		{},
	} {
		args["dry_run"] = true
		if _, err := r.CallTool(t.Context(), "update_network_config", args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	// Already set: blocked, no token.
	_, err := r.CallTool(t.Context(), "update_network_config", map[string]interface{}{"ipv4gateway": "192.0.2.1"})
	if body := replyBody(t, err); body["status"] != "blocked" || body["confirmation_token"] != nil {
		t.Errorf("no-op: %v", body)
	}
	// Pending interface changes block it.
	sim.mu.Lock()
	sim.saved = copyIfaces(sim.db)
	sim.mu.Unlock()
	_, err = r.CallTool(t.Context(), "update_network_config", map[string]interface{}{"ipv6gateway": netTestGW6})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "interface changes are pending") {
		t.Errorf("pending: %v", body)
	}
	if n := len(fake.called("network.configuration.update")); n != 0 {
		t.Errorf("update sent %d times", n)
	}
}

// The validation case: on a system with SLAAC on, add a static global /64
// alias, check it in, set the IPv6 default gateway, and verify both.
func TestNetworkInterfaceCommitCheckinThenGateway(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}

	out, err := r.CallTool(t.Context(), "update_network_interface", mergeArgs(args, map[string]interface{}{"dry_run": true}))
	if err != nil {
		t.Fatal(err)
	}
	env := decode(t, out)
	if env["status"] != "confirmation_required" || env["confirmation_token"] == nil {
		t.Fatalf("dry_run envelope = %s", out)
	}
	preview := env["preview"].(map[string]interface{})
	actions := preview["planned_actions"].([]interface{})
	if len(actions) != 3 || actions[1].(map[string]interface{})["target"] != "interface.commit" {
		t.Fatalf("actions = %v", actions)
	}
	if d := actions[1].(map[string]interface{})["details"].(map[string]interface{}); d["rollback"] != true || d["checkin_timeout"] != 60.0 {
		t.Errorf("commit details = %v", d)
	}
	if !strings.Contains(out, "rolls the change back automatically in 60 seconds") || !strings.Contains(out, "added next to the SLAAC addresses") {
		t.Errorf("preview warnings: %s", out)
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Fatal("dry run staged a change")
	}

	out, err = r.CallTool(t.Context(), "update_network_interface", args)
	if err != nil {
		t.Fatal(err)
	}
	if decode(t, out)["status"] != "confirmation_required" || len(fake.called("interface.update")) != 0 {
		t.Fatalf("unconfirmed call: %s", out)
	}

	out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	if m["status"] != "awaiting_checkin" || m["remaining_seconds"] != 60.0 || m["rollback_at"] == nil || m["reconnected"] != false {
		t.Fatalf("commit reply: %s", out)
	}
	upd := callParams(t, fake, "interface.update")
	if len(upd) != 1 || upd[0][0] != "eth0" {
		t.Fatalf("interface.update = %v", upd)
	}
	data := upd[0][1].(map[string]interface{})
	if _, ok := data["ipv6_auto"]; ok {
		t.Errorf("ipv6_auto sent although unchanged: %v", data)
	}
	if got := len(data["aliases"].([]interface{})); got != 2 {
		t.Errorf("aliases sent = %v", data["aliases"])
	}
	commit := callParams(t, fake, "interface.commit")
	if len(commit) != 1 || commit[0][0].(map[string]interface{})["checkin_timeout"] != 60.0 {
		t.Fatalf("interface.commit = %v", commit)
	}
	if !strings.Contains(out, `"source": "static"`) || !strings.Contains(out, netTestStatic6) {
		t.Errorf("applied addresses missing the new alias: %s", out)
	}

	out, err = r.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, out); m["state"] != "awaiting_checkin" || m["remaining_seconds"] != 60.0 {
		t.Errorf("pending: %s", out)
	}
	// Interface changes are pending, so the gateway has to wait.
	if _, err := r.CallTool(t.Context(), "update_network_config", map[string]interface{}{"ipv6gateway": netTestGW6}); err == nil {
		t.Error("gateway change accepted while the interface change awaits check-in")
	}

	out, err = r.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"dry_run": true})
	if err != nil || len(fake.called("interface.checkin")) != 0 {
		t.Fatalf("checkin dry run: %v %s", err, out)
	}
	out, err = r.CallTool(t.Context(), "checkin_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	m = decode(t, out)
	if m["status"] != "checked_in" || m["last_change"].(map[string]interface{})["outcome"] != "checked_in" {
		t.Errorf("checkin: %s", out)
	}
	sim.expire() // a late timer must not undo a checked-in change
	if got := sim.dbAliases("eth0"); len(got) != 2 {
		t.Errorf("aliases after check-in = %v", got)
	}

	out, err = r.CallTool(t.Context(), "update_network_config", approve(t, r, "update_network_config", map[string]interface{}{"ipv6gateway": netTestGW6}))
	if err != nil {
		t.Fatal(err)
	}
	if v6 := decode(t, out)["gateway_status"].(map[string]interface{})["ipv6"].(map[string]interface{}); v6["status"] != "applied" || v6["applied"] != netTestGW6 {
		t.Errorf("gateway: %v", v6)
	}
	out, err = r.CallTool(t.Context(), "query_network_interfaces", map[string]interface{}{"name": "eth0"})
	if err != nil || !strings.Contains(out, netTestStatic6) || !strings.Contains(out, netTestSLAAC) {
		t.Errorf("final interface: %v %s", err, out)
	}
}

func TestNetworkInterfaceAutomaticRollback(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}, "checkin_timeout_seconds": 30.0}
	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, out); m["remaining_seconds"] != 30.0 {
		t.Fatalf("reply: %s", out)
	}
	sim.expire()

	out, err = r.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	if m["state"] != "none" || m["last_change"].(map[string]interface{})["outcome"] != "rolled_back" {
		t.Errorf("after expiry: %s", out)
	}
	_, err = r.CallTool(t.Context(), "checkin_network_changes", nil)
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "nothing is waiting for check-in") {
		t.Errorf("checkin after rollback: %v", body)
	}
	if n := len(fake.called("interface.checkin")); n != 0 {
		t.Errorf("checkin sent %d times", n)
	}
	if got := sim.dbAliases("eth0"); len(got) != 1 {
		t.Errorf("aliases after rollback = %v", got)
	}
}

func TestNetworkInterfaceExplicitRollback(t *testing.T) {
	r, sim, fake := netRegistry(t)
	_, err := r.CallTool(t.Context(), "rollback_network_changes", nil)
	if body := replyBody(t, err); body["status"] != "blocked" {
		t.Errorf("rollback with nothing pending: %v", body)
	}
	args := map[string]interface{}{"interface": "eth0", "ipv6_auto": false, "add_aliases": []interface{}{netTestStatic6}}
	if _, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args)); err != nil {
		t.Fatal(err)
	}
	if sent := callParams(t, fake, "interface.update")[0][1].(map[string]interface{}); sent["ipv6_auto"] != false {
		t.Errorf("ipv6_auto not sent: %v", sent)
	}
	out, err := r.CallTool(t.Context(), "rollback_network_changes", map[string]interface{}{"dry_run": true})
	if err != nil || len(fake.called("interface.rollback")) != 0 {
		t.Fatalf("rollback dry run: %v %s", err, out)
	}
	out, err = r.CallTool(t.Context(), "rollback_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	if m["status"] != "rolled_back" || m["last_change"].(map[string]interface{})["outcome"] != "rolled_back" || m["has_pending_changes"] != false {
		t.Errorf("rollback: %s", out)
	}
	sim.mu.Lock()
	auto := sim.db["eth0"].ipv6Auto
	sim.mu.Unlock()
	if !auto || len(sim.dbAliases("eth0")) != 1 {
		t.Error("rollback did not restore eth0")
	}
}

func TestNetworkInterfaceCommitFailureDiscardsStagedChange(t *testing.T) {
	r, sim, fake := netRegistry(t)
	sim.commitErr = map[string]interface{}{"code": -32602, "message": "At least one interface must be configured"}
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	body := replyBody(t, err)
	if body["status"] != "commit_failed" || !strings.Contains(body["rollback"].(string), "discarded") {
		t.Errorf("commit failure: %v", body)
	}
	if n := len(fake.called("interface.rollback")); n != 1 {
		t.Errorf("rollback calls = %d, want 1", n)
	}
	sim.mu.Lock()
	pending := sim.saved != nil
	sim.mu.Unlock()
	if pending || len(sim.dbAliases("eth0")) != 1 {
		t.Error("staged change left behind")
	}

	// An apply failure rolls back inside commit: nothing is left to discard.
	sim.commitRollsBack = true
	_, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if body := replyBody(t, err); !strings.Contains(body["rollback"].(string), "no changes were left staged") {
		t.Errorf("apply failure: %v", body)
	}
}

func TestNetworkInterfaceConnectionDropsAndComesBack(t *testing.T) {
	withFastProbe(t)
	r, _, fake := netRegistry(t)
	var once sync.Once
	fake.drop = func(method string) bool {
		dropped := false
		if method == "interface.commit" {
			once.Do(func() { dropped = true })
		}
		return dropped
	}
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	if m["status"] != "awaiting_checkin" || m["reconnected"] != true || m["remaining_seconds"] != 60.0 {
		t.Errorf("after reconnect: %s", out)
	}
	if out, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil || decode(t, out)["status"] != "checked_in" {
		t.Errorf("checkin after reconnect: %v %s", err, out)
	}
}

func TestNetworkInterfaceConnectionLostThenRolledBack(t *testing.T) {
	withFastProbe(t)
	r, sim, fake := netRegistry(t)
	fake.drop = func(method string) bool {
		if method == "interface.commit" {
			fake.refuse.Store(true)
			return true
		}
		return false
	}
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	body := replyBody(t, err)
	if body["status"] != "connection_lost" || body["rollback_at"] == nil || !strings.Contains(body["message"].(string), "rolls the change back automatically") {
		t.Fatalf("connection lost: %v", body)
	}

	// TrueNAS's own timer fires; the link comes back afterwards.
	sim.expire()
	fake.drop = nil
	fake.refuse.Store(false)
	out, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	if m["state"] != "none" || m["last_change"].(map[string]interface{})["outcome"] != "rolled_back" {
		t.Errorf("after reconnect: %s", out)
	}
}

func TestNetworkInterfaceRefusals(t *testing.T) {
	r, sim, fake := netRegistry(t)
	dry := func(args map[string]interface{}) (string, error) {
		return r.CallTool(t.Context(), "update_network_interface", mergeArgs(args, map[string]interface{}{"dry_run": true}))
	}
	for _, args := range []map[string]interface{}{
		{"interface": "eth0"},
		{"interface": "eth9", "add_aliases": []interface{}{netTestStatic6}},
		{"interface": "eth0", "add_aliases": []interface{}{"2001:db8:1::10"}},
		{"interface": "eth0", "add_aliases": []interface{}{"fe80::10/64"}},
		{"interface": "eth0", "add_aliases": []interface{}{"192.0.2.10/25"}},
		{"interface": "eth0", "remove_aliases": []interface{}{"192.0.2.99"}},
		{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}, "checkin_timeout_seconds": 0.0},
	} {
		if _, err := dry(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	if _, err := dry(map[string]interface{}{"interface": "eth0", "remove_aliases": []interface{}{netTestSLAAC}}); err == nil || !strings.Contains(err.Error(), "assigned automatically") {
		t.Errorf("removing a SLAAC address: %v", err)
	}
	// Removing the address this server is connected through.
	_, err := dry(map[string]interface{}{"interface": "eth0", "remove_aliases": []interface{}{netTestStatic4}})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "this server is connected to TrueNAS through 192.0.2.10") {
		t.Errorf("own address: %v", body)
	}
	// Nothing to change.
	_, err = dry(map[string]interface{}{"interface": "eth0", "ipv6_auto": true})
	if body := replyBody(t, err); body["status"] != "blocked" {
		t.Errorf("no-op: %v", body)
	}
	// Changes already pending (for example from the web UI).
	sim.mu.Lock()
	sim.saved = copyIfaces(sim.db)
	sim.mu.Unlock()
	_, err = r.CallTool(t.Context(), "update_network_interface", map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}})
	if body := replyBody(t, err); body["status"] != "blocked" || body["confirmation_token"] != nil {
		t.Errorf("pending: %v", body)
	}
	// Staged-only changes cannot be checked in.
	_, err = r.CallTool(t.Context(), "checkin_network_changes", nil)
	if body := replyBody(t, err); !strings.Contains(blockedText(body), "staged but not committed") {
		t.Errorf("checkin of staged changes: %v", body)
	}
	if n := len(fake.called("interface.update")) + len(fake.called("interface.commit")) + len(fake.called("interface.checkin")); n != 0 {
		t.Errorf("refused calls reached the middleware %d times", n)
	}
}

func TestNetworkInterfaceTokenBoundToCurrentConfig(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	call := approve(t, r, "update_network_interface", args)
	// The interface changes between preview and confirm.
	sim.mu.Lock()
	e := sim.db["eth0"]
	e.static = append(e.static, "192.0.2.20/24")
	sim.db["eth0"] = e
	sim.mu.Unlock()
	if _, err := r.CallTool(t.Context(), "update_network_interface", call); err == nil {
		t.Error("token accepted after the interface changed")
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Errorf("interface.update sent %d times", n)
	}
}

// dropCommitOnce closes the connection once, right after interface.commit
// reached the fake (so the commit runs but its reply is lost).
func dropCommitOnce(fake *fakeMiddleware) {
	var once sync.Once
	fake.drop = func(method string) bool {
		dropped := false
		if method == "interface.commit" {
			once.Do(func() { dropped = true })
		}
		return dropped
	}
}

// After a reconnect the commit may still be applying: changes are pending
// but the check-in timer is not armed yet. The server must wait for the
// timer, not roll back.
func TestNetworkInterfaceReconnectBeforeTimerArmed(t *testing.T) {
	withFastProbe(t)
	r, sim, fake := netRegistry(t)
	sim.armAfter = 3
	dropCommitOnce(fake)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, out); m["status"] != "awaiting_checkin" || m["reconnected"] != true || m["remaining_seconds"] != 60.0 {
		t.Errorf("after reconnect: %s", out)
	}
	if n := len(fake.called("interface.rollback")); n != 0 {
		t.Errorf("interface.rollback sent %d times while the commit was applying", n)
	}
	if out, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil || decode(t, out)["status"] != "checked_in" {
		t.Errorf("checkin: %v %s", err, out)
	}
}

// If the timer never appears within the probe budget, the outcome is
// unknown and nothing is rolled back.
func TestNetworkInterfaceReconnectTimerNeverArmedIsUnknown(t *testing.T) {
	withFastProbe(t)
	r, sim, fake := netRegistry(t)
	sim.armAfter = 1 << 30
	dropCommitOnce(fake)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	body := replyBody(t, err)
	if body["status"] != "unknown" || body["executed"] != "unknown" || !strings.Contains(body["message"].(string), "get_pending_network_changes") ||
		!strings.Contains(body["message"].(string), "Nothing was rolled back") {
		t.Errorf("reply: %v", body)
	}
	if n := len(fake.called("interface.rollback")); n != 0 {
		t.Errorf("interface.rollback sent %d times", n)
	}
	sim.mu.Lock()
	staged := sim.saved != nil
	sim.mu.Unlock()
	if !staged {
		t.Error("the pending change was discarded")
	}

	// The commit finishes later and arms its timer: the change is still
	// this server's to check in.
	sim.mu.Lock()
	sim.timer, sim.armPending, sim.armAfter = sim.armPending, 0, 0
	sim.mu.Unlock()
	out, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	if m := decode(t, out); m["state"] != "awaiting_checkin" || m["last_change"].(map[string]interface{})["outcome"] != "awaiting_checkin" {
		t.Errorf("pending after the timer armed: %s", out)
	}
	if out, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil || decode(t, out)["status"] != "checked_in" {
		t.Errorf("checkin: %v %s", err, out)
	}
}

func TestUpdateNetworkConfigFailsClosedWhenPendingUnreadable(t *testing.T) {
	r, sim, fake := netRegistry(t)
	sim.pendingErr = map[string]interface{}{"code": 13, "message": "Not authorized"}
	for _, args := range []map[string]interface{}{
		{"ipv6gateway": netTestGW6, "dry_run": true},
		{"ipv6gateway": netTestGW6},
	} {
		out, err := r.CallTool(t.Context(), "update_network_config", args)
		if err == nil || !strings.Contains(err.Error(), "could not check for pending interface changes") {
			t.Errorf("%v: err = %v, out = %s", args, err, out)
		}
		if strings.Contains(out, "confirmation_token") {
			t.Errorf("%v: token issued: %s", args, out)
		}
	}
	if n := len(fake.called("network.configuration.update")); n != 0 {
		t.Errorf("update sent %d times", n)
	}
}

// A change waiting for check-in that this server did not commit (for
// example from the web UI) is not checked in.
func TestCheckinRefusesChangeNotCommittedHere(t *testing.T) {
	r, sim, fake := netRegistry(t)
	webUI := func() {
		sim.mu.Lock()
		sim.saved = copyIfaces(sim.db)
		sim.timer = 60
		sim.mu.Unlock()
	}
	webUI()
	_, err := r.CallTool(t.Context(), "checkin_network_changes", nil)
	if body := replyBody(t, err); !strings.Contains(blockedText(body), "not committed by this server") {
		t.Errorf("no change of ours: %v", body)
	}
	sim.expire()

	// After this server's own change was checked in, a later change from
	// elsewhere is still refused.
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	if _, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil {
		t.Fatal(err)
	}
	webUI()
	_, err = r.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"dry_run": true})
	if body := replyBody(t, err); !strings.Contains(blockedText(body), "not committed by this server") {
		t.Errorf("change from elsewhere after ours: %v", body)
	}
	if n := len(fake.called("interface.checkin")); n != 1 {
		t.Errorf("interface.checkin sent %d times, want 1 (our own change)", n)
	}
}

// An ipv6_auto-only change sends the same parameters whatever the aliases
// are, so only the plan's Bind ties the token to them.
func TestNetworkInterfaceTokenBoundToPreviousAliases(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"interface": "eth0", "ipv6_auto": false}
	call := approve(t, r, "update_network_interface", args)
	sim.mu.Lock()
	for _, m := range []map[string]simIface{sim.db, sim.applied} {
		e := m["eth0"]
		e.static = append(append([]string{}, e.static...), "192.0.2.20/24")
		m["eth0"] = e
	}
	sim.mu.Unlock()
	if _, err := r.CallTool(t.Context(), "update_network_interface", call); err == nil {
		t.Error("token accepted after the aliases changed")
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Errorf("interface.update sent %d times", n)
	}
}

// The update sends only the new gateway, so only the plan's Bind ties the
// token to the gateway shown in the preview.
func TestUpdateNetworkConfigTokenBoundToPreviousGateway(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"ipv4gateway": "192.0.2.254"}
	call := approve(t, r, "update_network_config", args)
	sim.mu.Lock()
	sim.cfg["ipv4gateway"] = "192.0.2.2"
	sim.mu.Unlock()
	if _, err := r.CallTool(t.Context(), "update_network_config", call); err == nil {
		t.Error("token accepted after the gateway changed")
	}
	if n := len(fake.called("network.configuration.update")); n != 0 {
		t.Errorf("update sent %d times", n)
	}
}

func TestNetworkInterfaceOwnAddressChecks(t *testing.T) {
	r, sim, _ := netRegistry(t)
	dry := func(args map[string]interface{}) (string, error) {
		return r.CallTool(t.Context(), "update_network_interface", mergeArgs(args, map[string]interface{}{"dry_run": true}))
	}
	setLocal := func(ip string) {
		sim.mu.Lock()
		sim.localIP = ip
		sim.mu.Unlock()
	}
	// Connected over a SLAAC address: turning ipv6_auto off removes it.
	setLocal(netTestSLAAC)
	_, err := dry(map[string]interface{}{"interface": "eth0", "ipv6_auto": false})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "connected to TrueNAS through "+netTestSLAAC) {
		t.Errorf("SLAAC own address: %v", body)
	}
	// An IPv4-mapped local address is the IPv4 address.
	setLocal("::ffff:192.0.2.10")
	_, err = dry(map[string]interface{}{"interface": "eth0", "remove_aliases": []interface{}{netTestStatic4}})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "connected to TrueNAS through 192.0.2.10") {
		t.Errorf("mapped own address: %v", body)
	}
	// A local address that does not parse gets the same warning as none.
	setLocal("not-an-address")
	out, err := dry(map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}})
	if err != nil || !strings.Contains(out, "Could not tell which TrueNAS address this server is connected to") {
		t.Errorf("unparsable local address: %v %s", err, out)
	}
}

func TestNetworkInterfaceUpdatesAreSerialized(t *testing.T) {
	r, sim, fake := netRegistry(t)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}

	// Another update holds the lock.
	r.netWriteMu.Lock()
	_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	r.netWriteMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "another interface change") {
		t.Errorf("concurrent update: %v", err)
	}

	// A change staged after the plan was made is caught under the lock.
	plan, err := planUpdateNetworkInterface(t.Context(), r.client, args)
	if err != nil {
		t.Fatal(err)
	}
	sim.mu.Lock()
	sim.saved = copyIfaces(sim.db)
	sim.mu.Unlock()
	if _, err := r.executeUpdateNetworkInterface(t.Context(), r.client, args, plan); err == nil || !strings.Contains(err.Error(), "already pending") {
		t.Errorf("pending after plan: %v", err)
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Errorf("interface.update sent %d times", n)
	}
}

func TestNetworkInterfaceAliasListsAreCapped(t *testing.T) {
	r, _, _ := netRegistry(t)
	many := make([]interface{}, maxAliasChanges+1)
	for i := range many {
		many[i] = "2001:db8:1::" + strconv.Itoa(i+16) + "/64"
	}
	for _, key := range []string{"add_aliases", "remove_aliases"} {
		_, err := r.CallTool(t.Context(), "update_network_interface", map[string]interface{}{"interface": "eth0", key: many, "dry_run": true})
		if err == nil || !strings.Contains(err.Error(), "at most 32 items") {
			t.Errorf("%s: err = %v", key, err)
		}
	}
}

// A configured alias whose prefix length cannot be read would be dropped
// when the alias list is replaced, so the change is refused.
func TestNetworkInterfaceRefusesUnreadableAliasNetmask(t *testing.T) {
	r, sim, fake := netRegistry(t)
	fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
		res, rpcErr, ok := sim.handle(method, raw)
		if method == "interface.query" {
			for _, i := range res.([]interface{}) {
				iface := i.(map[string]interface{})
				iface["aliases"] = append(iface["aliases"].([]interface{}),
					map[string]interface{}{"type": "INET6", "address": "2001:db8:1::20", "netmask": "not-a-number"})
			}
		}
		return res, rpcErr, ok
	}
	for _, args := range []map[string]interface{}{
		{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}, "dry_run": true},
		{"interface": "eth0", "remove_aliases": []interface{}{netTestStatic4}, "dry_run": true},
	} {
		_, err := r.CallTool(t.Context(), "update_network_interface", args)
		if err == nil || !strings.Contains(err.Error(), "2001:db8:1::20") || !strings.Contains(err.Error(), "could not be read") {
			t.Errorf("%v: err = %v", args, err)
		}
	}
	// An ipv6_auto-only change does not send the alias list.
	if _, err := r.CallTool(t.Context(), "update_network_interface", map[string]interface{}{"interface": "eth0", "ipv6_auto": false, "dry_run": true}); err != nil {
		t.Errorf("ipv6_auto-only change: %v", err)
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Errorf("interface.update sent %d times", n)
	}
}

func TestUpdateNetworkConfigReportsAppliedPerGateway(t *testing.T) {
	r, sim, _ := netRegistry(t)
	// Applied.
	out, err := r.CallTool(t.Context(), "update_network_config", approve(t, r, "update_network_config", map[string]interface{}{"ipv4gateway": "192.0.2.254"}))
	if err != nil {
		t.Fatal(err)
	}
	m := decode(t, out)
	gw, _ := m["changed_gateways"].(map[string]interface{})
	if v4, _ := gw["ipv4"].(map[string]interface{}); m["status"] != "applied" || v4["status"] != "applied" || gw["ipv6"] != nil {
		t.Errorf("applied: %s", out)
	}
	// Saved, but TrueNAS kept the old default route.
	sim.mu.Lock()
	sim.stateOverride = map[string]interface{}{"ipv4gateway": "192.0.2.254"}
	sim.mu.Unlock()
	out, err = r.CallTool(t.Context(), "update_network_config", approve(t, r, "update_network_config", map[string]interface{}{"ipv4gateway": "192.0.2.1"}))
	if err != nil {
		t.Fatal(err)
	}
	m = decode(t, out)
	gw, _ = m["changed_gateways"].(map[string]interface{})
	v4, _ := gw["ipv4"].(map[string]interface{})
	if m["status"] != "saved_not_applied" || v4["status"] != "not_applied" || v4["applied"] != "192.0.2.254" ||
		!strings.Contains(m["message"].(string), "not in effect") {
		t.Errorf("not applied: %s", out)
	}
}

func TestUpdateNetworkConfigGatewaySubnetWarnings(t *testing.T) {
	r, _, _ := netRegistry(t)
	dry := func(args map[string]interface{}) string {
		t.Helper()
		out, err := r.CallTool(t.Context(), "update_network_config", mergeArgs(args, map[string]interface{}{"dry_run": true}))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := dry(map[string]interface{}{"ipv4gateway": "198.51.100.1"}); !strings.Contains(out, "IPv4 gateway 198.51.100.1 is not inside any IPv4 subnet") {
		t.Errorf("off-subnet IPv4 gateway: %s", out)
	}
	if out := dry(map[string]interface{}{"ipv4gateway": "192.0.2.254"}); strings.Contains(out, "not inside any") {
		t.Errorf("on-subnet IPv4 gateway warned: %s", out)
	}
	if out := dry(map[string]interface{}{"ipv6gateway": "2001:db8:99::1"}); !strings.Contains(out, "IPv6 gateway 2001:db8:99::1 is not inside any IPv6 subnet") {
		t.Errorf("off-subnet IPv6 gateway: %s", out)
	}
	// A zone-less link-local gateway gets neither warning.
	if out := dry(map[string]interface{}{"ipv6gateway": netTestRAGW}); strings.Contains(out, "installable") || strings.Contains(out, "not inside any") {
		t.Errorf("link-local gateway warned: %s", out)
	}
}

// TrueNAS rejects the zoned form fe80::1%<interface>; it is refused before
// any token is issued.
func TestUpdateNetworkConfigRefusesZonedGateway(t *testing.T) {
	r, _, fake := netRegistry(t)
	for _, args := range []map[string]interface{}{
		{"ipv6gateway": "fe80::1%eth0", "dry_run": true},
		{"ipv6gateway": "fe80::1%eth0"},
		{"ipv6gateway": "2001:db8::1%eth0"},
		{"nameserver1": "fe80::53%eth0"},
	} {
		out, err := r.CallTool(t.Context(), "update_network_config", args)
		if err == nil || !strings.Contains(err.Error(), "must not carry a %interface zone") || !strings.Contains(err.Error(), "without the zone") {
			t.Errorf("%v: err = %v", args, err)
		}
		if strings.Contains(out, "confirmation_token") {
			t.Errorf("%v: token issued: %s", args, out)
		}
	}
	if n := len(fake.called("network.configuration.update")); n != 0 {
		t.Errorf("update sent %d times", n)
	}
	// The zone-less form is accepted.
	if _, err := r.CallTool(t.Context(), "update_network_config", map[string]interface{}{"ipv6gateway": netTestRAGW, "dry_run": true}); err != nil {
		t.Errorf("zone-less link-local gateway: %v", err)
	}
}

func TestNetworkInterfaceWarnsAboutSLAACAddresses(t *testing.T) {
	r, sim, _ := netRegistry(t)
	const want = "can briefly remove the autoconfigured IPv6 addresses"
	dry := func(args map[string]interface{}) string {
		t.Helper()
		out, err := r.CallTool(t.Context(), "update_network_interface", mergeArgs(args, map[string]interface{}{"dry_run": true}))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	// ipv6_auto on (with a SLAAC address).
	if out := dry(map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{"192.0.2.20/24"}}); !strings.Contains(out, want) {
		t.Errorf("ipv6_auto on: %s", out)
	}
	// ipv6_auto off but autoconfigured addresses still on the interface.
	sim.mu.Lock()
	e := sim.db["eth0"]
	e.ipv6Auto = false
	sim.db["eth0"] = e
	sim.mu.Unlock()
	if out := dry(map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{"192.0.2.20/24"}}); !strings.Contains(out, want) {
		t.Errorf("autoconfigured addresses present: %s", out)
	}
	// Neither: no warning.
	sim.mu.Lock()
	sim.applied["eth0"] = e
	sim.mu.Unlock()
	if out := dry(map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{"192.0.2.20/24"}}); strings.Contains(out, want) {
		t.Errorf("no SLAAC: %s", out)
	}
}

func TestNetworkInterfaceDHCPTransitions(t *testing.T) {
	tests := []struct {
		name             string
		iface            simIface
		localIP          string
		args             map[string]interface{}
		wantBlocked      string
		wantPreviewFact  string
		wantPlannedDHCP  *bool
		wantSentDHCP     *bool
		wantAliasesAfter []string
		wantDHCPAfter    bool
	}{
		{
			name:    "DHCP to static succeeds",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":               "ens2",
				"ipv4_dhcp":               false,
				"add_aliases":             []interface{}{"192.0.2.32/24"},
				"checkin_timeout_seconds": 120.0,
			},
			wantPreviewFact:  "ipv4_dhcp: true -> false",
			wantPlannedDHCP:  boolPtr(false),
			wantSentDHCP:     boolPtr(false),
			wantAliasesAfter: []string{"192.0.2.32/24"},
			wantDHCPAfter:    false,
		},
		{
			name:    "DHCP to static on own interface keeping same IP succeeds",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":   "ens2",
				"ipv4_dhcp":   false,
				"add_aliases": []interface{}{"192.0.2.10/24"},
			},
			wantPreviewFact:  "ipv4_dhcp: true -> false",
			wantPlannedDHCP:  boolPtr(false),
			wantSentDHCP:     boolPtr(false),
			wantAliasesAfter: []string{"192.0.2.10/24"},
			wantDHCPAfter:    false,
		},
		{
			name:    "DHCP to static on own interface changing IP is refused",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":   "ens2",
				"ipv4_dhcp":   false,
				"add_aliases": []interface{}{"192.0.2.32/24"},
			},
			wantBlocked: "connected to TrueNAS through 192.0.2.10",
		},
		{
			name:    "IPv4 alias with DHCP still on is refused",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":   "ens2",
				"add_aliases": []interface{}{"192.0.2.32/24"},
			},
			wantBlocked: "ipv4_dhcp: false",
		},
		{
			name:    "IPv6 alias with DHCP still on is refused",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":   "ens2",
				"add_aliases": []interface{}{"2001:db8::32/64"},
			},
			wantBlocked: "ipv4_dhcp: false",
		},
		{
			name:    "adding alias while turning DHCP on is refused",
			iface:   simIface{ipv4DHCP: false},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":   "ens2",
				"ipv4_dhcp":   true,
				"add_aliases": []interface{}{"192.0.2.32/24"},
			},
			wantBlocked: "ipv4_dhcp: false",
		},
		{
			name:    "DHCP off with no static aliases is refused",
			iface:   simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24", ipv6Auto: true},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface": "ens2",
				"ipv4_dhcp": false,
			},
			wantBlocked: "no static IPv4 alias left",
		},
		{
			name:    "DHCP off while removing last static alias is refused",
			iface:   simIface{ipv4DHCP: true, static: []string{"192.0.2.32/24"}},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":      "ens2",
				"ipv4_dhcp":      false,
				"remove_aliases": []interface{}{"192.0.2.32/24"},
			},
			wantBlocked: "no static IPv4 alias left",
		},
		{
			name:    "DHCP off with existing static alias succeeds",
			iface:   simIface{ipv4DHCP: true, static: []string{"192.0.2.32/24"}},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface": "ens2",
				"ipv4_dhcp": false,
			},
			wantPreviewFact:  "ipv4_dhcp: true -> false",
			wantPlannedDHCP:  boolPtr(false),
			wantSentDHCP:     boolPtr(false),
			wantAliasesAfter: []string{"192.0.2.32/24"},
			wantDHCPAfter:    false,
		},
		{
			name:    "static to DHCP preview and execution",
			iface:   simIface{ipv4DHCP: false, static: []string{"192.0.2.32/24"}, dhcpAddr: "192.0.2.50/24"},
			localIP: "192.0.2.10",
			args: map[string]interface{}{
				"interface":      "ens2",
				"ipv4_dhcp":      true,
				"remove_aliases": []interface{}{"192.0.2.32/24"},
			},
			wantPreviewFact:  "ipv4_dhcp: false -> true",
			wantPlannedDHCP:  boolPtr(true),
			wantSentDHCP:     boolPtr(true),
			wantAliasesAfter: []string{},
			wantDHCPAfter:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, sim, fake := netRegistry(t)
			sim.mu.Lock()
			sim.db["ens2"] = tc.iface
			sim.applied["ens2"] = tc.iface
			sim.localIP = tc.localIP
			sim.mu.Unlock()

			dryOut, dryErr := r.CallTool(t.Context(), "update_network_interface", mergeArgs(tc.args, map[string]interface{}{"dry_run": true}))
			if tc.wantBlocked != "" {
				body := replyBody(t, dryErr)
				if body["status"] != "blocked" || !strings.Contains(blockedText(body), tc.wantBlocked) {
					t.Fatalf("dry_run blocked = %v, want substring %q", body, tc.wantBlocked)
				}
				// Unconfirmed call must also be blocked and issue no token.
				_, err := r.CallTool(t.Context(), "update_network_interface", tc.args)
				unconf := replyBody(t, err)
				if unconf["status"] != "blocked" || unconf["confirmation_token"] != nil || !strings.Contains(blockedText(unconf), tc.wantBlocked) {
					t.Fatalf("unconfirmed blocked = %v, want substring %q without token", unconf, tc.wantBlocked)
				}
				if n := len(fake.called("interface.update")) + len(fake.called("interface.commit")); n != 0 {
					t.Fatalf("refused call reached middleware %d times", n)
				}
				return
			}
			if dryErr != nil {
				t.Fatalf("dry_run failed: %v", dryErr)
			}
			env := decode(t, dryOut)
			preview := env["preview"].(map[string]interface{})
			curState := preview["current_state"].(map[string]interface{})
			if curState["ipv4_dhcp"] != tc.iface.ipv4DHCP {
				t.Errorf("current_state.ipv4_dhcp = %v, want %v", curState["ipv4_dhcp"], tc.iface.ipv4DHCP)
			}
			cs := preview["confirm_summary"].(map[string]interface{})
			facts := strings.Join(toStrings(cs["facts"]), "\n")
			if tc.wantPreviewFact != "" && !strings.Contains(facts, tc.wantPreviewFact) {
				t.Errorf("confirm_summary.facts = %q, want %q", facts, tc.wantPreviewFact)
			}
			if tc.wantPreviewFact != "" {
				plan, err := planUpdateNetworkInterface(t.Context(), r.client, tc.args)
				if err != nil {
					t.Fatalf("planUpdateNetworkInterface failed: %v", err)
				}
				confirmText := elicitationMessage("update_network_interface", dryOut, plan, tc.args, false)
				if !strings.Contains(confirmText, tc.wantPreviewFact) {
					t.Errorf("confirmation text = %q, want %q", confirmText, tc.wantPreviewFact)
				}
			}
			actions := preview["planned_actions"].([]interface{})
			details := actions[0].(map[string]interface{})["details"].(map[string]interface{})
			if tc.wantPlannedDHCP != nil && details["ipv4_dhcp"] != *tc.wantPlannedDHCP {
				t.Errorf("planned_actions[0].details.ipv4_dhcp = %v, want %v", details["ipv4_dhcp"], *tc.wantPlannedDHCP)
			}

			out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", tc.args))
			if err != nil {
				t.Fatalf("execute failed: %v", err)
			}
			m := decode(t, out)
			if m["status"] != "awaiting_checkin" || m["executed"] != true {
				t.Fatalf("reply = %s", out)
			}
			upd := callParams(t, fake, "interface.update")
			if len(upd) != 1 {
				t.Fatalf("interface.update calls = %d, want 1", len(upd))
			}
			sent := upd[0][1].(map[string]interface{})
			if tc.wantSentDHCP != nil && sent["ipv4_dhcp"] != *tc.wantSentDHCP {
				t.Errorf("interface.update ipv4_dhcp = %v, want %v", sent["ipv4_dhcp"], *tc.wantSentDHCP)
			}
			ifaceNow := m["interface_now"].(map[string]interface{})
			if ifaceNow["ipv4_dhcp"] != tc.wantDHCPAfter {
				t.Errorf("interface_now.ipv4_dhcp = %v, want %v", ifaceNow["ipv4_dhcp"], tc.wantDHCPAfter)
			}
			gotAliases := toStrings(ifaceNow["configured_aliases"])
			if len(gotAliases) != len(tc.wantAliasesAfter) {
				t.Fatalf("configured_aliases = %v, want %v", gotAliases, tc.wantAliasesAfter)
			}
			for i := range gotAliases {
				if gotAliases[i] != tc.wantAliasesAfter[i] {
					t.Errorf("configured_aliases[%d] = %q, want %q", i, gotAliases[i], tc.wantAliasesAfter[i])
				}
			}

			chkOut, err := r.CallTool(t.Context(), "checkin_network_changes", nil)
			if err != nil {
				t.Fatalf("checkin failed: %v", err)
			}
			if decode(t, chkOut)["status"] != "checked_in" {
				t.Errorf("checkin reply = %s", chkOut)
			}
		})
	}
}

func TestNetworkInterfacePostCommitVerificationFailure(t *testing.T) {
	tests := []struct {
		name             string
		commitOverride   func(db map[string]simIface)
		failPostRead     bool
		rollbackErr      map[string]interface{}
		wantDiffSubstrs  []string
		wantRollbackCall int
		wantPendingAfter bool
	}{
		{
			name: "DHCP stayed on and alias dropped",
			commitOverride: func(db map[string]simIface) {
				db["ens2"] = simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"}
			},
			wantDiffSubstrs:  []string{"ipv4_dhcp: requested false, configured true", "aliases: requested [192.0.2.32/24], configured []"},
			wantRollbackCall: 1,
			wantPendingAfter: false,
		},
		{
			name: "DHCP turned off but alias dropped",
			commitOverride: func(db map[string]simIface) {
				db["ens2"] = simIface{ipv4DHCP: false}
			},
			wantDiffSubstrs:  []string{"aliases: requested [192.0.2.32/24], configured []"},
			wantRollbackCall: 1,
			wantPendingAfter: false,
		},
		{
			name: "alias saved but DHCP stayed on",
			commitOverride: func(db map[string]simIface) {
				db["ens2"] = simIface{ipv4DHCP: true, static: []string{"192.0.2.32/24"}}
			},
			wantDiffSubstrs:  []string{"ipv4_dhcp: requested false, configured true"},
			wantRollbackCall: 1,
			wantPendingAfter: false,
		},
		{
			name:             "post-commit interface query fails",
			failPostRead:     true,
			wantRollbackCall: 1,
			wantPendingAfter: false,
		},
		{
			name: "mismatch when rollback also fails refuses later checkin",
			commitOverride: func(db map[string]simIface) {
				db["ens2"] = simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"}
			},
			rollbackErr:      map[string]interface{}{"code": -32000, "message": "rollback busy"},
			wantDiffSubstrs:  []string{"ipv4_dhcp: requested false, configured true"},
			wantRollbackCall: 1,
			wantPendingAfter: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, sim, fake := netRegistry(t)
			sim.mu.Lock()
			ens2 := simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"}
			sim.db["ens2"] = ens2
			sim.applied["ens2"] = ens2
			sim.commitOverride = tc.commitOverride
			sim.rollbackErr = tc.rollbackErr
			sim.mu.Unlock()

			if tc.failPostRead {
				var committed bool
				base := fake.handle
				fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
					if method == "interface.commit" {
						committed = true
					}
					if committed && method == "interface.query" {
						return nil, map[string]interface{}{"code": -32000, "message": "query unavailable"}, true
					}
					return base(method, raw)
				}
			}

			args := map[string]interface{}{
				"interface":               "ens2",
				"ipv4_dhcp":               false,
				"add_aliases":             []interface{}{"192.0.2.32/24"},
				"checkin_timeout_seconds": 120.0,
			}
			_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
			body := replyBody(t, err)
			if body["status"] != "verification_failed" || body["status"] == "awaiting_checkin" {
				t.Fatalf("status = %v, want verification_failed; body = %v", body["status"], body)
			}
			if body["executed"] != false {
				t.Errorf("executed = %v, want false", body["executed"])
			}
			if body["next_steps"] != nil {
				t.Errorf("next_steps should be omitted on verification failure, got %v", body["next_steps"])
			}
			if msg, _ := body["message"].(string); !strings.Contains(msg, "Do not check in") {
				t.Errorf("message = %q, want check-in warning", msg)
			}
			if len(tc.wantDiffSubstrs) > 0 {
				diffs := strings.Join(toStrings(body["differences"]), "; ")
				for _, want := range tc.wantDiffSubstrs {
					if !strings.Contains(diffs, want) {
						t.Errorf("differences = %q, want substring %q", diffs, want)
					}
				}
				if body["requested"] == nil || body["configured"] == nil {
					t.Errorf("expected requested and configured in reply: %v", body)
				}
			}
			if got := len(fake.called("interface.rollback")); got != tc.wantRollbackCall {
				t.Errorf("interface.rollback calls = %d, want %d", got, tc.wantRollbackCall)
			}
			sim.mu.Lock()
			hasPending := sim.saved != nil
			sim.mu.Unlock()
			if hasPending != tc.wantPendingAfter {
				t.Errorf("pending after failure = %v, want %v", hasPending, tc.wantPendingAfter)
			}
			// Must never allow checkin_network_changes after a verification failure.
			_, chkErr := r.CallTool(t.Context(), "checkin_network_changes", nil)
			if chkBody := replyBody(t, chkErr); chkBody["status"] != "blocked" {
				t.Errorf("checkin after verification failure should be blocked, got %v", chkBody)
			}
			if n := len(fake.called("interface.checkin")); n != 0 {
				t.Errorf("interface.checkin called %d times after verification failure", n)
			}
		})
	}
}

// setIface puts the same configuration in the saved and applied state.
func (s *netSim) setIface(name string, i simIface) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.db[name] = i
	s.applied[name] = i
}

func (s *netSim) setLocalIP(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.localIP = ip
}

func dryNet(t *testing.T, r *Registry, args map[string]interface{}) (string, error) {
	t.Helper()
	return r.CallTool(t.Context(), "update_network_interface", mergeArgs(args, map[string]interface{}{"dry_run": true}))
}

func wantNetBlocked(t *testing.T, r *Registry, fake *fakeMiddleware, args map[string]interface{}, want string) {
	t.Helper()
	_, err := dryNet(t, r, args)
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), want) {
		t.Errorf("%v: blocked = %v, want substring %q", args, body, want)
	}
	if n := len(fake.called("interface.update")) + len(fake.called("interface.commit")); n != 0 {
		t.Errorf("%v: refused call reached the middleware %d times", args, n)
	}
}

// While DHCP is on TrueNAS does not apply the first static alias, so
// turning DHCP on drops it.
func TestNetworkInterfaceDHCPDropsFirstAlias(t *testing.T) {
	t.Run("static to DHCP over the only static address is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "ipv4_dhcp": true}, "the first static alias on ens2")
	})
	t.Run("static to DHCP over the first of two aliases is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.20/24", "192.0.2.21/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "ipv4_dhcp": true}, "the first static alias on ens2")
	})
	t.Run("removing the first alias on a DHCP interface promotes the one in use", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.21/24", "192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "remove_aliases": []interface{}{"192.0.2.21/24"}}, "the first static alias on ens2")
	})
	t.Run("removing a later alias in use on a DHCP interface is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.21/24", "192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "remove_aliases": []interface{}{"192.0.2.20/24"}}, "which this change removes")
	})
	t.Run("static to DHCP over a second alias is allowed", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.21/24", "192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		args := map[string]interface{}{"interface": "ens2", "ipv4_dhcp": true}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "keeps 192.0.2.21/24 saved as the interface's first address but does not apply it") {
			t.Errorf("no first-alias warning: %s", out)
		}
		out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatal(err)
		}
		m := decode(t, out)
		if m["status"] != "awaiting_checkin" {
			t.Fatalf("reply: %s", out)
		}
		var applied []string
		for _, a := range m["interface_now"].(map[string]interface{})["applied_addresses"].([]interface{}) {
			applied = append(applied, a.(map[string]interface{})["address"].(string))
		}
		got := strings.Join(applied, " ")
		if strings.Contains(got, "192.0.2.21/24") || !strings.Contains(got, "192.0.2.20/24") || !strings.Contains(got, "192.0.2.50/24") {
			t.Errorf("applied addresses after DHCP on = %v, want the lease and 192.0.2.20/24 but not the first alias", applied)
		}
		if out, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil || decode(t, out)["status"] != "checked_in" {
			t.Errorf("checkin: %v %s", err, out)
		}
	})
}

// While both DHCP and SLAAC are on, interface.query does not report the
// first static alias and any update drops it. Turning ipv4_dhcp or ipv6_auto
// off is allowed with a warning; changes that leave static aliases with both
// still on are refused.
func TestNetworkInterfaceDHCPAndSLAACHideFirstAlias(t *testing.T) {
	t.Run("leaving static aliases with DHCP and SLAAC both on is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.21/24", "192.0.2.22/24", "192.0.2.23/24"}, dhcpAddr: "192.0.2.50/24"})
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "remove_aliases": []interface{}{"192.0.2.22/24"}}, "neither applies nor reports")
	})
	t.Run("turning ipv6_auto off warns about hidden first alias and newly unapplied first alias", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
		args := map[string]interface{}{"interface": "ens2", "ipv6_auto": false}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry run: %v", err)
		}
		assertContainsAll(t, "ipv6_auto off warnings", out,
			"does not report a static address saved earlier",
			"keeps 192.0.2.22/24 saved as the interface's first address but does not apply it",
		)
		out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil || decode(t, out)["status"] != "awaiting_checkin" {
			t.Fatalf("execute: %v %s", err, out)
		}
	})
	t.Run("turning ipv6_auto off while connected via visible alias fires first-static-alias refusal", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.22")
		_, err := r.CallTool(t.Context(), "update_network_interface", map[string]interface{}{
			"interface": "ens2",
			"ipv6_auto": false,
		})
		body := replyBody(t, err)
		if body["status"] != "blocked" {
			t.Fatalf("status = %v, want blocked (%v)", body["status"], err)
		}
		blocked := blockedText(body)
		if !strings.Contains(blocked, "the first static alias") || !strings.Contains(blocked, "does not apply it while DHCP is on") {
			t.Errorf("blocked = %q, want first-static-alias refusal", blocked)
		}
		if strings.Contains(blocked, "matches both the current DHCP address") {
			t.Errorf("blocked = %q, must not claim address matches current DHCP address when SLAAC was on", blocked)
		}
		if len(fake.called("interface.update")) != 0 || len(fake.called("interface.commit")) != 0 {
			t.Errorf("blocked call wrote to middleware")
		}
	})
	t.Run("turning ipv4_dhcp off on dual-auto with static alias warns and succeeds", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
		args := map[string]interface{}{"interface": "ens2", "ipv4_dhcp": false}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry run: %v", err)
		}
		assertContainsAll(t, "ipv4_dhcp off warnings", out, "does not report a static address saved earlier")
		out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil || decode(t, out)["status"] != "awaiting_checkin" {
			t.Fatalf("execute: %v %s", err, out)
		}
	})
	t.Run("connected DHCP lease matching first saved static alias refuses accurately", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.50/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.50")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"192.0.2.22/24"},
		}, "matches both the current DHCP address and the first saved static alias")
	})
	t.Run("ending with DHCP, SLAAC and static aliases is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "ipv6_auto": true}, "neither applies nor reports")
		sim.setIface("ens3", simIface{ipv6Auto: true, static: []string{"192.0.2.31/24", "192.0.2.32/24"}, dhcpAddr: "192.0.2.51/24"})
		wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens3", "ipv4_dhcp": true}, "neither applies nor reports")
	})
	t.Run("DHCP and SLAAC with no visible aliases to static warns and verifies", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		// A first address saved earlier that interface.query does not show.
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.99/24"}, dhcpAddr: "192.0.2.50/24"})
		args := map[string]interface{}{"interface": "ens2", "ipv4_dhcp": false, "add_aliases": []interface{}{"192.0.2.32/24"}}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "does not report a static address saved earlier") {
			t.Errorf("no hidden-address warning: %s", out)
		}
		out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatal(err)
		}
		if m := decode(t, out); m["status"] != "awaiting_checkin" {
			t.Fatalf("reply: %s", out)
		}
		if got := sim.dbAliases("ens2"); len(got) != 1 || got[0] != "192.0.2.32/24" {
			t.Errorf("saved aliases = %v, want [192.0.2.32/24]", got)
		}
	})
	t.Run("static to DHCP and SLAAC with no aliases left verifies", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.21/24"}, dhcpAddr: "192.0.2.50/24"})
		args := map[string]interface{}{"interface": "ens2", "ipv4_dhcp": true, "ipv6_auto": true, "remove_aliases": []interface{}{"192.0.2.21/24"}}
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatal(err)
		}
		if m := decode(t, out); m["status"] != "awaiting_checkin" {
			t.Fatalf("reply: %s", out)
		}
	})
}

func TestNetworkInterfaceDHCPOffNeedsIPv4Alias(t *testing.T) {
	r, sim, fake := netRegistry(t)
	sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"2001:db8::32/64"}, dhcpAddr: "192.0.2.50/24"})
	wantNetBlocked(t, r, fake, map[string]interface{}{"interface": "ens2", "ipv4_dhcp": false}, "no static IPv4 alias left")
}

func TestNetworkInterfaceDHCPOffWarnsAboutLeaseRoutes(t *testing.T) {
	r, sim, _ := netRegistry(t)
	sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.50/24"})
	args := map[string]interface{}{"interface": "ens2", "ipv4_dhcp": false, "add_aliases": []interface{}{"192.0.2.32/24"}}
	const want = "the DHCP lease may be providing them"
	out, err := dryNet(t, r, args)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, want) {
		t.Errorf("warning with a saved gateway and nameserver: %s", out)
	}
	sim.mu.Lock()
	sim.cfg["ipv4gateway"] = ""
	sim.cfg["nameserver1"] = ""
	sim.mu.Unlock()
	out, err = dryNet(t, r, args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, want) || !strings.Contains(out, "has no saved IPv4 default gateway and nameservers") {
		t.Errorf("no lease route warning: %s", out)
	}
}

func TestNetworkInterfaceUnknownConnectionAddress(t *testing.T) {
	r, sim, fake := netRegistry(t)
	sim.setIface("ens2", simIface{static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
	sim.setLocalIP("")
	for _, args := range []map[string]interface{}{
		{"interface": "ens2", "ipv4_dhcp": true},
		{"interface": "ens2", "remove_aliases": []interface{}{"192.0.2.22/24"}},
		{"interface": "eth0", "ipv6_auto": false},
	} {
		wantNetBlocked(t, r, fake, args, "could not tell which TrueNAS address")
	}
	out, err := dryNet(t, r, map[string]interface{}{"interface": "ens2", "add_aliases": []interface{}{"192.0.2.23/24"}})
	if err != nil || !strings.Contains(out, "Could not tell which TrueNAS address this server is connected to") {
		t.Errorf("adding with an unknown connection address: %v %s", err, out)
	}
}

// A link-local connection address stays whatever the change does.
func TestNetworkInterfaceLinkLocalConnectionRemains(t *testing.T) {
	r, sim, _ := netRegistry(t)
	sim.setIface("eth0", simIface{static: []string{netTestStatic4}})
	sim.setLocalIP("fe80::a00:27ff:fe00:1")
	out, err := dryNet(t, r, map[string]interface{}{"interface": "eth0", "remove_aliases": []interface{}{netTestStatic4}})
	if err != nil {
		t.Fatalf("link-local connection: %v", err)
	}
	if !strings.Contains(out, "This server's connection uses fe80::a00:27ff:fe00:1 on eth0") {
		t.Errorf("no connection warning: %s", out)
	}
}

// A change that sends no ipv4_dhcp is still bound to the DHCP state shown
// in the preview.
func TestNetworkInterfaceTokenBoundToPreviousDHCP(t *testing.T) {
	r, sim, fake := netRegistry(t)
	sim.setIface("ens2", simIface{static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
	args := map[string]interface{}{"interface": "ens2", "remove_aliases": []interface{}{"192.0.2.22/24"}}
	call := approve(t, r, "update_network_interface", args)
	sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.50/24"})
	if _, err := r.CallTool(t.Context(), "update_network_interface", call); err == nil {
		t.Error("token accepted after ipv4_dhcp changed")
	}
	if n := len(fake.called("interface.update")); n != 0 {
		t.Errorf("interface.update sent %d times", n)
	}
}

func TestRollbackPendingResults(t *testing.T) {
	failure := map[string]interface{}{"code": -32000, "message": "busy"}
	for _, tc := range []struct {
		name               string
		staged             bool
		pendingErr, rbErr  map[string]interface{}
		wantOK             bool
		wantNote           string
		wantRollbackCalled int
	}{
		{name: "nothing pending", wantOK: true, wantNote: "no pending interface changes remained"},
		{name: "pending rolled back", staged: true, wantOK: true, wantNote: "reverted with interface.rollback", wantRollbackCalled: 1},
		{name: "rollback fails", staged: true, rbErr: failure, wantNote: "automatic rollback failed", wantRollbackCalled: 1},
		{name: "pending unreadable, rollback works", pendingErr: failure, wantOK: true, wantNote: "reverted with interface.rollback", wantRollbackCalled: 1},
		{name: "pending unreadable, rollback fails", pendingErr: failure, rbErr: failure, wantNote: "could not check for pending changes", wantRollbackCalled: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, sim, fake := netRegistry(t)
			sim.mu.Lock()
			if tc.staged {
				sim.saved = copyIfaces(sim.db)
			}
			sim.pendingErr, sim.rollbackErr = tc.pendingErr, tc.rbErr
			sim.mu.Unlock()
			ok, note := rollbackPending(t.Context(), r.client)
			if ok != tc.wantOK || !strings.Contains(note, tc.wantNote) {
				t.Errorf("rollbackPending = %v, %q; want %v, %q", ok, note, tc.wantOK, tc.wantNote)
			}
			if n := len(fake.called("interface.rollback")); n != tc.wantRollbackCalled {
				t.Errorf("interface.rollback calls = %d, want %d", n, tc.wantRollbackCalled)
			}
		})
	}
}

// netRegistryForSim connects a separate server instance (with its own empty
// in-memory state) to an existing simulated TrueNAS system, optionally over
// a different local IP address.
func netRegistryForSim(t *testing.T, sim *netSim, localIP string) (*Registry, *fakeMiddleware) {
	t.Helper()
	return netRegistryForSimKey(t, sim, localIP, "1-testkey")
}

// netRegistryForSimKey is netRegistryForSim with the given API key.
func netRegistryForSimKey(t *testing.T, sim *netSim, localIP, apiKey string) (*Registry, *fakeMiddleware) {
	t.Helper()
	fake := &fakeMiddleware{handle: func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
		if method == "interface.websocket_local_ip" && localIP != "" {
			return localIP, nil, true
		}
		return sim.handle(method, raw)
	}}
	client, _ := newFakeClientFromKey(t, fake, apiKey)
	return NewRegistry(client, nil), fake
}

func TestNetworkInterfaceOneStepDHCPMigrationWithCrossInstanceCheckin(t *testing.T) {
	for _, dropOnCommit := range []bool{true, false} {
		name := "commit_returns_before_drop"
		if dropOnCommit {
			name = "connection_drops_during_commit"
		}
		t.Run(name, func(t *testing.T) {
			r1, sim, fake1 := netRegistry(t)
			sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
			sim.setLocalIP("192.0.2.10")

			args := map[string]interface{}{
				"interface":               "ens2",
				"ipv4_dhcp":               false,
				"add_aliases":             []interface{}{"192.0.2.32/24"},
				"migrate_connection":      true,
				"checkin_timeout_seconds": 120.0,
			}

			// Preview must warn clearly about session move, gateway/DNS
			// implications, and same-subnet primary/secondary risk.
			dryOut, err := dryNet(t, r1, args)
			if err != nil {
				t.Fatalf("dry_run failed: %v", err)
			}
			for _, want := range []string{
				"migrate_connection is enabled",
				"session will drop during interface.commit",
				"checkin_token",
				"Gateway and DNS after leaving DHCP",
				"promote_secondaries is 0",
			} {
				if !strings.Contains(dryOut, want) {
					t.Errorf("preview missing %q:\n%s", want, dryOut)
				}
			}

			if dropOnCommit {
				fake1.drop = func(method string) bool {
					if method == "interface.commit" {
						fake1.refuse.Store(true)
						return true
					}
					return false
				}
			}

			out, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", args))
			if err != nil {
				t.Fatalf("execute failed: %v", err)
			}
			m := decode(t, out)
			if m["status"] != "awaiting_checkin" || m["executed"] != true || m["migrating_connection"] != true {
				t.Fatalf("unexpected migration reply: %s", out)
			}
			tok, _ := m["checkin_token"].(string)
			if !strings.HasPrefix(tok, checkinTokenPrefix) {
				t.Fatalf("checkin_token = %q, want prefix %q", tok, checkinTokenPrefix)
			}
			if dropOnCommit {
				if m["connection_dropped"] != true || m["verified"] != false {
					t.Errorf("expected connection_dropped=true, verified=false: %s", out)
				}
			}
			if !r1.IsCheckinToken(tok) {
				t.Errorf("originating registry rejected its own live checkin_token")
			}

			// A different server instance connected over the new static address.
			r2, fake2 := netRegistryForSim(t, sim, "192.0.2.32")

			// Without the token, the second instance must refuse the foreign change.
			_, err = r2.CallTool(t.Context(), "checkin_network_changes", nil)
			if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "not committed by this server") {
				t.Fatalf("foreign checkin without token = %v", body)
			}
			if n := len(fake2.called("interface.checkin")); n != 0 {
				t.Fatalf("interface.checkin called %d times without token", n)
			}

			// Dry run with the token succeeds and does not consume the token.
			chkDry, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{
				"checkin_token": tok,
				"dry_run":       true,
			})
			if err != nil {
				t.Fatalf("checkin dry_run with token failed: %v", err)
			}
			if !strings.Contains(chkDry, "192.0.2.32/24") || len(fake2.called("interface.checkin")) != 0 {
				t.Errorf("checkin dry_run unexpected: %s", chkDry)
			}

			// Real check-in with the token succeeds from the second instance.
			chkOut, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{
				"checkin_token": tok,
			})
			if err != nil {
				t.Fatalf("checkin with token failed: %v", err)
			}
			cm := decode(t, chkOut)
			if cm["status"] != "checked_in" || cm["executed"] != true || cm["checked_in_with_token"] != true {
				t.Fatalf("checkin reply = %s", chkOut)
			}
			if len(fake2.called("interface.checkin")) != 1 {
				t.Fatalf("interface.checkin calls = %d, want 1", len(fake2.called("interface.checkin")))
			}

			// A late timer expiry must not roll back a checked-in migration.
			sim.expire()
			sim.mu.Lock()
			ens2 := sim.db["ens2"]
			sim.mu.Unlock()
			if ens2.ipv4DHCP || len(ens2.static) != 1 || ens2.static[0] != "192.0.2.32/24" {
				t.Errorf("ens2 after check-in = %+v, want static 192.0.2.32/24", ens2)
			}
		})
	}
}

func TestNetworkInterfaceMigrationPreviewWarnings(t *testing.T) {
	t.Run("different subnet has off-subnet gateway warning and no same-subnet warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("eth0", simIface{}) // no other interface on 192.0.2.0/24
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		args := map[string]interface{}{
			"interface":          "ens2",
			"ipv4_dhcp":          false,
			"add_aliases":        []interface{}{"198.51.100.32/24"},
			"migrate_connection": true,
		}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if strings.Contains(out, "promote_secondaries") {
			t.Errorf("unexpected same-subnet warning for different subnet:\n%s", out)
		}
		if !strings.Contains(out, "Saved IPv4 default gateway 192.0.2.1 is not inside the new static IPv4 subnet") {
			t.Errorf("expected off-subnet gateway warning:\n%s", out)
		}
	})

	t.Run("missing gateway and nameservers warns when leaving DHCP", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		sim.mu.Lock()
		sim.cfg["ipv4gateway"] = ""
		sim.cfg["nameserver1"] = ""
		sim.mu.Unlock()
		args := map[string]interface{}{
			"interface":          "ens2",
			"ipv4_dhcp":          false,
			"add_aliases":        []interface{}{"192.0.2.32/24"},
			"migrate_connection": true,
		}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if !strings.Contains(out, "has no saved IPv4 default gateway and nameservers") {
			t.Errorf("expected missing gateway/nameserver warning:\n%s", out)
		}
	})
}

func TestNetworkInterfaceMigrationTimeoutRollsBack(t *testing.T) {
	r1, sim, fake1 := netRegistry(t)
	sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
	sim.setLocalIP("192.0.2.10")
	fake1.drop = func(method string) bool {
		if method == "interface.commit" {
			fake1.refuse.Store(true)
			return true
		}
		return false
	}

	args := map[string]interface{}{
		"interface":               "ens2",
		"ipv4_dhcp":               false,
		"add_aliases":             []interface{}{"192.0.2.32/24"},
		"migrate_connection":      true,
		"checkin_timeout_seconds": 30.0,
	}
	out, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", args))
	if err != nil {
		t.Fatalf("migration execute failed: %v", err)
	}
	tok := decode(t, out)["checkin_token"].(string)

	// Nobody checks in before the timeout: middleware rolls back.
	sim.expire()

	sim.mu.Lock()
	ens2 := sim.db["ens2"]
	sim.mu.Unlock()
	if !ens2.ipv4DHCP || len(ens2.static) != 0 {
		t.Fatalf("ens2 was not rolled back after timeout: %+v", ens2)
	}

	// Late check-in attempt from another instance with the token is refused.
	r2, fake2 := netRegistryForSim(t, sim, "192.0.2.10")
	_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "nothing is waiting for check-in") {
		t.Errorf("checkin after timeout = %v", body)
	}
	if n := len(fake2.called("interface.checkin")); n != 0 {
		t.Errorf("interface.checkin called %d times after timeout", n)
	}
}

func TestNetworkInterfaceMigrationRefusals(t *testing.T) {
	t.Run("no applied static IPv4 left", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		// IPv6-only static replacement on an IPv4 DHCP interface.
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":          "ens2",
			"ipv4_dhcp":          false,
			"add_aliases":        []interface{}{"2001:db8::32/64"},
			"migrate_connection": true,
		}, "no applied static IPv4 address")

		// Turning DHCP on while connected through the only static alias:
		// TrueNAS does not apply the first static alias while DHCP is on.
		sim.setIface("ens3", simIface{static: []string{"192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":          "ens3",
			"ipv4_dhcp":          true,
			"migrate_connection": true,
		}, "no applied static IPv4 address")
	})

	t.Run("unknown connection address still refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":          "ens2",
			"ipv4_dhcp":          false,
			"add_aliases":        []interface{}{"192.0.2.32/24"},
			"migrate_connection": true,
		}, "could not tell which TrueNAS address")
	})

	t.Run("DHCP+SLAAC turning ipv4_dhcp off with migrate_connection warns and succeeds", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, ipv6Auto: true, static: []string{"192.0.2.21/24", "192.0.2.22/24"}, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		args := map[string]interface{}{
			"interface":          "ens2",
			"ipv4_dhcp":          false,
			"migrate_connection": true,
		}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry run: %v", err)
		}
		assertContainsAll(t, "migration preview", out, "does not report a static address saved earlier")
	})

	t.Run("adding alias while DHCP stays on still refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":          "ens2",
			"add_aliases":        []interface{}{"192.0.2.32/24"},
			"migrate_connection": true,
		}, "ipv4_dhcp: false")
	})
}

func TestCheckinTokenValidation(t *testing.T) {
	r1, sim, _ := netRegistry(t)
	sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
	sim.setLocalIP("192.0.2.10")

	args := map[string]interface{}{
		"interface":          "ens2",
		"ipv4_dhcp":          false,
		"add_aliases":        []interface{}{"192.0.2.32/24"},
		"migrate_connection": true,
	}
	out, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", args))
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	validTok := decode(t, out)["checkin_token"].(string)

	r2, fake2 := netRegistryForSim(t, sim, "192.0.2.32")

	// Malformed token is refused.
	for _, bad := range []string{"not-a-token", "tnchk1.e30", "tnchk2.!!!", "tnchk2.e30", "tnchk2.e30.AAAA", "tnchk2.e30.!!!"} {
		_, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": bad})
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "invalid checkin_token") {
			t.Errorf("bad token %q: %v", bad, body)
		}
	}

	// Expired token is refused.
	sysID, err := readSystemIdentity(t.Context(), r1.client, "00:00:5e:00:53:01")
	if err != nil {
		t.Fatal(err)
	}
	expiredTok, _, err := mintCheckinToken(
		checkinKey(r1.client), sysID, "ens2",
		ifaceSetting{Aliases: []string{"192.0.2.32/24"}, IPv4DHCP: false},
		ifaceSetting{Aliases: []string{}, IPv4DHCP: true},
		time.Now().Add(-5*time.Minute),
		time.Now().Add(-2*time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": expiredTok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "expired") {
		t.Errorf("expired token: %v", body)
	}

	// Token issued for System A is refused on System B (different hostname).
	rOther, simOther, fakeOther := netRegistry(t)
	simOther.mu.Lock()
	simOther.sysInfo = map[string]interface{}{"hostname": "other-nas", "version": "25.10.0"}
	simOther.db["ens2"] = simIface{ipv4DHCP: false, static: []string{"192.0.2.32/24"}}
	simOther.applied["ens2"] = simOther.db["ens2"]
	simOther.saved = copyIfaces(simOther.db)
	simOther.timer = 60
	simOther.mu.Unlock()
	_, err = rOther.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": validTok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "different TrueNAS system") {
		t.Errorf("other system token: %v", body)
	}
	if len(fakeOther.called("interface.checkin")) != 0 {
		t.Errorf("other system checked in!")
	}

	// Token is refused when the pending interface config differs (e.g. a
	// different change or wrong primary alias is waiting on TrueNAS).
	sim.mu.Lock()
	sim.db["ens2"] = simIface{ipv4DHCP: false, static: []string{"192.0.2.99/24"}}
	sim.mu.Unlock()
	_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": validTok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "does not match checkin_token") {
		t.Errorf("mismatched pending config: %v", body)
	}
	if len(fake2.called("interface.checkin")) != 0 {
		t.Errorf("mismatched config was checked in")
	}

	// Restore matching config, check in once, then replay must be refused.
	sim.mu.Lock()
	sim.db["ens2"] = simIface{ipv4DHCP: false, static: []string{"192.0.2.32/24"}}
	sim.mu.Unlock()
	if _, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": validTok}); err != nil {
		t.Fatalf("valid checkin failed: %v", err)
	}
	// Simulate another pending change appearing later with the same config.
	sim.mu.Lock()
	sim.saved = copyIfaces(sim.db)
	sim.timer = 60
	sim.mu.Unlock()
	_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": validTok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "already used") {
		t.Errorf("replayed token: %v", body)
	}
}

func TestNetworkInterfaceAliasOrderAndPrimaryAlias(t *testing.T) {
	t.Run("add_aliases preserves order instead of sorting alphabetically", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")

		args := map[string]interface{}{
			"interface":   "ens2",
			"ipv4_dhcp":   false,
			"add_aliases": []interface{}{"192.0.2.32/24", "192.0.2.10/24"},
		}
		dryOut, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		preview := decode(t, dryOut)["preview"].(map[string]interface{})
		actions := preview["planned_actions"].([]interface{})
		details := actions[0].(map[string]interface{})["details"].(map[string]interface{})
		gotPlanned := toStrings(details["aliases"])
		if len(gotPlanned) != 2 || gotPlanned[0] != "192.0.2.32/24" || gotPlanned[1] != "192.0.2.10/24" {
			t.Fatalf("planned aliases = %v, want [192.0.2.32/24 192.0.2.10/24]", gotPlanned)
		}
		if details["primary_alias"] != "192.0.2.32/24" {
			t.Errorf("planned primary_alias = %v, want 192.0.2.32/24", details["primary_alias"])
		}
		if !strings.Contains(dryOut, "primary alias: 192.0.2.32/24") {
			t.Errorf("confirm_summary missing primary alias:\n%s", dryOut)
		}

		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("execute failed: %v", err)
		}
		// Check exact order sent to interface.update.
		upd := callParams(t, fake, "interface.update")
		sentAliases := upd[0][1].(map[string]interface{})["aliases"].([]interface{})
		if sentAliases[0].(map[string]interface{})["address"] != "192.0.2.32" ||
			sentAliases[1].(map[string]interface{})["address"] != "192.0.2.10" {
			t.Fatalf("sent aliases order = %v", sentAliases)
		}
		// Check configured_aliases in reply and query_network_interfaces preserve order.
		m := decode(t, out)
		gotConfigured := toStrings(m["interface_now"].(map[string]interface{})["configured_aliases"])
		if len(gotConfigured) != 2 || gotConfigured[0] != "192.0.2.32/24" || gotConfigured[1] != "192.0.2.10/24" {
			t.Fatalf("interface_now.configured_aliases = %v, want [192.0.2.32/24 192.0.2.10/24]", gotConfigured)
		}
		if _, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil {
			t.Fatalf("checkin failed: %v", err)
		}
		qOut, err := r.CallTool(t.Context(), "query_network_interfaces", map[string]interface{}{"name": "ens2"})
		if err != nil {
			t.Fatal(err)
		}
		qIface := decode(t, qOut)["interfaces"].([]interface{})[0].(map[string]interface{})
		qAliases := toStrings(qIface["configured_aliases"])
		if len(qAliases) != 2 || qAliases[0] != "192.0.2.32/24" || qAliases[1] != "192.0.2.10/24" {
			t.Fatalf("query configured_aliases = %v, want [192.0.2.32/24 192.0.2.10/24]", qAliases)
		}
	})

	t.Run("removing old aliases lets new add_aliases first entry become primary", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24"}})
		sim.setLocalIP("192.0.2.99") // connected on eth0

		args := map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"192.0.2.10/24"},
			"add_aliases":    []interface{}{"192.0.2.40/24", "192.0.2.20/24"},
		}
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("execute failed: %v", err)
		}
		got := toStrings(decode(t, out)["interface_now"].(map[string]interface{})["configured_aliases"])
		if len(got) != 2 || got[0] != "192.0.2.40/24" || got[1] != "192.0.2.20/24" {
			t.Fatalf("configured_aliases = %v, want [192.0.2.40/24 192.0.2.20/24]", got)
		}
	})

	t.Run("primary_alias promotes new or existing alias to first position", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24"}})
		sim.setLocalIP("192.0.2.10")

		// Add a new alias and make it primary.
		args := map[string]interface{}{
			"interface":     "ens2",
			"add_aliases":   []interface{}{"192.0.2.32/24"},
			"primary_alias": "192.0.2.32/24",
		}
		dryOut, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		dryFacts := strings.Join(toStrings(decode(t, dryOut)["preview"].(map[string]interface{})["confirm_summary"].(map[string]interface{})["facts"]), "\n")
		if !strings.Contains(dryFacts, "primary alias: 192.0.2.10/24 -> 192.0.2.32/24") {
			t.Errorf("preview missing primary alias transition:\n%s", dryOut)
		}
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("execute failed: %v", err)
		}
		got := toStrings(decode(t, out)["interface_now"].(map[string]interface{})["configured_aliases"])
		if len(got) != 2 || got[0] != "192.0.2.32/24" || got[1] != "192.0.2.10/24" {
			t.Fatalf("configured_aliases = %v, want [192.0.2.32/24 192.0.2.10/24]", got)
		}
		if _, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil {
			t.Fatal(err)
		}

		// Reorder existing aliases with primary_alias alone (bare IP form).
		reorder := map[string]interface{}{
			"interface":     "ens2",
			"primary_alias": "192.0.2.10",
		}
		out, err = r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", reorder))
		if err != nil {
			t.Fatalf("reorder failed: %v", err)
		}
		got = toStrings(decode(t, out)["interface_now"].(map[string]interface{})["configured_aliases"])
		if len(got) != 2 || got[0] != "192.0.2.10/24" || got[1] != "192.0.2.32/24" {
			t.Fatalf("configured_aliases after reorder = %v, want [192.0.2.10/24 192.0.2.32/24]", got)
		}
		if _, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil {
			t.Fatal(err)
		}

		// Already primary with no other change is blocked as a no-op.
		_, err = dryNet(t, r, reorder)
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "nothing to change") {
			t.Errorf("no-op primary_alias = %v", body)
		}

		// Missing primary_alias returns an error.
		if _, err := dryNet(t, r, map[string]interface{}{"interface": "ens2", "primary_alias": "192.0.2.99/24"}); err == nil || !strings.Contains(err.Error(), "not in the resulting static aliases") {
			t.Errorf("missing primary_alias: err = %v", err)
		}
	})

	t.Run("promoting connected alias to primary under DHCP is refused", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, static: []string{"192.0.2.21/24", "192.0.2.20/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.20")
		wantNetBlocked(t, r, fake, map[string]interface{}{
			"interface":     "ens2",
			"primary_alias": "192.0.2.20/24",
		}, "the first static alias on ens2")
	})

	t.Run("verification catches primary alias reorder and rolls back", func(t *testing.T) {
		r, sim, fake := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		sim.mu.Lock()
		sim.commitOverride = func(db map[string]simIface) {
			// Simulate middleware swapping the first alias in DB config.
			e := db["ens2"]
			e.static = []string{"192.0.2.10/24", "192.0.2.32/24"}
			db["ens2"] = e
		}
		sim.mu.Unlock()

		args := map[string]interface{}{
			"interface":   "ens2",
			"ipv4_dhcp":   false,
			"add_aliases": []interface{}{"192.0.2.32/24", "192.0.2.10/24"},
		}
		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		body := replyBody(t, err)
		if body["status"] != "verification_failed" {
			t.Fatalf("status = %v, want verification_failed; body = %v", body["status"], body)
		}
		diffs := strings.Join(toStrings(body["differences"]), "; ")
		if !strings.Contains(diffs, "primary alias: requested 192.0.2.32/24, configured 192.0.2.10/24") {
			t.Errorf("differences = %q, want primary alias mismatch", diffs)
		}
		if len(fake.called("interface.rollback")) != 1 {
			t.Errorf("interface.rollback calls = %d, want 1", len(fake.called("interface.rollback")))
		}
	})

	t.Run("verification allows secondary alias reorder when primary matches", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
		sim.setLocalIP("192.0.2.10")
		sim.mu.Lock()
		sim.commitOverride = func(db map[string]simIface) {
			e := db["ens2"]
			e.static = []string{"192.0.2.32/24", "192.0.2.10/24", "192.0.2.20/24"}
			db["ens2"] = e
		}
		sim.mu.Unlock()

		args := map[string]interface{}{
			"interface":   "ens2",
			"ipv4_dhcp":   false,
			"add_aliases": []interface{}{"192.0.2.32/24", "192.0.2.20/24", "192.0.2.10/24"},
		}
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("secondary reorder should pass verification: %v", err)
		}
		if decode(t, out)["status"] != "awaiting_checkin" {
			t.Fatalf("reply = %s", out)
		}
	})
}

func TestNetworkInterfacePrimaryIPv4RemovalWarnings(t *testing.T) {
	t.Run("removing kernel primary while connected via same-subnet secondary gives strong warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		// Saved DB order puts .32 first, while live applied (kernel) order
		// still has .10 first as the subnet primary.
		sim.mu.Lock()
		sim.db["ens2"] = simIface{static: []string{"192.0.2.32/24", "192.0.2.10/24"}}
		sim.applied["ens2"] = simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}}
		sim.localIP = "192.0.2.32"
		sim.mu.Unlock()

		args := map[string]interface{}{
			"interface":               "ens2",
			"remove_aliases":          []interface{}{"192.0.2.10/24"},
			"checkin_timeout_seconds": 180.0,
		}
		out, err := dryNet(t, r, args)
		if err != nil {
			t.Fatalf("expected warning only, got error: %v", err)
		}
		env := decode(t, out)
		if env["status"] == "blocked" {
			t.Fatalf("expected warning only, got blocked: %s", out)
		}
		preview := env["preview"].(map[string]interface{})
		warnings := strings.Join(toStrings(preview["warnings"]), "\n")
		for _, want := range []string{
			"HIGH RISK",
			"net.ipv4.conf.ens2.promote_secondaries is 0",
			"192.0.2.10/24",
			"192.0.2.32/24",
			"connected address",
			"unreachable",
			"automatic rollback after 180 seconds",
			"short checkin_timeout_seconds",
		} {
			if !strings.Contains(warnings, want) {
				t.Errorf("strong warning missing %q:\n%s", want, warnings)
			}
		}

		// Confirm it is warn-only and can still be executed when approved.
		execOut, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("approved call failed: %v", err)
		}
		if decode(t, execOut)["status"] != "awaiting_checkin" {
			t.Fatalf("reply = %s", execOut)
		}
	})

	t.Run("removing kernel primary with non-connected same-subnet secondary warns without HIGH RISK", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}})
		sim.setLocalIP("198.51.100.10") // connected via another interface/subnet

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"192.0.2.10/24"},
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		warnings := strings.Join(toStrings(decode(t, out)["preview"].(map[string]interface{})["warnings"]), "\n")
		for _, want := range []string{
			"net.ipv4.conf.ens2.promote_secondaries is 0",
			"192.0.2.10/24",
			"192.0.2.32/24",
			"unreachable",
			"automatic rollback",
			"short checkin_timeout_seconds",
		} {
			if !strings.Contains(warnings, want) {
				t.Errorf("warning missing %q:\n%s", want, warnings)
			}
		}
		if strings.Contains(warnings, "HIGH RISK") || strings.Contains(warnings, "connected address") {
			t.Errorf("non-connected remaining secondary should not get connected-address warning:\n%s", warnings)
		}
	})

	t.Run("turning DHCP on while connected via same-subnet secondary gives strong warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}, dhcpAddr: "192.0.2.50/24"})
		sim.setLocalIP("192.0.2.32")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface": "ens2",
			"ipv4_dhcp": true,
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		warnings := strings.Join(toStrings(decode(t, out)["preview"].(map[string]interface{})["warnings"]), "\n")
		if !strings.Contains(warnings, "HIGH RISK") || !strings.Contains(warnings, "promote_secondaries is 0") {
			t.Errorf("expected strong promote_secondaries warning when DHCP drops primary:\n%s", warnings)
		}
	})

	t.Run("removing the secondary gives no promote_secondaries warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}})
		sim.setLocalIP("192.0.2.10")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"192.0.2.32/24"},
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if strings.Contains(out, "promote_secondaries") {
			t.Errorf("unexpected promote_secondaries warning when removing secondary:\n%s", out)
		}
	})

	t.Run("removing a different-subnet IPv4 address gives no promote_secondaries warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "198.51.100.32/24"}})
		sim.setLocalIP("198.51.100.32")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"192.0.2.10/24"},
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if strings.Contains(out, "promote_secondaries") {
			t.Errorf("unexpected promote_secondaries warning for different subnet:\n%s", out)
		}
	})

	t.Run("removing an IPv6 address gives no promote_secondaries warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"2001:db8:1::10/64", "2001:db8:1::20/64"}})
		sim.setLocalIP("2001:db8:1::20")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":      "ens2",
			"remove_aliases": []interface{}{"2001:db8:1::10/64"},
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if strings.Contains(out, "promote_secondaries") {
			t.Errorf("unexpected promote_secondaries warning for IPv6:\n%s", out)
		}
	})

	t.Run("migrate_connection on same subnet with applied secondary does not duplicate warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}})
		sim.setLocalIP("192.0.2.10")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":          "ens2",
			"remove_aliases":     []interface{}{"192.0.2.10/24"},
			"migrate_connection": true,
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if n := strings.Count(out, "promote_secondaries"); n != 1 {
			t.Errorf("promote_secondaries warning count = %d, want 1:\n%s", n, out)
		}
		if strings.Contains(out, "replaces it with") {
			t.Errorf("existing address misdescribed as replacement:\n%s", out)
		}
		// The remaining address is already applied, so this is not a
		// same-subnet migration to a new address: the warning comes from the
		// primary-removal check, not the migration variant.
		if strings.Contains(out, "are on the same subnet") {
			t.Errorf("already-applied address treated as a new same-subnet address:\n%s", out)
		}
		if !strings.Contains(out, "kernel-primary) IPv4 address on ens2") {
			t.Errorf("expected primary-removal warning:\n%s", out)
		}
		if !strings.Contains(out, "leaving existing 192.0.2.32/24") {
			t.Errorf("expected leaving existing wording:\n%s", out)
		}
	})

	t.Run("migrate_connection removing secondary does not mislabel it as kernel-primary or say replaced", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.20/24"}})
		sim.setLocalIP("192.0.2.20")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":          "ens2",
			"remove_aliases":     []interface{}{"192.0.2.20/24"},
			"migrate_connection": true,
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		for _, bad := range []string{"kernel-primary", "promote_secondaries", "replaces it with"} {
			if strings.Contains(out, bad) {
				t.Errorf("unexpected %q in secondary-removal migrate preview:\n%s", bad, out)
			}
		}
		if !strings.Contains(out, "leaving existing 192.0.2.10/24") {
			t.Errorf("expected leaving existing wording:\n%s", out)
		}
	})

	t.Run("migrate_connection removing secondary while adding new address keeps primary without promote_secondaries warning", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.20/24"}})
		sim.setLocalIP("192.0.2.20")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":          "ens2",
			"remove_aliases":     []interface{}{"192.0.2.20/24"},
			"add_aliases":        []interface{}{"192.0.2.30/24"},
			"migrate_connection": true,
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		for _, bad := range []string{"kernel-primary", "promote_secondaries", "replaces it with"} {
			if strings.Contains(out, bad) {
				t.Errorf("unexpected %q in secondary-removal preview:\n%s", bad, out)
			}
		}
		if !strings.Contains(out, "adds 192.0.2.30/24, and keeps existing 192.0.2.10/24") {
			t.Errorf("expected adds+keeps existing wording:\n%s", out)
		}
	})

	t.Run("migrate_connection removing both primary and connected secondary names the actual kernel-primary", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		sim.setIface("ens2", simIface{static: []string{"192.0.2.10/24", "192.0.2.20/24"}})
		sim.setLocalIP("192.0.2.20")

		out, err := dryNet(t, r, map[string]interface{}{
			"interface":          "ens2",
			"remove_aliases":     []interface{}{"192.0.2.10/24", "192.0.2.20/24"},
			"add_aliases":        []interface{}{"192.0.2.30/24"},
			"migrate_connection": true,
		})
		if err != nil {
			t.Fatalf("dry_run failed: %v", err)
		}
		if !strings.Contains(out, "removing the subnet's kernel-primary address (192.0.2.10/24)") {
			t.Errorf("expected actual kernel-primary 192.0.2.10/24 in warning:\n%s", out)
		}
		if strings.Contains(out, "kernel-primary address (192.0.2.20/24)") {
			t.Errorf("mislabeled secondary 192.0.2.20/24 as kernel-primary:\n%s", out)
		}
	})
}

func TestNetworkInterfaceConnectionDropUntilRollbackReportsRolledBack(t *testing.T) {
	t.Run("default rollbackProbeDeadline adds checkinGrace", func(t *testing.T) {
		t0 := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
		if got, want := rollbackProbeDeadline(t0), t0.Add(checkinGrace); !got.Equal(want) {
			t.Errorf("rollbackProbeDeadline(%v) = %v, want %v", t0, got, want)
		}
	})

	t.Run("simulated drop lasting until rollback ends with status rolled_back", func(t *testing.T) {
		withFastProbe(t)
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(2 * time.Second) }

		r, sim, fake := netRegistry(t)
		sim.mu.Lock()
		sim.db["ens2"] = simIface{static: []string{"192.0.2.32/24", "192.0.2.10/24"}}
		sim.applied["ens2"] = simIface{static: []string{"192.0.2.10/24", "192.0.2.32/24"}}
		sim.localIP = "192.0.2.32"
		sim.mu.Unlock()

		dropped := make(chan struct{})
		var dropOnce sync.Once
		fake.drop = func(method string) bool {
			if method == "interface.commit" {
				hit := false
				dropOnce.Do(func() {
					fake.refuse.Store(true)
					close(dropped)
					hit = true
				})
				return hit
			}
			return false
		}

		// Keep the connection down past networkProbeBudget, then fire the
		// simulator's automatic rollback and bring the connection back.
		delay := networkProbeBudget + 150*time.Millisecond
		done := make(chan struct{})
		defer func() { <-done }()
		go func() {
			defer close(done)
			select {
			case <-dropped:
			case <-t.Context().Done():
				return
			}
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-t.Context().Done():
				return
			}
			sim.expire()
			fake.refuse.Store(false)
		}()

		args := map[string]interface{}{
			"interface":               "ens2",
			"remove_aliases":          []interface{}{"192.0.2.10/24"},
			"checkin_timeout_seconds": 60.0,
		}
		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		body := replyBody(t, err)
		if body["status"] != "rolled_back" || body["executed"] != false || body["reconnected"] != true {
			t.Fatalf("expected rolled_back after rollback recovery, got: %v", body)
		}
		msg, _ := body["message"].(string)
		for _, want := range []string{"rolled back (automatically by the check-in timeout, or manually", "retry", "two commits"} {
			if !strings.Contains(msg, want) {
				t.Errorf("rolled_back message missing %q:\n%s", want, msg)
			}
		}
		if body["interface_now"] == nil {
			t.Errorf("expected interface_now in rolled_back reply: %v", body)
		}
		if c := r.netChangeCopy(); c == nil || c.Outcome != "rolled_back" {
			t.Errorf("last change = %+v, want outcome rolled_back", c)
		}
		if got := sim.dbAliases("ens2"); len(got) != 2 {
			t.Errorf("ens2 aliases after rollback = %v, want both restored", got)
		}

		out, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
		if err != nil {
			t.Fatal(err)
		}
		if m := decode(t, out); m["state"] != "none" || m["last_change"].(map[string]interface{})["outcome"] != "rolled_back" {
			t.Errorf("get_pending_network_changes = %s", out)
		}
	})

	t.Run("context cancellation bounds slow probing and returns connection_lost", func(t *testing.T) {
		withFastProbe(t)
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(30 * time.Second) }

		r, _, fake := netRegistry(t)
		fake.drop = func(method string) bool {
			if method == "interface.commit" {
				fake.refuse.Store(true)
				return true
			}
			return false
		}

		args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
		approved := approve(t, r, "update_network_interface", args)
		ctx, cancel := context.WithTimeout(t.Context(), networkProbeBudget+150*time.Millisecond)
		defer cancel()

		start := time.Now()
		_, err := r.CallTool(ctx, "update_network_interface", approved)
		elapsed := time.Since(start)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["rollback_at"] == nil {
			t.Fatalf("expected connection_lost on context cancel, got: %v", body)
		}
		if elapsed > 5*time.Second {
			t.Errorf("slow probing ignored context cancellation (took %v)", elapsed)
		}
	})
}

// dropAndRefuseCommit closes the connection when interface.commit reaches
// the fake (the commit runs, its reply is lost) and keeps refusing new
// connections until refuse is cleared. dropped is closed on the drop.
func dropAndRefuseCommit(fake *fakeMiddleware) (dropped chan struct{}) {
	dropped = make(chan struct{})
	var once sync.Once
	fake.drop = func(method string) bool {
		hit := false
		if method == "interface.commit" {
			once.Do(func() {
				fake.refuse.Store(true)
				close(dropped)
				hit = true
			})
		}
		return hit
	}
	return dropped
}

// afterDrop runs fn once delay has passed after dropped is closed. The
// returned wait blocks until the goroutine is done.
func afterDrop(t *testing.T, dropped <-chan struct{}, delay time.Duration, fn func()) (wait func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-dropped:
		case <-t.Context().Done():
			return
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-t.Context().Done():
			return
		}
		fn()
	}()
	return func() { <-done }
}

func TestNetworkInterfaceDropWaitIsCapped(t *testing.T) {
	t.Run("cap reached before rollback_at returns connection_lost with outcome pending", func(t *testing.T) {
		withFastProbe(t)
		// The rollback window ends far beyond the cap.
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }
		dropWaitCap = 900 * time.Millisecond

		r, _, fake := netRegistry(t)
		dropAndRefuseCommit(fake)
		args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
		approved := approve(t, r, "update_network_interface", args)

		start := time.Now()
		_, err := r.CallTool(t.Context(), "update_network_interface", approved)
		elapsed := time.Since(start)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["executed"] != "unknown" || body["outcome_pending"] != true || body["rollback_at"] == nil {
			t.Fatalf("expected connection_lost with outcome_pending and rollback_at, got: %v", body)
		}
		msg, _ := body["message"].(string)
		for _, want := range []string{"outcome is not known yet", "rollback_at", "Call get_pending_network_changes now", "reconnect"} {
			if !strings.Contains(msg, want) {
				t.Errorf("capped message missing %q:\n%s", want, msg)
			}
		}
		if ra, _ := body["rollback_at"].(string); !strings.Contains(msg, ra) {
			t.Errorf("message does not name rollback_at %q:\n%s", ra, msg)
		}
		// The cap is counted from the commit; allow scheduling slack but
		// not a wait until the rollback window ends.
		if elapsed < dropWaitCap-100*time.Millisecond || elapsed > dropWaitCap+time.Second {
			t.Errorf("call blocked %v, want about dropWaitCap (%v)", elapsed, dropWaitCap)
		}
		if c := r.netChangeCopy(); c == nil || c.Outcome != "connection_lost" {
			t.Errorf("last change = %+v, want outcome connection_lost", c)
		}
	})

	t.Run("cap not reached keeps the plain connection_lost reply", func(t *testing.T) {
		withFastProbe(t)
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(300 * time.Millisecond) }
		dropWaitCap = time.Minute

		r, _, fake := netRegistry(t)
		dropAndRefuseCommit(fake)
		args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["rollback_at"] == nil {
			t.Fatalf("expected connection_lost, got: %v", body)
		}
		if _, ok := body["outcome_pending"]; ok {
			t.Errorf("outcome_pending set although the full window was probed: %v", body)
		}
	})

	t.Run("default cap stays under a 60-second client timeout", func(t *testing.T) {
		if dropWaitCap <= 0 || dropWaitCap > 55*time.Second {
			t.Errorf("dropWaitCap = %v, want positive and well under 60s", dropWaitCap)
		}
		if dropReplyMargin < networkProbeTimeout {
			t.Errorf("dropReplyMargin = %v, want at least one probe timeout (%v)", dropReplyMargin, networkProbeTimeout)
		}
	})

	t.Run("dropCapAt and dropWaitDeadline take the right bounds", func(t *testing.T) {
		start := time.Now()
		if got, want := dropCapAt(start, start.Add(time.Second)), start.Add(dropWaitCap); !got.Equal(want) {
			t.Errorf("early error: cap = %v, want %v", got, want)
		}
		late := start.Add(dropWaitCap + 20*time.Second)
		if got := dropCapAt(start, late); !got.Equal(late) {
			t.Errorf("late error: cap = %v, want the post-error window %v", got, late)
		}
		capAt := start.Add(dropWaitCap)
		far := start.Add(time.Hour)
		if got := dropWaitDeadline(context.Background(), capAt, far); !got.Equal(capAt) {
			t.Errorf("no ctx deadline: got %v, want cap %v", got, capAt)
		}
		near := start.Add(time.Second)
		if got := dropWaitDeadline(context.Background(), capAt, near); !got.Equal(near) {
			t.Errorf("window before cap: got %v, want %v", got, near)
		}
		ctx, cancel := context.WithDeadline(context.Background(), start.Add(20*time.Second))
		defer cancel()
		if got, want := dropWaitDeadline(ctx, capAt, far), start.Add(20*time.Second-dropReplyMargin); !got.Equal(want) {
			t.Errorf("ctx deadline: got %v, want %v", got, want)
		}
	})
}

func TestNetworkInterfaceDropWaitBoundedByContextDeadline(t *testing.T) {
	withFastProbe(t)
	rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }
	dropWaitCap = time.Minute
	dropReplyMargin = 300 * time.Millisecond

	r, _, fake := netRegistry(t)
	dropAndRefuseCommit(fake)
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	approved := approve(t, r, "update_network_interface", args)
	ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
	defer cancel()

	_, err := r.CallTool(ctx, "update_network_interface", approved)
	if ctx.Err() != nil {
		t.Fatalf("probing ran into the call deadline instead of stopping before it (err %v)", err)
	}
	body := replyBody(t, err)
	if body["status"] != "connection_lost" || body["outcome_pending"] != true || body["rollback_at"] == nil {
		t.Fatalf("expected connection_lost with outcome_pending before the deadline, got: %v", body)
	}
	if dl, _ := ctx.Deadline(); time.Until(dl) < dropReplyMargin/3 {
		t.Errorf("reply left only %v before the call deadline", time.Until(dl))
	}
}

// A drop that recovers after the fast budget, within the cap, and finds the
// change gone reports what the saved config shows: rolled_back when the
// previous config is back, checked_in when the change was kept elsewhere.
func TestNetworkInterfaceDropOutcomeWithinCap(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resolve  func(sim *netSim)
		status   string
		executed interface{}
	}{
		{"rolled back during the drop", func(sim *netSim) { sim.expire() }, "rolled_back", false},
		{"checked in elsewhere during the drop", func(sim *netSim) {
			sim.mu.Lock()
			sim.timer, sim.saved = 0, nil
			sim.mu.Unlock()
		}, "checked_in", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastProbe(t)
			rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }
			dropWaitCap = 3 * time.Second

			r, sim, fake := netRegistry(t)
			dropped := dropAndRefuseCommit(fake)
			wait := afterDrop(t, dropped, networkProbeBudget+150*time.Millisecond, func() {
				tc.resolve(sim)
				fake.refuse.Store(false)
			})
			defer wait()

			args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
			start := time.Now()
			_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
			if elapsed := time.Since(start); elapsed > dropWaitCap {
				t.Errorf("call took %v, over the cap %v", elapsed, dropWaitCap)
			}
			body := replyBody(t, err)
			if body["status"] != tc.status || body["executed"] != tc.executed || body["reconnected"] != true {
				t.Fatalf("got %v, want status %s executed %v", body, tc.status, tc.executed)
			}
			if c := r.netChangeCopy(); c == nil || c.Outcome != tc.status {
				t.Errorf("last change = %+v, want outcome %s", c, tc.status)
			}
			msg, _ := body["message"].(string)
			if tc.status == "rolled_back" && strings.Contains(msg, "automatically rolled") {
				t.Errorf("rolled_back message should not claim an automatic rollback:\n%s", msg)
			}
		})
	}
}

// After a slow reconnect the commit may still be applying. The wait for the
// check-in timer must use the slow deadline, not the spent fast one.
func TestNetworkInterfaceSlowReconnectWaitsForTimer(t *testing.T) {
	withFastProbe(t)
	rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(3 * time.Second) }

	r, sim, fake := netRegistry(t)
	sim.armAfter = 4
	dropped := dropAndRefuseCommit(fake)
	wait := afterDrop(t, dropped, networkProbeBudget+150*time.Millisecond, func() { fake.refuse.Store(false) })
	defer wait()

	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
	if err != nil {
		t.Fatalf("expected awaiting_checkin after the timer armed, got: %v", err)
	}
	if m := decode(t, out); m["status"] != "awaiting_checkin" || m["reconnected"] != true {
		t.Errorf("after slow reconnect: %s", out)
	}
	if n := len(fake.called("interface.rollback")); n != 0 {
		t.Errorf("interface.rollback sent %d times while the commit was applying", n)
	}
}

func testAlias(t *testing.T, cidr string) ifaceAlias {
	t.Helper()
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		t.Fatal(err)
	}
	typ := "INET"
	if p.Addr().Is6() {
		typ = "INET6"
	}
	return ifaceAlias{Type: typ, Address: p.Addr().String(), Netmask: p.Bits()}
}

func testAliases(t *testing.T, cidrs ...string) []ifaceAlias {
	t.Helper()
	out := []ifaceAlias{}
	for _, c := range cidrs {
		out = append(out, testAlias(t, c))
	}
	return out
}

func TestAppliedIPv4Remains(t *testing.T) {
	a := func(c string) ifaceAlias { return testAlias(t, c) }
	as := func(c ...string) []ifaceAlias { return testAliases(t, c...) }
	for _, tc := range []struct {
		name                   string
		alias                  string
		next, applied, current []ifaceAlias
		dhcp                   bool
		want                   bool
	}{
		{"kept with the same prefix", "192.0.2.10/24", as("192.0.2.10/24"), as("192.0.2.10/24"), as("192.0.2.10/24"), false, true},
		{"kept with a changed netmask", "192.0.2.10/24", as("192.0.2.10/25"), as("192.0.2.10/24"), as("192.0.2.10/24"), false, false},
		{"removed", "192.0.2.10/24", as("192.0.2.32/24"), as("192.0.2.10/24", "192.0.2.32/24"), as("192.0.2.10/24", "192.0.2.32/24"), false, false},
		{"applied-only without DHCP", "192.0.2.50/24", as("192.0.2.10/24"), as("192.0.2.10/24", "192.0.2.50/24"), as("192.0.2.10/24"), false, false},
		{"applied-only lease with DHCP", "192.0.2.50/24", as("192.0.2.9/24", "192.0.2.10/24"), as("192.0.2.10/24", "192.0.2.50/24"), as("192.0.2.10/24"), true, true},
		{"first alias skipped under DHCP", "192.0.2.10/24", as("192.0.2.10/24"), as("192.0.2.10/24"), as("192.0.2.10/24"), true, false},
		{"IPv6 never counts", "2001:db8::10/64", as("2001:db8::10/64"), as("2001:db8::10/64"), as("2001:db8::10/64"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := appliedIPv4Remains(a(tc.alias), tc.next, tc.applied, tc.current, tc.dhcp); got != tc.want {
				t.Errorf("appliedIPv4Remains(%s) = %v, want %v", tc.alias, got, tc.want)
			}
		})
	}
}

func TestPrimaryIPv4RemovalRisks(t *testing.T) {
	as := func(c ...string) []ifaceAlias { return testAliases(t, c...) }
	type want struct {
		primary, subnet string
		remaining       []string
		connected       string
	}
	for _, tc := range []struct {
		name                   string
		applied, next, current []ifaceAlias
		dhcp                   bool
		local                  string
		want                   []want
	}{
		{
			name:    "primary removed, secondary stays",
			applied: as("192.0.2.10/24", "192.0.2.32/24"), current: as("192.0.2.10/24", "192.0.2.32/24"),
			next: as("192.0.2.32/24"), local: "192.0.2.32",
			want: []want{{"192.0.2.10/24", "192.0.2.0/24", []string{"192.0.2.32/24"}, "192.0.2.32/24"}},
		},
		{
			name:    "secondary removed, primary stays",
			applied: as("192.0.2.10/24", "192.0.2.32/24"), current: as("192.0.2.10/24", "192.0.2.32/24"),
			next: as("192.0.2.10/24"),
		},
		{
			name:    "primary and secondary both stay",
			applied: as("192.0.2.10/24", "192.0.2.32/24", "198.51.100.1/24"), current: as("192.0.2.10/24", "192.0.2.32/24", "198.51.100.1/24"),
			next: as("192.0.2.10/24", "192.0.2.32/24"), local: "192.0.2.32",
		},
		{
			name:    "primary removed and no secondary remains",
			applied: as("192.0.2.10/24", "192.0.2.32/24"), current: as("192.0.2.10/24", "192.0.2.32/24"),
			next: as("198.51.100.1/24"),
		},
		{
			name:    "kernel order, not saved order, decides the primary",
			applied: as("192.0.2.32/24", "192.0.2.10/24"), current: as("192.0.2.10/24", "192.0.2.32/24"),
			next: as("192.0.2.10/24"),
			want: []want{{"192.0.2.32/24", "192.0.2.0/24", []string{"192.0.2.10/24"}, ""}},
		},
		{
			name:    "different /25 subnets inside one /24 are separate",
			applied: as("192.0.2.10/25", "192.0.2.200/25"), current: as("192.0.2.10/25", "192.0.2.200/25"),
			next: as("192.0.2.200/25"),
		},
		{
			name:    "one /16 subnet groups addresses across /24 boundaries",
			applied: as("10.1.1.1/16", "10.1.2.1/16"), current: as("10.1.1.1/16", "10.1.2.1/16"),
			next: as("10.1.2.1/16"),
			want: []want{{"10.1.1.1/16", "10.1.0.0/16", []string{"10.1.2.1/16"}, ""}},
		},
		{
			name:    "primary netmask change counts as removal",
			applied: as("192.0.2.10/24", "192.0.2.32/24"), current: as("192.0.2.10/24", "192.0.2.32/24"),
			next: as("192.0.2.10/25", "192.0.2.32/24"),
			want: []want{{"192.0.2.10/24", "192.0.2.0/24", []string{"192.0.2.32/24"}, ""}},
		},
		{
			name:    "applied-only secondary does not count as remaining without DHCP",
			applied: as("192.0.2.10/24", "192.0.2.50/24"), current: as("192.0.2.10/24"),
			next: as("198.51.100.1/24"),
		},
		{
			name:    "IPv6 primary removal is ignored",
			applied: as("2001:db8::10/64", "2001:db8::20/64"), current: as("2001:db8::10/64", "2001:db8::20/64"),
			next: as("2001:db8::20/64"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var local netip.Addr
			if tc.local != "" {
				local = netip.MustParseAddr(tc.local)
			}
			got := primaryIPv4RemovalRisks(tc.applied, tc.next, tc.current, tc.dhcp, local)
			if len(got) != len(tc.want) {
				t.Fatalf("risks = %+v, want %d", got, len(tc.want))
			}
			for i, w := range tc.want {
				g := got[i]
				if g.primary.String() != w.primary || g.subnet.String() != w.subnet || strings.Join(g.remaining, ",") != strings.Join(w.remaining, ",") || g.connectedAddr != w.connected {
					t.Errorf("risk %d = %+v, want %+v", i, g, w)
				}
			}
		})
	}
}

// dropCommitLate makes interface.commit apply and then, after delay, close
// the connection without replying, like a link that went quiet and is only
// noticed later. When refuse is set, new connections are refused from then
// on. after, if set, runs (under the fake's lock) right before the close.
func dropCommitLate(fake *fakeMiddleware, delay time.Duration, refuse bool, after func()) {
	var once sync.Once
	fake.drop = func(method string) bool {
		hit := false
		if method == "interface.commit" {
			once.Do(func() {
				time.Sleep(delay)
				if refuse {
					fake.refuse.Store(true)
				}
				if after != nil {
					after()
				}
				hit = true
			})
		}
		return hit
	}
}

// holdAfterCommit makes method hang (until the test ends) once the commit
// has dropped.
func holdAfterCommit(t *testing.T, fake *fakeMiddleware, method string) func() {
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	return func() { fake.holdMethod, fake.hold = method, hold }
}

func TestNetworkInterfaceLateCommitError(t *testing.T) {
	args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}

	t.Run("error after the cap still probes and reconnects", func(t *testing.T) {
		withFastProbe(t)
		dropWaitCap = 100 * time.Millisecond
		r, _, fake := netRegistry(t)
		dropCommitLate(fake, 400*time.Millisecond, false, nil)
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		if err != nil {
			t.Fatalf("expected a reconnected awaiting_checkin, got: %v", err)
		}
		if m := decode(t, out); m["status"] != "awaiting_checkin" || m["reconnected"] != true {
			t.Errorf("after a late commit error: %s", out)
		}
	})

	t.Run("cap counts from before the commit", func(t *testing.T) {
		withFastProbe(t)
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }
		networkProbeBudget = 300 * time.Millisecond
		dropWaitCap = time.Second
		r, _, fake := netRegistry(t)
		dropCommitLate(fake, 500*time.Millisecond, true, nil)
		approved := approve(t, r, "update_network_interface", args)
		start := time.Now()
		_, err := r.CallTool(t.Context(), "update_network_interface", approved)
		elapsed := time.Since(start)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["outcome_pending"] != true {
			t.Fatalf("expected capped connection_lost, got: %v", body)
		}
		// Cap from the commit start: about 1s. Counted from the error it
		// would be about 1.5s.
		if elapsed < 900*time.Millisecond || elapsed > 1300*time.Millisecond {
			t.Errorf("call took %v, want about dropWaitCap from the commit start", elapsed)
		}
	})

	t.Run("a hanging probe stops at the loop deadline", func(t *testing.T) {
		withFastProbe(t)
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }
		networkProbeBudget, networkProbeTimeout = 300*time.Millisecond, 3*time.Second
		dropWaitCap = 600 * time.Millisecond
		r, _, fake := netRegistry(t)
		dropCommitLate(fake, 0, false, holdAfterCommit(t, fake, "interface.checkin_waiting"))
		approved := approve(t, r, "update_network_interface", args)
		start := time.Now()
		_, err := r.CallTool(t.Context(), "update_network_interface", approved)
		elapsed := time.Since(start)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["outcome_pending"] != true {
			t.Fatalf("expected capped connection_lost, got: %v", body)
		}
		if elapsed > 1500*time.Millisecond {
			t.Errorf("a hanging probe ran past the loop deadline: call took %v (probe timeout %v, cap %v)", elapsed, networkProbeTimeout, dropWaitCap)
		}
	})

	t.Run("a hanging pending read stops before the call deadline", func(t *testing.T) {
		withFastProbe(t)
		networkProbeTimeout = 3 * time.Second
		dropReplyMargin = 500 * time.Millisecond
		r, sim, fake := netRegistry(t)
		sim.armAfter = 1 << 30
		// The held read is answered at 1.2s, after the hard stop (1.0s) but
		// within the probe timeout: a read bounded by the hard stop has
		// already failed by then, an unbounded one gets the answer.
		hold := make(chan struct{})
		release := time.AfterFunc(1200*time.Millisecond, func() { close(hold) })
		defer release.Stop()
		dropCommitLate(fake, 0, false, func() { fake.holdMethod, fake.hold = "interface.has_pending_changes", hold })
		approved := approve(t, r, "update_network_interface", args)
		ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
		defer cancel()
		_, err := r.CallTool(ctx, "update_network_interface", approved)
		if ctx.Err() != nil {
			t.Fatalf("the pending read ran into the call deadline (err %v)", err)
		}
		body := replyBody(t, err)
		if msg, _ := body["message"].(string); body["status"] != "unknown" || body["reconnected"] != true || !strings.Contains(msg, "could not be read") {
			t.Errorf("expected unknown with an unread pending state (read stopped at the hard stop), got: %v", body)
		}
	})

	t.Run("the fast probe stops before the call deadline", func(t *testing.T) {
		withFastProbe(t)
		networkProbeBudget = 3 * time.Second
		dropReplyMargin = 300 * time.Millisecond
		r, _, fake := netRegistry(t)
		dropAndRefuseCommit(fake)
		approved := approve(t, r, "update_network_interface", args)
		ctx, cancel := context.WithTimeout(t.Context(), 1200*time.Millisecond)
		defer cancel()
		_, err := r.CallTool(ctx, "update_network_interface", approved)
		if ctx.Err() != nil {
			t.Fatalf("the fast probe ran into the call deadline (err %v)", err)
		}
		if body := replyBody(t, err); body["status"] != "connection_lost" || body["outcome_pending"] != true {
			t.Errorf("expected capped connection_lost, got: %v", body)
		}
	})
}
