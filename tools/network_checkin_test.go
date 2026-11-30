package tools

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// migrationArgs moves ens2 from its DHCP lease to a static address.
func migrationArgs() map[string]interface{} {
	return map[string]interface{}{
		"interface":               "ens2",
		"ipv4_dhcp":               false,
		"add_aliases":             []interface{}{"192.0.2.32/24"},
		"migrate_connection":      true,
		"checkin_timeout_seconds": 120.0,
	}
}

// dhcpMigrationSim sets ens2 up on a DHCP lease this server connects
// through.
func dhcpMigrationSim(sim *netSim) {
	sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
	sim.setLocalIP("192.0.2.10")
}

// keepDHCPOn makes interface.commit apply the change with DHCP left on,
// like a commit that did not take effect as requested.
func keepDHCPOn(db map[string]simIface) {
	i := db["ens2"]
	i.ipv4DHCP = true
	db["ens2"] = i
}

// dropCommitAndRefuse closes the connection right after interface.commit
// and refuses new connections until the test clears fake.refuse, like a
// migrating commit that moved the address away.
func dropCommitAndRefuse(fake *fakeMiddleware) {
	var once sync.Once
	fake.drop = func(method string) bool {
		dropped := false
		if method == "interface.commit" {
			once.Do(func() {
				dropped = true
				fake.refuse.Store(true)
			})
		}
		return dropped
	}
}

func ens2State(sim *netSim) simIface {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	return sim.db["ens2"]
}

func simPending(sim *netSim) bool {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	return sim.saved != nil || sim.timer > 0
}

// The reviewer's probe: DHCP stays on, the commit drops the connection,
// the original server reconnects (the old address is still up because the
// change did not apply) and checks in without a token. That check-in must
// be refused and the change rolled back, never made permanent.
func TestMigrationUnappliedChangeIsNotCheckedInAfterDrop(t *testing.T) {
	t.Run("token-less check-in after the handoff is refused and rolled back", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		sim.commitOverride = keepDHCPOn
		dropCommitAndRefuse(fake)

		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		m := decode(t, out)
		if m["status"] != "awaiting_checkin" || m["verified"] != false || m["connection_dropped"] != true {
			t.Fatalf("handoff reply = %s", out)
		}
		tok, _ := m["checkin_token"].(string)

		// A second instance with the token is refused: the pending state
		// does not match it.
		r2, fake2 := netRegistryForSim(t, sim, "192.0.2.32")
		_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "does not match checkin_token") {
			t.Errorf("token check-in of an unapplied change = %v", body)
		}
		if n := len(fake2.called("interface.checkin")); n != 0 {
			t.Errorf("second instance sent interface.checkin %d times", n)
		}

		// The old address still answers, so the original server reconnects.
		fake.refuse.Store(false)

		// A dry run shows the refusal and changes nothing.
		_, err = r.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"dry_run": true})
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "does not match what this server requested") {
			t.Errorf("dry-run check-in = %v", body)
		}
		if n := len(fake.called("interface.rollback")); n != 0 {
			t.Errorf("a dry run sent interface.rollback %d times", n)
		}
		if !simPending(sim) {
			t.Fatal("a dry run ended the pending change")
		}

		_, err = r.CallTool(t.Context(), "checkin_network_changes", nil)
		body := replyBody(t, err)
		if body["status"] != "verification_failed" || body["checked_in"] != false || body["executed"] != false || body["rolled_back"] != true {
			t.Errorf("token-less check-in of an unapplied change = %v", body)
		}
		if diffs := strings.Join(toStrings(body["differences"]), "; "); !strings.Contains(diffs, "ipv4_dhcp: requested false, configured true") {
			t.Errorf("differences = %q", diffs)
		}
		if !strings.Contains(body["rollback"].(string), "reverted with interface.rollback") {
			t.Errorf("rollback note = %v", body["rollback"])
		}
		if n := len(fake.called("interface.checkin")); n != 0 {
			t.Errorf("interface.checkin sent %d times for a mismatched change", n)
		}
		if n := len(fake.called("interface.rollback")); n != 1 {
			t.Errorf("interface.rollback sent %d times, want 1", n)
		}
		if ens2 := ens2State(sim); !ens2.ipv4DHCP || len(ens2.static) != 0 || simPending(sim) {
			t.Errorf("ens2 after refusal = %+v (pending %v), want the DHCP configuration back", ens2, simPending(sim))
		}
		if c := r.netChangeCopy(); c == nil || c.Outcome != "rolled_back" {
			t.Errorf("last change = %+v, want outcome rolled_back", c)
		}
		if r.IsCheckinToken(tok) {
			t.Error("the token of a rolled-back change is still live")
		}
	})

	t.Run("a quick reconnect during the update verifies and rolls back", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		sim.commitOverride = keepDHCPOn
		dropCommitOnce(fake)

		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
		body := replyBody(t, err)
		if body["status"] != "verification_failed" || body["reconnected"] != true {
			t.Errorf("update after a reconnect = %v", body)
		}
		if _, ok := body["checkin_token"]; ok {
			t.Errorf("a failed migration returned a checkin_token: %v", body)
		}
		if n := len(fake.called("interface.rollback")); n != 1 {
			t.Errorf("interface.rollback sent %d times, want 1", n)
		}
		if ens2 := ens2State(sim); !ens2.ipv4DHCP || simPending(sim) {
			t.Errorf("ens2 = %+v (pending %v), want DHCP back", ens2, simPending(sim))
		}
	})

	t.Run("token-less check-in of an applied change verifies it first", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		dropCommitAndRefuse(fake)

		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
		if err != nil || decode(t, out)["verified"] != false {
			t.Fatalf("update: %v %s", err, out)
		}
		fake.refuse.Store(false)
		dry, err := r.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"dry_run": true})
		if err != nil || !strings.Contains(dry, "matches the requested change") {
			t.Errorf("dry-run check-in: %v %s", err, dry)
		}
		out, err = r.CallTool(t.Context(), "checkin_network_changes", nil)
		if err != nil || decode(t, out)["status"] != "checked_in" {
			t.Fatalf("check-in: %v %s", err, out)
		}
		if n := len(fake.called("interface.rollback")); n != 0 {
			t.Errorf("interface.rollback sent %d times", n)
		}
		if ens2 := ens2State(sim); ens2.ipv4DHCP || len(ens2.static) != 1 || ens2.static[0] != "192.0.2.32/24" {
			t.Errorf("ens2 = %+v, want static 192.0.2.32/24", ens2)
		}
	})

	t.Run("an unreadable interface blocks a token-less check-in", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		dropCommitAndRefuse(fake)
		if _, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs())); err != nil {
			t.Fatal(err)
		}
		fake.refuse.Store(false)
		inner := fake.handle
		fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method == "interface.query" {
				return nil, map[string]interface{}{"code": 13, "message": "Not authorized"}, true
			}
			return inner(method, raw)
		}
		_, err := r.CallTool(t.Context(), "checkin_network_changes", nil)
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "never verified") {
			t.Errorf("check-in with an unreadable interface = %v", body)
		}
		if n := len(fake.called("interface.checkin")) + len(fake.called("interface.rollback")); n != 0 {
			t.Errorf("checkin/rollback sent %d times", n)
		}
	})
}

// The migration handoff is only for a post-commit read that lost the
// connection while migrating. An API error, or a lost read without
// migrate_connection, is a verification failure that rolls back.
func TestMigrationHandoffOnlyOnLostPostCommitRead(t *testing.T) {
	// failQueryAfterCommit makes interface.query fail once interface.commit
	// has run: dropping the connection (and refusing reconnects) when lost,
	// otherwise answering with an API error.
	failQueryAfterCommit := func(sim *netSim, fake *fakeMiddleware, lost bool) {
		var committed atomic.Bool
		fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
			if method == "interface.commit" {
				committed.Store(true)
			}
			if method == "interface.query" && committed.Load() && !lost {
				return nil, map[string]interface{}{"code": 13, "message": "Not authorized"}, true
			}
			return sim.handle(method, raw)
		}
		if lost {
			fake.drop = func(method string) bool {
				if method == "interface.query" && committed.Load() {
					fake.refuse.Store(true)
					return true
				}
				return false
			}
		}
	}

	t.Run("lost read while migrating hands off", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		failQueryAfterCommit(sim, fake, true)
		out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
		if err != nil {
			t.Fatalf("update: %v", err)
		}
		m := decode(t, out)
		if m["status"] != "awaiting_checkin" || m["verified"] != false || m["migrating_connection"] != true {
			t.Errorf("reply = %s", out)
		}
		if tok, _ := m["checkin_token"].(string); !r.IsCheckinToken(tok) {
			t.Errorf("handoff token %q is not live", tok)
		}
		if n := len(fake.called("interface.rollback")); n != 0 {
			t.Errorf("interface.rollback sent %d times on a handoff", n)
		}
	})

	t.Run("API error on the read while migrating rolls back", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		failQueryAfterCommit(sim, fake, false)
		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
		body := replyBody(t, err)
		if body["status"] != "verification_failed" || body["checkin_token"] != nil {
			t.Errorf("reply = %v", body)
		}
		if n := len(fake.called("interface.rollback")); n != 1 {
			t.Errorf("interface.rollback sent %d times, want 1", n)
		}
	})

	t.Run("lost read without migrate_connection is a verification failure", func(t *testing.T) {
		withFastProbe(t)
		r, sim, fake := netRegistry(t)
		failQueryAfterCommit(sim, fake, true)
		args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
		_, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", args))
		body := replyBody(t, err)
		if body["status"] != "verification_failed" || body["checkin_token"] != nil || body["migrating_connection"] != nil {
			t.Errorf("reply = %v", body)
		}
	})
}

// committedMigration runs a successful (verified) migration on r and
// returns its checkin_token.
func committedMigration(t *testing.T, r *Registry, sim *netSim) string {
	t.Helper()
	dhcpMigrationSim(sim)
	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	m := decode(t, out)
	if m["status"] != "awaiting_checkin" {
		t.Fatalf("update reply = %s", out)
	}
	return m["checkin_token"].(string)
}

// rePend makes the same configuration pending again, like a later change
// with the same end state.
func rePend(sim *netSim) {
	sim.mu.Lock()
	defer sim.mu.Unlock()
	sim.db["ens2"] = simIface{static: []string{"192.0.2.32/24"}}
	sim.applied = copyIfaces(sim.db)
	sim.saved = copyIfaces(sim.db)
	sim.timer = 60
}

func TestCheckinTokenSignature(t *testing.T) {
	r1, sim, _ := netRegistry(t)
	tok := committedMigration(t, r1, sim)
	enc, sig, _ := strings.Cut(strings.TrimPrefix(tok, checkinTokenPrefix), ".")
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatal(err)
	}

	r2, fake2 := netRegistryForSim(t, sim, "192.0.2.32")
	refused := func(name, tok, want string) {
		t.Helper()
		_, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
		if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), want) {
			t.Errorf("%s: %v", name, body)
		}
	}

	// A payload changed after signing (here: a later expiry) is refused.
	var p map[string]interface{}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	p["expires_at"] = p["expires_at"].(float64) + 3600
	tampered, _ := json.Marshal(p)
	refused("tampered payload", checkinTokenPrefix+base64.RawURLEncoding.EncodeToString(tampered)+"."+sig, "signature does not verify")

	// A changed signature is refused.
	mac, _ := base64.RawURLEncoding.DecodeString(sig)
	mac[0] ^= 1
	refused("tampered signature", checkinTokenPrefix+enc+"."+base64.RawURLEncoding.EncodeToString(mac), "signature does not verify")

	// A token built from readable data and signed with another key (or
	// none) is refused: forging needs the API key.
	var forgedPayload checkinTokenPayload
	if err := json.Unmarshal(raw, &forgedPayload); err != nil {
		t.Fatal(err)
	}
	forged, _, err := mintCheckinToken([]byte("not-the-key"), forgedPayload.SystemID, "ens2", forgedPayload.Desired, forgedPayload.Previous,
		time.Unix(forgedPayload.CommittedAt, 0), time.Unix(forgedPayload.ExpiresAt, 0).Add(-checkinGrace))
	if err != nil {
		t.Fatal(err)
	}
	refused("forged with another key", forged, "different TrueNAS API key")
	if _, _, err := mintCheckinToken(nil, "sys", "ens2", ifaceSetting{}, ifaceSetting{}, time.Now(), time.Now()); err == nil {
		t.Error("minted a token without a key")
	}

	// An instance configured with a different API key cannot verify it.
	rOther, fakeOther := netRegistryForSimKey(t, sim, "192.0.2.32", "2-otherkey")
	_, err = rOther.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "same API key") {
		t.Errorf("different API key: %v", body)
	}
	if n := len(fake2.called("interface.checkin")) + len(fakeOther.called("interface.checkin")); n != 0 {
		t.Fatalf("interface.checkin sent %d times for refused tokens", n)
	}

	// The genuine token works once on an instance with the same API key,
	// and is refused when replayed there for a later pending change with
	// the same end state.
	if out, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok}); err != nil || decode(t, out)["status"] != "checked_in" {
		t.Fatalf("genuine token: %v %s", err, out)
	}
	rePend(sim)
	refused("replay", tok, "already used")
	if n := len(fake2.called("interface.checkin")); n != 1 {
		t.Errorf("interface.checkin sent %d times, want 1", n)
	}
}

func TestParseCheckinTokenKeys(t *testing.T) {
	keyA, keyB := []byte("key-a-0123456789"), []byte("key-b-0123456789")
	now := time.Now()
	tok, nonce, err := mintCheckinToken(keyA, "sys", "ens2", ifaceSetting{Aliases: []string{"192.0.2.32/24"}}, ifaceSetting{IPv4DHCP: true}, now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	p, err := parseCheckinToken(keyA, tok)
	if err != nil || p.Nonce != nonce || p.Interface != "ens2" || p.Desired.Aliases[0] != "192.0.2.32/24" {
		t.Fatalf("parse with the signing key: %+v %v", p, err)
	}
	for name, key := range map[string][]byte{"other key": keyB, "no key": nil} {
		if _, err := parseCheckinToken(key, tok); err != errCheckinSignature {
			t.Errorf("%s: err = %v, want errCheckinSignature", name, err)
		}
	}
	// The derived key depends on the API key.
	ca, _, _ := netRegistry(t)
	cb, _ := netRegistryForSimKey(t, newNetSim(), "", "2-otherkey")
	if ka, kb := checkinKey(ca.client), checkinKey(cb.client); len(ka) != 32 || string(ka) == string(kb) {
		t.Error("check-in keys of different API keys are equal or empty")
	}
}

// IsCheckinToken is the redaction exemption gate: only the live token of
// this server's change waiting for check-in passes.
func TestIsCheckinTokenGate(t *testing.T) {
	r, sim, _ := netRegistry(t)
	if r.IsCheckinToken("") {
		t.Error("empty value accepted before any change")
	}
	tok := committedMigration(t, r, sim)
	if !r.IsCheckinToken(tok) {
		t.Fatal("live token rejected")
	}
	other, _, err := mintCheckinToken(checkinKey(r.client), "sys", "ens2", ifaceSetting{}, ifaceSetting{}, time.Now(), time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "x", other, tok + "x", tok[:len(tok)-1]} {
		if r.IsCheckinToken(v) {
			t.Errorf("IsCheckinToken(%.20q...) = true", v)
		}
	}
	if out, err := r.CallTool(t.Context(), "checkin_network_changes", nil); err != nil || decode(t, out)["status"] != "checked_in" {
		t.Fatalf("check-in: %v %s", err, out)
	}
	if r.IsCheckinToken(tok) {
		t.Error("token still live after check-in")
	}
}

// A token of this server's own change is refused once that change is no
// longer waiting (here: rolled back by the timer and resolved by
// get_pending_network_changes, which does not record the nonce as used).
func TestOwnResolvedChangeTokenIsNotReusable(t *testing.T) {
	r, sim, fake := netRegistry(t)
	tok := committedMigration(t, r, sim)
	sim.expire()
	out, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatal(err)
	}
	if lc, _ := decode(t, out)["last_change"].(map[string]interface{}); lc["outcome"] != "rolled_back" {
		t.Fatalf("last change after expiry: %s", out)
	}
	rePend(sim)
	_, err = r.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "no longer awaiting check-in") {
		t.Errorf("own resolved token = %v", body)
	}
	if n := len(fake.called("interface.checkin")); n != 0 {
		t.Errorf("interface.checkin sent %d times", n)
	}
}

// get_pending_network_changes returns the token only while this server's
// change is waiting for check-in.
func TestGetPendingReturnsTokenOnlyWhileAwaiting(t *testing.T) {
	pendingToken := func(t *testing.T, r *Registry) (string, bool) {
		t.Helper()
		out, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
		if err != nil {
			t.Fatal(err)
		}
		tok, ok := decode(t, out)["checkin_token"].(string)
		return tok, ok
	}

	t.Run("awaiting", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		tok := committedMigration(t, r, sim)
		if got, _ := pendingToken(t, r); got != tok {
			t.Errorf("checkin_token = %q, want the live token", got)
		}
	})
	t.Run("staged without a timer", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		committedMigration(t, r, sim)
		sim.mu.Lock()
		sim.timer = 0
		sim.mu.Unlock()
		if _, ok := pendingToken(t, r); ok {
			t.Error("checkin_token returned while nothing waits for check-in")
		}
	})
	t.Run("nothing pending", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		committedMigration(t, r, sim)
		sim.expire()
		if _, ok := pendingToken(t, r); ok {
			t.Error("checkin_token returned after the rollback")
		}
	})
	t.Run("another change waiting", func(t *testing.T) {
		r, sim, _ := netRegistry(t)
		committedMigration(t, r, sim)
		if _, err := r.CallTool(t.Context(), "rollback_network_changes", nil); err != nil {
			t.Fatal(err)
		}
		rePend(sim)
		if _, ok := pendingToken(t, r); ok {
			t.Error("checkin_token returned for a change this server did not commit")
		}
	})
}

// The system identity covers the interface MAC address.
func TestSystemIdentityIncludesMAC(t *testing.T) {
	r, _, _ := netRegistry(t)
	a, err := readSystemIdentity(t.Context(), r.client, "00:00:5e:00:53:01")
	if err != nil {
		t.Fatal(err)
	}
	b, err := readSystemIdentity(t.Context(), r.client, "00:00:5e:00:53:02")
	if err != nil {
		t.Fatal(err)
	}
	upper, err := readSystemIdentity(t.Context(), r.client, " 00:00:5E:00:53:01 ")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("different MAC addresses gave the same system identity")
	}
	if a != upper {
		t.Error("MAC case or spacing changed the system identity")
	}
}

// holdCommit blocks interface.commit on the fake middleware until the test
// finishes, simulating a quiet connection that hangs after the interface IP
// moves away. When refuse is true, new connections are rejected as soon as
// interface.commit has been applied.
func holdCommit(t *testing.T, fake *fakeMiddleware, refuse bool) {
	t.Helper()
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	fake.holdMethod = "interface.commit"
	fake.hold = hold
	if refuse {
		inner := fake.handle
		fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
			res, rpcErr, ok := inner(method, raw)
			if method == "interface.commit" {
				fake.refuse.Store(true)
			}
			return res, rpcErr, ok
		}
	}
}

func TestCommitCallTimeoutBounds(t *testing.T) {
	// Default caps must leave generous margin inside the default 60s window
	// and stay well under common 60s client timeouts.
	if got := migrationCommitWaitCap + migrationProbeBudget; got >= time.Duration(defaultCheckinTimeout)*time.Second/2 {
		t.Errorf("default migration commit+probe wait %v leaves too little margin in %ds window", got, defaultCheckinTimeout)
	}
	for _, timeout := range []int{minCheckinTimeout, 30, defaultCheckinTimeout, 120, 180} {
		window := time.Duration(timeout) * time.Second
		commitWait := commitCallTimeout(context.Background(), timeout, true)
		probeWait := migrationProbeWindow(timeout)
		if total := commitWait + probeWait; total > window/2 {
			t.Errorf("timeout=%ds: migration commit (%v) + probe (%v) = %v, exceeds half window (%v)", timeout, commitWait, probeWait, total, window/2)
		}
		if commitWait <= 0 || probeWait <= 0 {
			t.Errorf("timeout=%ds: non-positive budgets commit=%v probe=%v", timeout, commitWait, probeWait)
		}
		nonMigWait := commitCallTimeout(context.Background(), timeout, false)
		if nonMigWait > window/2 || nonMigWait > commitWaitCap {
			t.Errorf("timeout=%ds: non-migration commit wait %v exceeds bounds", timeout, nonMigWait)
		}
	}

	// A tight call context deadline bounds commitCallTimeout before dropReplyMargin.
	ctx, cancel := context.WithTimeout(context.Background(), dropReplyMargin+2*time.Second)
	defer cancel()
	if got := commitCallTimeout(ctx, 180, true); got > 2*time.Second+50*time.Millisecond {
		t.Errorf("tight ctx: commitCallTimeout = %v, want <= ~2s", got)
	}
}

// Regression for #284: when interface.commit blocks on a stalled old
// connection during migrate_connection, the call must return within the
// check-in window, stamp committed_at / rollback_at from commit start, and
// report accurate remaining time matching TrueNAS's own timer when reachable.
func TestMigrationBlockingCommitTimingAndWindowCap(t *testing.T) {
	t.Run("blocked commit returns within window with commit-start timing and valid token", func(t *testing.T) {
		withFastProbe(t)
		migrationCommitWaitCap = 2200 * time.Millisecond
		migrationProbeBudget = 200 * time.Millisecond

		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		holdCommit(t, fake, true)

		args := map[string]interface{}{
			"interface":               "ens2",
			"ipv4_dhcp":               false,
			"add_aliases":             []interface{}{"192.0.2.32/24"},
			"primary_alias":           "192.0.2.32/24",
			"migrate_connection":      true,
			"checkin_timeout_seconds": 60.0,
		}
		approved := approve(t, r, "update_network_interface", args)

		before := time.Now().UTC()
		out, err := r.CallTool(t.Context(), "update_network_interface", approved)
		after := time.Now().UTC()
		if err != nil {
			t.Fatalf("update_network_interface: %v", err)
		}
		elapsed := after.Sub(before)
		if elapsed < 2*time.Second || elapsed > 5*time.Second {
			t.Fatalf("call took %v, want ~2.4s (well inside 60s window)", elapsed)
		}

		m := decode(t, out)
		if m["status"] != "awaiting_checkin" || m["migrating_connection"] != true || m["connection_dropped"] != true || m["verified"] != false {
			t.Fatalf("unexpected handoff reply: %s", out)
		}
		committedStr, _ := m["committed_at"].(string)
		rollbackStr, _ := m["rollback_at"].(string)
		committedAt, err := time.Parse(time.RFC3339, committedStr)
		if err != nil {
			t.Fatalf("committed_at %q: %v", committedStr, err)
		}
		rollbackAt, err := time.Parse(time.RFC3339, rollbackStr)
		if err != nil {
			t.Fatalf("rollback_at %q: %v", rollbackStr, err)
		}
		// committed_at must reflect commit start (before), not when the
		// blocked call returned (after).
		if committedAt.After(before.Truncate(time.Second).Add(time.Second)) {
			t.Errorf("committed_at = %s, want near commit start %s (not return time %s)", committedAt, before, after)
		}
		if after.Truncate(time.Second).Sub(committedAt) < 2*time.Second {
			t.Errorf("committed_at %s is too close to return time %s (elapsed %v)", committedAt, after, elapsed)
		}
		if diff := rollbackAt.Sub(committedAt); diff != 60*time.Second {
			t.Errorf("rollback_at - committed_at = %v, want 60s", diff)
		}

		// remaining_seconds must account for the elapsed wait rather than
		// reporting the full 60s window.
		rem, ok := m["remaining_seconds"].(float64)
		if !ok {
			t.Fatalf("remaining_seconds missing or not a number: %v", m["remaining_seconds"])
		}
		if rem < 54 || rem > 58 {
			t.Errorf("remaining_seconds = %v, want ~57 (60s minus ~2.4s elapsed)", rem)
		}
		if note, _ := m["remaining_seconds_note"].(string); !strings.Contains(note, "commit start") {
			t.Errorf("remaining_seconds_note = %q, want note about commit start estimate", note)
		}

		// The checkin_token payload must also carry commit-start timestamps
		// and work from a second instance connected to the new IP.
		tok, _ := m["checkin_token"].(string)
		p, err := parseCheckinToken(checkinKey(r.client), tok)
		if err != nil {
			t.Fatalf("parseCheckinToken: %v", err)
		}
		if p.CommittedAt != committedAt.Unix() {
			t.Errorf("token committed_at = %d, want %d", p.CommittedAt, committedAt.Unix())
		}
		// The remaining window was not read, so the token also allows a
		// timer armed after commit start.
		if want := rollbackAt.Add(checkinGrace + 60*time.Second).Unix(); p.ExpiresAt != want {
			t.Errorf("token expires_at = %d, want %d", p.ExpiresAt, want)
		}
		if p.RollbackAt != rollbackAt.Unix() {
			t.Errorf("token rollback_at = %d, want %d", p.RollbackAt, rollbackAt.Unix())
		}
		if own := r.netChangeCopy(); own == nil || own.nonceExpiry().Unix() != p.ExpiresAt {
			t.Errorf("originating nonce expiry does not match token expires_at %d: %+v", p.ExpiresAt, own)
		}

		r2, _ := netRegistryForSim(t, sim, "192.0.2.32")
		checkOut, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
		if err != nil || decode(t, checkOut)["status"] != "checked_in" {
			t.Fatalf("check-in from new address failed: %v %s", err, checkOut)
		}
	})

	t.Run("blocked commit that reconnects prefers interface.checkin_waiting and matches get_pending_network_changes", func(t *testing.T) {
		withFastProbe(t)
		migrationCommitWaitCap = 2200 * time.Millisecond
		migrationProbeBudget = 400 * time.Millisecond

		r, sim, fake := netRegistry(t)
		dhcpMigrationSim(sim)
		// Simulate TrueNAS's own remaining timer being 97s on a 180s window
		// (for example, ticking down independently on the server).
		holdCommit(t, fake, false)
		inner := fake.handle
		fake.handle = func(method string, raw json.RawMessage) (interface{}, map[string]interface{}, bool) {
			res, rpcErr, ok := inner(method, raw)
			if method == "interface.commit" {
				sim.mu.Lock()
				sim.timer = 97
				sim.mu.Unlock()
			}
			return res, rpcErr, ok
		}

		args := map[string]interface{}{
			"interface":               "ens2",
			"ipv4_dhcp":               false,
			"add_aliases":             []interface{}{"192.0.2.32/24"},
			"migrate_connection":      true,
			"checkin_timeout_seconds": 180.0,
		}
		approved := approve(t, r, "update_network_interface", args)

		before := time.Now().UTC()
		out, err := r.CallTool(t.Context(), "update_network_interface", approved)
		after := time.Now().UTC()
		if err != nil {
			t.Fatalf("update_network_interface: %v", err)
		}

		m := decode(t, out)
		if m["status"] != "awaiting_checkin" || m["reconnected"] != true {
			t.Fatalf("unexpected reply after reconnect: %s", out)
		}
		if m["remaining_seconds"] != 97.0 {
			t.Errorf("remaining_seconds = %v, want 97 from interface.checkin_waiting", m["remaining_seconds"])
		}
		if _, hasNote := m["remaining_seconds_note"]; hasNote {
			t.Errorf("remaining_seconds_note should be omitted when interface.checkin_waiting succeeded: %v", m["remaining_seconds_note"])
		}
		committedAt, err := time.Parse(time.RFC3339, m["committed_at"].(string))
		if err != nil {
			t.Fatalf("committed_at: %v", err)
		}
		if after.Truncate(time.Second).Sub(committedAt) < 2*time.Second || committedAt.After(before.Truncate(time.Second).Add(time.Second)) {
			t.Errorf("committed_at = %s, want near commit start %s (not return %s)", committedAt, before, after)
		}
		rollbackAt, err := time.Parse(time.RFC3339, m["rollback_at"].(string))
		if err != nil {
			t.Fatalf("rollback_at: %v", err)
		}
		wantRollback := after.Add(97 * time.Second)
		if delta := rollbackAt.Sub(wantRollback); delta < -3*time.Second || delta > 3*time.Second {
			t.Errorf("rollback_at = %s, want ~%s (from interface.checkin_waiting=97)", rollbackAt, wantRollback)
		}

		pendingOut, err := r.CallTool(t.Context(), "get_pending_network_changes", nil)
		if err != nil {
			t.Fatalf("get_pending_network_changes: %v", err)
		}
		pm := decode(t, pendingOut)
		if pm["remaining_seconds"] != m["remaining_seconds"] {
			t.Errorf("remaining_seconds mismatch: update=%v, get_pending=%v", m["remaining_seconds"], pm["remaining_seconds"])
		}
		lc, _ := pm["last_change"].(map[string]interface{})
		if lc["committed_at"] != m["committed_at"] || lc["rollback_at"] != m["rollback_at"] {
			t.Errorf("last_change timing mismatch: update=(%v, %v), get_pending=(%v, %v)",
				m["committed_at"], m["rollback_at"], lc["committed_at"], lc["rollback_at"])
		}
	})

	t.Run("expired window during migration handoff returns connection_lost with outcome_pending", func(t *testing.T) {
		r, _, _ := netRegistry(t)
		committedAt := time.Now().UTC().Add(-65 * time.Second)
		change := &networkChange{
			Interface:   "ens2",
			Previous:    ifaceSetting{IPv4DHCP: true},
			Desired:     ifaceSetting{Aliases: []string{"192.0.2.32/24"}},
			CommittedAt: committedAt,
			Timeout:     60,
			RollbackAt:  committedAt.Add(60 * time.Second),
			Outcome:     "connection_lost",
		}
		_, err := r.finishMigrationHandoff(change, checkinKey(r.client), "sys-id", []string{"192.0.2.32/24"}, nil, 0)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["outcome_pending"] != true || body["migrating_connection"] != true {
			t.Fatalf("expired handoff reply = %v, want connection_lost + outcome_pending", body)
		}
		if _, hasTok := body["checkin_token"]; hasTok {
			t.Errorf("expired handoff should not return a checkin_token: %v", body)
		}
		if msg, _ := body["message"].(string); !strings.Contains(msg, "get_pending_network_changes") {
			t.Errorf("expired handoff message missing get_pending_network_changes hint: %q", msg)
		}
	})

	t.Run("non-migration blocked commit also stops within commitWaitCap and dropWaitCap", func(t *testing.T) {
		withFastProbe(t)
		commitWaitCap = 300 * time.Millisecond
		dropWaitCap = 700 * time.Millisecond
		rollbackProbeDeadline = func(time.Time) time.Time { return time.Now().Add(time.Minute) }

		r, _, fake := netRegistry(t)
		holdCommit(t, fake, true)
		args := map[string]interface{}{"interface": "eth0", "add_aliases": []interface{}{netTestStatic6}}
		approved := approve(t, r, "update_network_interface", args)

		start := time.Now()
		_, err := r.CallTool(t.Context(), "update_network_interface", approved)
		elapsed := time.Since(start)
		body := replyBody(t, err)
		if body["status"] != "connection_lost" || body["outcome_pending"] != true || body["committed_at"] == nil || body["rollback_at"] == nil {
			t.Fatalf("blocked non-migration commit = %v, want connection_lost + outcome_pending + timestamps", body)
		}
		if elapsed > 2*time.Second {
			t.Errorf("blocked non-migration commit took %v, want bounded by commitWaitCap/dropWaitCap", elapsed)
		}
	})
}

// TrueNAS arms its rollback timer when the apply finishes, which can be
// well after commit start. When the remaining window was not read, a
// handoff token must stay valid past the commit-start estimate plus
// checkinGrace, so a check-in inside TrueNAS's real window still succeeds.
func TestCheckinTokenExpiryCoversLateTimer(t *testing.T) {
	now := time.Now().UTC()
	change := &networkChange{CommittedAt: now.Add(-100 * time.Second), Timeout: 60, RollbackAt: now.Add(-40 * time.Second)}
	if got, want := checkinTokenExpiry(change, true), change.RollbackAt.Add(checkinGrace); !got.Equal(want) {
		t.Errorf("known remaining: expiry = %s, want %s", got, want)
	}
	if got, want := checkinTokenExpiry(change, false), change.RollbackAt.Add(checkinGrace+60*time.Second); !got.Equal(want) {
		t.Errorf("unknown remaining: expiry = %s, want %s", got, want)
	}

	r1, sim, _ := netRegistry(t)
	sim.setIface("ens2", simIface{ipv4DHCP: true, dhcpAddr: "192.0.2.10/24"})
	sim.setLocalIP("192.0.2.10")
	args := map[string]interface{}{
		"interface":          "ens2",
		"ipv4_dhcp":          false,
		"add_aliases":        []interface{}{"192.0.2.32/24"},
		"migrate_connection": true,
	}
	if _, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", args)); err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	sysID, err := readSystemIdentity(t.Context(), r1.client, "00:00:5e:00:53:01")
	if err != nil {
		t.Fatal(err)
	}
	mint := func(remainingKnown bool) string {
		tok, _, err := mintCheckinTokenUntil(checkinKey(r1.client), sysID, "ens2",
			ifaceSetting{Aliases: []string{"192.0.2.32/24"}, IPv4DHCP: false},
			ifaceSetting{Aliases: []string{}, IPv4DHCP: true},
			change.CommittedAt, change.RollbackAt, checkinTokenExpiry(change, remainingKnown))
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}

	r2, fake2 := netRegistryForSim(t, sim, "192.0.2.32")

	// The receiver takes the rollback time from the token, not from its
	// (extended) expiry.
	got, gotExp, reason := r2.verifyCheckinToken(t.Context(), r2.client, mint(false))
	if reason != "" {
		t.Fatalf("verifyCheckinToken: %s", reason)
	}
	if !got.RollbackAt.Equal(change.RollbackAt.Truncate(time.Second)) || got.Timeout != 60 {
		t.Errorf("receiver rollback_at = %s timeout = %d, want %s and 60", got.RollbackAt, got.Timeout, change.RollbackAt)
	}
	if want := checkinTokenExpiry(change, false).Truncate(time.Second); !gotExp.Equal(want) {
		t.Errorf("receiver expiry = %s, want %s", gotExp, want)
	}

	// The originating server keeps the nonce marked used until the token
	// expires, not only until rollback plus checkinGrace.
	own := *change
	own.CheckinExpiresAt = checkinTokenExpiry(change, false)
	if got := own.nonceExpiry(); !got.Equal(own.CheckinExpiresAt) {
		t.Errorf("nonceExpiry = %s, want token expiry %s", got, own.CheckinExpiresAt)
	}
	own.CheckinExpiresAt = time.Time{}
	if got := own.nonceExpiry(); !got.Equal(change.RollbackAt.Add(checkinGrace)) {
		t.Errorf("nonceExpiry without token expiry = %s, want %s", got, change.RollbackAt.Add(checkinGrace))
	}

	_, err = r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": mint(true)})
	if body := replyBody(t, err); body["status"] != "blocked" || !strings.Contains(blockedText(body), "expired") {
		t.Errorf("token past TrueNAS's reported window: %v", body)
	}
	out, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": mint(false)})
	if err != nil || decode(t, out)["status"] != "checked_in" {
		t.Fatalf("check-in with estimated window past rollback+grace: %v %s", err, out)
	}
	if n := len(fake2.called("interface.checkin")); n != 1 {
		t.Errorf("interface.checkin sent %d times, want 1", n)
	}
}

func TestTokenCheckinPersistsLastChangeOnCheckingInInstance(t *testing.T) {
	withFastProbe(t)
	r1, sim, fake1 := netRegistry(t)
	dhcpMigrationSim(sim)
	dropCommitAndRefuse(fake1)

	out, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", migrationArgs()))
	if err != nil {
		t.Fatalf("update_network_interface: %v", err)
	}
	handoff := decode(t, out)
	tok, _ := handoff["checkin_token"].(string)
	if tok == "" {
		t.Fatalf("missing checkin_token in handoff: %s", out)
	}

	// Second instance pointed at the new address checks in with the token.
	r2, _ := netRegistryForSim(t, sim, "192.0.2.32")
	chkOut, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok})
	if err != nil {
		t.Fatalf("checkin_network_changes: %v", err)
	}
	chk := decode(t, chkOut)
	if chk["status"] != "checked_in" || chk["checked_in_with_token"] != true {
		t.Fatalf("unexpected check-in reply: %s", chkOut)
	}
	wantLast, _ := json.Marshal(chk["last_change"])
	if len(wantLast) == 0 || string(wantLast) == "null" {
		t.Fatalf("checkin_network_changes reply missing last_change: %s", chkOut)
	}

	// get_pending_network_changes on instance B must return the same checked_in last_change.
	pendOut, err := r2.CallTool(t.Context(), "get_pending_network_changes", nil)
	if err != nil {
		t.Fatalf("get_pending_network_changes: %v", err)
	}
	pend := decode(t, pendOut)
	gotLast, _ := json.Marshal(pend["last_change"])
	if string(gotLast) != string(wantLast) {
		t.Errorf("get_pending_network_changes last_change =\n%s\nwant\n%s", gotLast, wantLast)
	}
	if _, hasTok := pend["checkin_token"]; hasTok {
		t.Errorf("get_pending_network_changes should not expose checkin_token after check-in: %s", pendOut)
	}
	if r2.ownsWaitingChange() {
		t.Errorf("ownsWaitingChange() = true after completed token check-in, want false")
	}
}

// A different change on the checking-in instance that happens to share the
// token change's CommittedAt must not be marked checked_in in its place: the
// nonces differ, so the token change is stored as last_change.
func TestTokenCheckinSameCommitTimeDifferentNonce(t *testing.T) {
	withFastProbe(t)
	r1, sim, fake1 := netRegistry(t)
	dhcpMigrationSim(sim)
	dropCommitAndRefuse(fake1)

	out, err := r1.CallTool(t.Context(), "update_network_interface", approve(t, r1, "update_network_interface", migrationArgs()))
	if err != nil {
		t.Fatalf("update_network_interface: %v", err)
	}
	tok, _ := decode(t, out)["checkin_token"].(string)
	tokenChange := r1.netChangeCopy()
	if tok == "" || tokenChange == nil {
		t.Fatalf("missing checkin_token or committed change: %s", out)
	}

	r2, _ := netRegistryForSim(t, sim, "192.0.2.32")
	other := *tokenChange
	// The token carries CommittedAt in whole seconds.
	other.CommittedAt = time.Unix(tokenChange.CommittedAt.Unix(), 0).UTC()
	other.Interface = "other0"
	other.CheckinNonce = "a-different-nonce"
	other.CheckinToken = ""
	other.Outcome = "checked_in"
	other.Verified = true
	r2.setNetChange(&other)

	if _, err := r2.CallTool(t.Context(), "checkin_network_changes", map[string]interface{}{"checkin_token": tok}); err != nil {
		t.Fatalf("checkin_network_changes: %v", err)
	}
	got := r2.netChangeCopy()
	if got == nil || got.Interface != tokenChange.Interface || got.CheckinNonce != tokenChange.CheckinNonce || got.Outcome != "checked_in" {
		t.Fatalf("last_change = %+v, want the token change (%s) checked_in", got, tokenChange.Interface)
	}
	if got.CheckinToken != "" {
		t.Errorf("stored last_change keeps the check-in token")
	}
}

func TestCheckinTokenLengthCap(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	huge := checkinTokenPrefix + strings.Repeat("A", maxCheckinTokenLen) + ".sig"
	if _, err := parseCheckinToken(key, huge); err == nil || !strings.Contains(err.Error(), "too long") {
		t.Fatalf("oversized token err = %v, want length refusal", err)
	}

	// Minting also enforces maxCheckinTokenLen so a very large interface
	// cannot hand out a token that parseCheckinToken would refuse.
	var many []string
	for i := 0; i < 600; i++ {
		many = append(many, "2001:db8:1234:5678::"+strings.Repeat("a", 4)+"/64")
	}
	now := time.Now().UTC()
	if tok, _, err := mintCheckinTokenUntil(key, "sys", "ens2", ifaceSetting{Aliases: many}, ifaceSetting{Aliases: many}, now, now.Add(time.Minute), now.Add(2*time.Minute)); err == nil || !strings.Contains(err.Error(), "exceeds") || tok != "" {
		t.Fatalf("oversized mint = (len=%d, err=%v), want length refusal", len(tok), err)
	}
}

// Regression for #283: a migrating commit whose error arrives after
// dropWaitCap still gets its quick migration probe (so if the old address
// still answers on a retry, the server verifies it instead of handing off
// an unverified change).
func TestMigrationQuickProbeRunsAfterLateCommitError(t *testing.T) {
	withFastProbe(t)
	dropWaitCap = 30 * time.Millisecond

	r, sim, fake := netRegistry(t)
	dhcpMigrationSim(sim)

	// Commit takes longer than dropWaitCap, drops without applying the change,
	// and the first post-error probe fails before the second succeeds.
	var committed atomic.Bool
	var probeAttempts atomic.Int32
	baseHandle := fake.handle
	fake.drop = func(method string) bool { return method == "interface.commit" }
	fake.handle = func(method string, params json.RawMessage) (interface{}, map[string]interface{}, bool) {
		if method == "interface.commit" {
			committed.Store(true)
			time.Sleep(70 * time.Millisecond) // past dropWaitCap
			sim.mu.Lock()
			sim.timer = 60
			sim.mu.Unlock()
			return nil, nil, true
		}
		if method == "interface.checkin_waiting" && committed.Load() {
			if probeAttempts.Add(1) == 1 {
				return nil, rpcErr("temporary disconnect"), true
			}
		}
		return baseHandle(method, params)
	}

	out, err := r.CallTool(t.Context(), "update_network_interface", approve(t, r, "update_network_interface", migrationArgs()))
	if err != nil {
		t.Fatalf("update_network_interface failed: %v", err)
	}
	m := decode(t, out)
	if m["status"] != "awaiting_checkin" || m["reconnected"] != true || m["verified"] != nil || m["connection_dropped"] != nil {
		t.Fatalf("reply = %s, want reconnected+verified after quick probe (not unverified connection_dropped handoff)", out)
	}
	if n := probeAttempts.Load(); n < 2 {
		t.Errorf("probeAttempts = %d, want at least 2 (quick probe must retry after late commit error)", n)
	}
}
