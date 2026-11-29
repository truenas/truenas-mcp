package tools

import (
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
		if body["status"] != "verification_failed" || body["checked_in"] != false || body["executed"] != false {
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
