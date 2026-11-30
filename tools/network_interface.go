package tools

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/truenas/truenas-mcp/mcp"
	"github.com/truenas/truenas-mcp/truenas"
)

// Interface changes are staged with interface.update and applied with
// interface.commit. With rollback on, commit arms a timer in the
// middleware (checkin_timeout seconds, 60 by default): unless
// interface.checkin is called first, the middleware restores the
// interface tables (and the IPv4 gateway) saved when the change was
// staged. The timer runs on TrueNAS, so it fires even if this server's
// connection is gone. The same methods and shapes exist on 25.04 through
// 27.
const (
	interfaceUpdateMethod   = "interface.update"
	interfaceCheckinMethod  = "interface.checkin"
	interfaceRollbackMethod = "interface.rollback"
)

const (
	defaultCheckinTimeout = 60
	minCheckinTimeout     = 15
	maxCheckinTimeout     = 600
	// maxAliasChanges caps add_aliases and remove_aliases.
	maxAliasChanges = 32
)

// How long, how often and with what per-try timeout the server tries to
// reach TrueNAS again after its connection dropped during a commit.
var (
	// migrationProbeBudget is how long the server tries the original
	// address after a migrating commit dropped the session.
	migrationProbeBudget  = 5 * time.Second
	networkProbeBudget    = 20 * time.Second
	networkProbeInterval  = time.Second
	networkProbeTimeout   = 5 * time.Second
	rollbackProbeInterval = 5 * time.Second
	// rollbackProbeDeadline returns when slow probing for an automatic
	// rollback stops after networkProbeBudget is spent.
	rollbackProbeDeadline = func(rollbackAt time.Time) time.Time {
		return rollbackAt.Add(checkinGrace)
	}
	// dropWaitCap caps how long update_network_interface keeps probing
	// after a commit dropped the connection, counted from the start of
	// interface.commit, so the reply arrives before common 60-second
	// client request timeouts. get_pending_network_changes reports the
	// outcome afterwards.
	dropWaitCap = 50 * time.Second
	// dropReplyMargin is how long before the call context's deadline
	// probing stops, leaving time to build and deliver the reply.
	dropReplyMargin = 10 * time.Second
	// commitWaitCap caps how long a non-migrating interface.commit waits
	// before treating a silent connection as lost and probing.
	commitWaitCap = 30 * time.Second
	// migrationCommitWaitCap caps how long a migrate_connection
	// interface.commit waits before resetting the old session and probing,
	// so the reply returns well inside the check-in window even when the
	// old socket stalls until keepalive expiry.
	migrationCommitWaitCap = 10 * time.Second
)

type ifaceAlias struct {
	Type    string
	Address string
	Netmask int
}

func (a ifaceAlias) addr() (netip.Addr, bool) {
	addr, err := netip.ParseAddr(a.Address)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.WithZone(""), true
}

func (a ifaceAlias) prefix() (netip.Prefix, bool) {
	addr, ok := a.addr()
	if !ok {
		return netip.Prefix{}, false
	}
	p := netip.PrefixFrom(addr, a.Netmask)
	return p, p.IsValid()
}

func (a ifaceAlias) cidr() string {
	if addr, ok := a.addr(); ok {
		return fmt.Sprintf("%s/%d", addr, a.Netmask)
	}
	return fmt.Sprintf("%s/%d", a.Address, a.Netmask)
}

// parseAliases reads INET and INET6 entries of an interface.query alias
// list (configured aliases or state.aliases); LINK entries are skipped.
func parseAliases(v interface{}) []ifaceAlias {
	list, _ := v.([]interface{})
	var out []ifaceAlias
	for _, raw := range list {
		m, _ := raw.(map[string]interface{})
		typ, _ := m["type"].(string)
		addr, _ := m["address"].(string)
		if (typ != "INET" && typ != "INET6") || addr == "" {
			continue
		}
		bits, ok := aliasNetmask(m["netmask"])
		if !ok {
			continue
		}
		out = append(out, ifaceAlias{Type: typ, Address: addr, Netmask: bits})
	}
	return out
}

// aliasNetmask reads an alias prefix length (a number or a numeric string).
func aliasNetmask(v interface{}) (int, bool) {
	switch n := v.(type) {
	case float64:
		if n >= 0 && n == float64(int(n)) {
			return int(n), true
		}
	case string:
		if i, err := strconv.Atoi(n); err == nil && i >= 0 {
			return i, true
		}
	}
	return 0, false
}

// unreadableAliases lists the INET and INET6 entries of an alias list whose
// prefix length cannot be read; parseAliases skips them.
func unreadableAliases(v interface{}) []string {
	list, _ := v.([]interface{})
	var out []string
	for _, raw := range list {
		m, _ := raw.(map[string]interface{})
		typ, _ := m["type"].(string)
		addr, _ := m["address"].(string)
		if (typ != "INET" && typ != "INET6") || addr == "" {
			continue
		}
		if _, ok := aliasNetmask(m["netmask"]); !ok {
			out = append(out, addr)
		}
	}
	return out
}

func aliasPayload(as []ifaceAlias) []interface{} {
	out := make([]interface{}, len(as))
	for i, a := range as {
		out[i] = map[string]interface{}{"type": a.Type, "address": a.Address, "netmask": a.Netmask}
	}
	return out
}

// parseNewAlias parses an address/prefix to add as a static alias.
func parseNewAlias(s string) (ifaceAlias, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return ifaceAlias{}, fmt.Errorf("add_aliases entry %q must be an address with a prefix length, e.g. 2001:db8::10/64 or 192.0.2.10/24", s)
	}
	addr := p.Addr()
	switch {
	case addr.Is4In6():
		return ifaceAlias{}, fmt.Errorf("add_aliases entry %q: use the plain IPv4 form", s)
	case addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast():
		return ifaceAlias{}, fmt.Errorf("add_aliases entry %q must be a unicast address", s)
	case addr.IsLinkLocalUnicast():
		return ifaceAlias{}, fmt.Errorf("add_aliases entry %q is link-local; link-local addresses are assigned automatically", s)
	case p.Bits() == 0:
		return ifaceAlias{}, fmt.Errorf("add_aliases entry %q needs a prefix length greater than 0", s)
	}
	typ := "INET"
	if addr.Is6() {
		typ = "INET6"
	}
	return ifaceAlias{Type: typ, Address: addr.String(), Netmask: p.Bits()}, nil
}

// ifaceSetting is the part of an interface's configuration this server
// changes, used to tell whether a committed change was kept or rolled back.
// Aliases are kept in TrueNAS's saved configuration (DB) order: the first
// alias is the interface's own address and is not applied while DHCP is on.
type ifaceSetting struct {
	Aliases  []string `json:"aliases"`
	IPv4DHCP bool     `json:"ipv4_dhcp"`
	IPv6Auto bool     `json:"ipv6_auto"`
}

func (s ifaceSetting) equal(o ifaceSetting) bool {
	return s.IPv4DHCP == o.IPv4DHCP && s.IPv6Auto == o.IPv6Auto && aliasesEqual(s.Aliases, o.Aliases)
}

// aliasesEqual compares two configured alias lists using TrueNAS's DB
// semantics: the first (primary) alias must match in position 0, while
// secondary aliases are compared as a set.
func aliasesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	if a[0] != b[0] {
		return false
	}
	if len(a) == 1 {
		return true
	}
	restA := append([]string(nil), a[1:]...)
	restB := append([]string(nil), b[1:]...)
	sort.Strings(restA)
	sort.Strings(restB)
	return slices.Equal(restA, restB)
}

func sameAliasSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sa := append([]string(nil), a...)
	sb := append([]string(nil), b...)
	sort.Strings(sa)
	sort.Strings(sb)
	return slices.Equal(sa, sb)
}

func settingOf(aliases []ifaceAlias, ipv4DHCP, ipv6Auto bool) ifaceSetting {
	s := ifaceSetting{Aliases: make([]string, 0, len(aliases)), IPv4DHCP: ipv4DHCP, IPv6Auto: ipv6Auto}
	for _, a := range aliases {
		s.Aliases = append(s.Aliases, a.cidr())
	}
	return s
}

func ifaceSettingOf(iface map[string]interface{}) ifaceSetting {
	dhcp, _ := iface["ipv4_dhcp"].(bool)
	auto, _ := iface["ipv6_auto"].(bool)
	return settingOf(parseAliases(iface["aliases"]), dhcp, auto)
}

func settingDiffs(desired, actual ifaceSetting) []string {
	var diffs []string
	if desired.IPv4DHCP != actual.IPv4DHCP {
		diffs = append(diffs, fmt.Sprintf("ipv4_dhcp: requested %t, configured %t", desired.IPv4DHCP, actual.IPv4DHCP))
	}
	if desired.IPv6Auto != actual.IPv6Auto {
		diffs = append(diffs, fmt.Sprintf("ipv6_auto: requested %t, configured %t", desired.IPv6Auto, actual.IPv6Auto))
	}
	if !aliasesEqual(desired.Aliases, actual.Aliases) {
		if sameAliasSet(desired.Aliases, actual.Aliases) && len(desired.Aliases) > 0 && len(actual.Aliases) > 0 && desired.Aliases[0] != actual.Aliases[0] {
			diffs = append(diffs, fmt.Sprintf("primary alias: requested %s, configured %s (aliases: requested %v, configured %v)",
				desired.Aliases[0], actual.Aliases[0], desired.Aliases, actual.Aliases))
		} else {
			diffs = append(diffs, fmt.Sprintf("aliases: requested %v, configured %v", desired.Aliases, actual.Aliases))
		}
	}
	return diffs
}

const (
	// checkinTokenPrefix marks a signed (version 2) check-in token:
	// prefix, base64url payload, ".", base64url HMAC-SHA256 tag.
	checkinTokenPrefix = "tnchk2."
	checkinNonceBytes  = 16
	// checkinKeyLabel is the HKDF label of the check-in token signing key
	// derived from the configured API key.
	checkinKeyLabel = "truenas-mcp checkin token v1"
)

// errCheckinSignature is returned for a token whose signature does not
// verify with this server's key.
var errCheckinSignature = errors.New("checkin_token signature does not verify: it was altered, or it was issued by an MCP server configured with a different TrueNAS API key. " +
	"Check in from a server instance configured with the same API key as the one that committed the change, or use rollback_network_changes to revert it; otherwise TrueNAS rolls it back when the window ends")

// checkinTokenPayload is the bound payload carried in a cross-instance
// check-in token. It is signed with HMAC-SHA256 under a key derived from
// the API key, so only a server configured with the same API key can mint
// or verify it. That server also checks system identity, interface
// configuration and expiry before calling interface.checkin.
type checkinTokenPayload struct {
	Version     int          `json:"v"`
	SystemID    string       `json:"sys"`
	Interface   string       `json:"iface"`
	Desired     ifaceSetting `json:"desired"`
	Previous    ifaceSetting `json:"previous"`
	CommittedAt int64        `json:"committed_at"`
	ExpiresAt   int64        `json:"expires_at"`
	// RollbackAt is the expected rollback time. Tokens without it derive
	// it as ExpiresAt minus checkinGrace.
	RollbackAt int64  `json:"rollback_at,omitempty"`
	Nonce      string `json:"nonce"`
}

// checkinTokenMAC is the HMAC-SHA256 tag over the token prefix and its
// encoded payload.
func checkinTokenMAC(key []byte, encodedPayload string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(checkinTokenPrefix))
	m.Write([]byte(encodedPayload))
	return m.Sum(nil)
}

func mintCheckinToken(key []byte, sysID, iface string, desired, previous ifaceSetting, committedAt, rollbackAt time.Time) (tok, nonce string, err error) {
	return mintCheckinTokenUntil(key, sysID, iface, desired, previous, committedAt, rollbackAt, rollbackAt.Add(checkinGrace))
}

// checkinTokenExpiry is when a handoff token for change stops being
// accepted. When TrueNAS reported the remaining window (remainingKnown),
// change.RollbackAt is TrueNAS's own deadline and checkinGrace covers clock
// skew. Otherwise RollbackAt is only estimated from the commit start, and
// TrueNAS arms its timer when the apply finishes, which can be well after
// that; the token then also allows one more full window. Check-in still
// requires TrueNAS to report a pending change, so a longer expiry never
// checks in a change that already rolled back.
func checkinTokenExpiry(change *networkChange, remainingKnown bool) time.Time {
	exp := change.RollbackAt.Add(checkinGrace)
	if !remainingKnown {
		exp = exp.Add(time.Duration(change.Timeout) * time.Second)
	}
	return exp
}

// mintCheckinTokenUntil is mintCheckinToken with an explicit expiry.
func mintCheckinTokenUntil(key []byte, sysID, iface string, desired, previous ifaceSetting, committedAt, rollbackAt, expiresAt time.Time) (tok, nonce string, err error) {
	if len(key) == 0 {
		return "", "", errors.New("could not generate checkin token: no signing key (API key not set)")
	}
	buf := make([]byte, checkinNonceBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("could not generate checkin token: %w", err)
	}
	nonce = hex.EncodeToString(buf)
	payload := checkinTokenPayload{
		Version:     2,
		SystemID:    sysID,
		Interface:   iface,
		Desired:     desired,
		Previous:    previous,
		CommittedAt: committedAt.UTC().Unix(),
		ExpiresAt:   expiresAt.UTC().Unix(),
		RollbackAt:  rollbackAt.UTC().Unix(),
		Nonce:       nonce,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", "", fmt.Errorf("could not encode checkin token: %w", err)
	}
	enc := base64.RawURLEncoding.EncodeToString(raw)
	tok = checkinTokenPrefix + enc + "." + base64.RawURLEncoding.EncodeToString(checkinTokenMAC(key, enc))
	if len(tok) > maxCheckinTokenLen {
		return "", "", fmt.Errorf("could not generate checkin token: token exceeds %d-byte limit (%d bytes)", maxCheckinTokenLen, len(tok))
	}
	return tok, nonce, nil
}

// maxCheckinTokenLen caps a checkin_token at both mint and verification time
// so an oversized token is neither issued nor processed.
const maxCheckinTokenLen = 16 * 1024

// parseCheckinToken checks the token's format and signature, then decodes
// its payload. A signature that does not verify returns
// errCheckinSignature; the payload is not read before the signature
// checks out.
func parseCheckinToken(key []byte, tok string) (*checkinTokenPayload, error) {
	if len(tok) > maxCheckinTokenLen {
		return nil, fmt.Errorf("checkin_token is too long")
	}
	if !strings.HasPrefix(tok, checkinTokenPrefix) {
		return nil, fmt.Errorf("unrecognized checkin_token format")
	}
	enc, sig, ok := strings.Cut(strings.TrimPrefix(tok, checkinTokenPrefix), ".")
	if !ok || enc == "" || sig == "" {
		return nil, fmt.Errorf("malformed checkin_token")
	}
	mac, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(mac) != sha256.Size {
		return nil, fmt.Errorf("malformed checkin_token signature")
	}
	if len(key) == 0 {
		return nil, errCheckinSignature
	}
	if !hmac.Equal(mac, checkinTokenMAC(key, enc)) {
		return nil, errCheckinSignature
	}
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, fmt.Errorf("malformed checkin_token")
	}
	var p checkinTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("malformed checkin_token payload")
	}
	if p.Version != 2 || p.SystemID == "" || p.Interface == "" || p.Nonce == "" || p.ExpiresAt <= 0 {
		return nil, fmt.Errorf("incomplete checkin_token")
	}
	return &p, nil
}

// checkinKey is the check-in token signing key for client's API key.
func checkinKey(client *truenas.Client) []byte {
	return client.DeriveKey(checkinKeyLabel)
}

// readSystemIdentity returns a stable fingerprint of the connected TrueNAS
// system and interface MAC address, used to bind a cross-instance check-in
// token to the same system.
func readSystemIdentity(ctx context.Context, client *truenas.Client, linkAddr string) (string, error) {
	raw, err := client.Call(ctx, "system.info")
	if err != nil {
		return "", fmt.Errorf("could not read system.info: %w", err)
	}
	var info map[string]interface{}
	if err := json.Unmarshal(raw, &info); err != nil || info == nil {
		return "", fmt.Errorf("could not parse system.info")
	}
	str := func(k string) string {
		s, _ := info[k].(string)
		return strings.TrimSpace(s)
	}
	h, ser, prod := str("hostname"), str("system_serial"), str("system_product")
	mac := strings.ToLower(strings.TrimSpace(linkAddr))
	if h == "" && ser == "" && prod == "" && mac == "" {
		return "", fmt.Errorf("system identity could not be determined from system.info or interface link_address")
	}
	ident, err := json.Marshal(struct {
		Hostname string `json:"hostname"`
		Serial   string `json:"system_serial"`
		Product  string `json:"system_product"`
		LinkAddr string `json:"link_address"`
	}{
		Hostname: h,
		Serial:   ser,
		Product:  prod,
		LinkAddr: mac,
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(ident)
	return hex.EncodeToString(sum[:16]), nil
}

// networkChange is the last interface change this server committed. It is
// held in memory only.
type networkChange struct {
	Interface   string
	Previous    ifaceSetting
	Desired     ifaceSetting
	CommittedAt time.Time
	Timeout     int
	RollbackAt  time.Time
	// Outcome is awaiting_checkin, connection_lost, checked_in,
	// rolled_back, changed_elsewhere, verification_failed or unknown.
	Outcome string
	// Verified is set once the configured state was read back after the
	// commit and matched Desired. An unverified change (the connection
	// dropped before it could be read) is compared again before a
	// token-less check-in.
	Verified     bool
	CheckinToken string
	CheckinNonce string
	// CheckinExpiresAt is when CheckinToken stops being accepted; zero
	// means RollbackAt plus checkinGrace.
	CheckinExpiresAt time.Time
}

// nonceExpiry is how long the change's check-in nonce must stay marked used:
// until its token expires.
func (c *networkChange) nonceExpiry() time.Time {
	if !c.CheckinExpiresAt.IsZero() {
		return c.CheckinExpiresAt
	}
	return c.RollbackAt.Add(checkinGrace)
}

func (c *networkChange) view() map[string]interface{} {
	return map[string]interface{}{
		"interface":               c.Interface,
		"previous":                c.Previous,
		"desired":                 c.Desired,
		"committed_at":            c.CommittedAt.Format(time.RFC3339),
		"checkin_timeout_seconds": c.Timeout,
		"rollback_at":             c.RollbackAt.Format(time.RFC3339),
		"outcome":                 c.Outcome,
	}
}

func (r *Registry) setNetChange(c *networkChange) {
	r.netMu.Lock()
	defer r.netMu.Unlock()
	r.netChange = c
}

// netChangeCopy returns a copy of the last committed change, or nil.
func (r *Registry) netChangeCopy() *networkChange {
	r.netMu.Lock()
	defer r.netMu.Unlock()
	if r.netChange == nil {
		return nil
	}
	c := *r.netChange
	return &c
}

// setNetOutcome records the outcome of the change committed at committedAt,
// unless a newer change replaced it.
func (r *Registry) setNetOutcome(committedAt time.Time, outcome string) {
	r.netMu.Lock()
	defer r.netMu.Unlock()
	if r.netChange != nil && r.netChange.CommittedAt.Equal(committedAt) {
		r.netChange.Outcome = outcome
	}
}

func changeAwaitingCheckin(c *networkChange) bool {
	if c == nil {
		return false
	}
	switch c.Outcome {
	case "awaiting_checkin", "connection_lost", "unknown":
	default:
		return false
	}
	return time.Now().Before(c.RollbackAt.Add(checkinGrace))
}

// IsCheckinToken reports whether tok is the live cross-instance check-in
// token this registry issued for its pending interface change
// (mcp.CheckinTokens).
func (r *Registry) IsCheckinToken(tok string) bool {
	if tok == "" {
		return false
	}
	r.netMu.Lock()
	defer r.netMu.Unlock()
	if !changeAwaitingCheckin(r.netChange) || r.netChange.CheckinToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(r.netChange.CheckinToken), []byte(tok)) == 1
}

func (r *Registry) isCheckinNonceUsed(nonce string) bool {
	if nonce == "" {
		return false
	}
	r.netMu.Lock()
	defer r.netMu.Unlock()
	now := time.Now()
	for k, exp := range r.usedCheckinNonces {
		if !now.Before(exp) {
			delete(r.usedCheckinNonces, k)
		}
	}
	if _, used := r.usedCheckinNonces[nonce]; used {
		return true
	}
	if r.netChange != nil && r.netChange.CheckinNonce == nonce && !changeAwaitingCheckin(r.netChange) {
		return true
	}
	return false
}

func (r *Registry) markCheckinNonceUsed(nonce string, expiresAt time.Time) {
	if nonce == "" {
		return
	}
	r.netMu.Lock()
	defer r.netMu.Unlock()
	if r.usedCheckinNonces == nil {
		r.usedCheckinNonces = map[string]time.Time{}
	}
	now := time.Now()
	for k, exp := range r.usedCheckinNonces {
		if !now.Before(exp) {
			delete(r.usedCheckinNonces, k)
		}
	}
	if expiresAt.Before(now.Add(time.Minute)) {
		expiresAt = now.Add(time.Minute)
	}
	r.usedCheckinNonces[nonce] = expiresAt
}

func interfaceHasPendingChanges(ctx context.Context, client *truenas.Client) (bool, error) {
	raw, err := client.Call(ctx, "interface.has_pending_changes")
	if err != nil {
		return false, err
	}
	var pending bool
	if err := json.Unmarshal(raw, &pending); err != nil {
		return false, fmt.Errorf("failed to parse interface.has_pending_changes")
	}
	return pending, nil
}

// interfaceCheckinWaiting returns the seconds left before TrueNAS rolls a
// committed change back, or nil when nothing is waiting for check-in.
func interfaceCheckinWaiting(ctx context.Context, client *truenas.Client) (*int, error) {
	raw, err := client.Call(ctx, "interface.checkin_waiting")
	if err != nil {
		return nil, err
	}
	var remaining *int
	if err := json.Unmarshal(raw, &remaining); err != nil {
		return nil, fmt.Errorf("failed to parse interface.checkin_waiting")
	}
	if remaining != nil && *remaining <= 0 {
		return nil, nil
	}
	return remaining, nil
}

func queryInterfaces(ctx context.Context, client *truenas.Client, name string) ([]map[string]interface{}, error) {
	filters := []interface{}{}
	if name != "" {
		filters = append(filters, []interface{}{"id", "=", name})
	}
	raw, err := client.Call(ctx, "interface.query", filters)
	if err != nil {
		return nil, fmt.Errorf("failed to query interfaces: %w", err)
	}
	var ifaces []map[string]interface{}
	if err := json.Unmarshal(raw, &ifaces); err != nil {
		return nil, fmt.Errorf("failed to parse interfaces")
	}
	return ifaces, nil
}

func queryInterface(ctx context.Context, client *truenas.Client, name string) (map[string]interface{}, error) {
	ifaces, err := queryInterfaces(ctx, client, name)
	if err != nil {
		return nil, err
	}
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("interface %q not found (see query_network_interfaces)", truncateErrValue(name))
	}
	return ifaces[0], nil
}

// appliedAddresses lists the addresses on the interface right now. source
// is static (a configured alias), link_local, or dynamic (SLAAC, DHCP or
// a temporary address).
func appliedAddresses(iface map[string]interface{}) []map[string]interface{} {
	configured := map[netip.Addr]bool{}
	for _, a := range parseAliases(iface["aliases"]) {
		if addr, ok := a.addr(); ok {
			configured[addr] = true
		}
	}
	state, _ := iface["state"].(map[string]interface{})
	out := []map[string]interface{}{}
	for _, a := range parseAliases(state["aliases"]) {
		addr, ok := a.addr()
		if !ok {
			continue
		}
		family := "ipv4"
		if addr.Is6() {
			family = "ipv6"
		}
		source := "dynamic"
		switch {
		case configured[addr]:
			source = "static"
		case addr.IsLinkLocalUnicast():
			source = "link_local"
		}
		out = append(out, map[string]interface{}{"address": a.cidr(), "family": family, "source": source})
	}
	return out
}

// hasAutoconfiguredIPv6 reports whether the interface has IPv6 addresses
// that are neither configured aliases nor link-local (SLAAC or temporary).
func hasAutoconfiguredIPv6(iface map[string]interface{}) bool {
	configured := map[netip.Addr]bool{}
	for _, a := range parseAliases(iface["aliases"]) {
		if addr, ok := a.addr(); ok {
			configured[addr] = true
		}
	}
	state, _ := iface["state"].(map[string]interface{})
	for _, a := range parseAliases(state["aliases"]) {
		if addr, ok := a.addr(); ok && addr.Is6() && !addr.Is4In6() && !addr.IsLinkLocalUnicast() && !configured[addr] {
			return true
		}
	}
	return false
}

func ifaceHasAddr(iface map[string]interface{}, ip netip.Addr) bool {
	state, _ := iface["state"].(map[string]interface{})
	for _, a := range append(parseAliases(iface["aliases"]), parseAliases(state["aliases"])...) {
		if addr, ok := a.addr(); ok && addr == ip {
			return true
		}
	}
	return false
}

func interfaceView(iface map[string]interface{}, localIP string) map[string]interface{} {
	state, _ := iface["state"].(map[string]interface{})
	v := map[string]interface{}{
		"name":               iface["name"],
		"type":               iface["type"],
		"description":        iface["description"],
		"ipv4_dhcp":          iface["ipv4_dhcp"],
		"ipv6_auto":          iface["ipv6_auto"],
		"mtu":                iface["mtu"],
		"configured_aliases": ifaceSettingOf(iface).Aliases,
		"applied_addresses":  appliedAddresses(iface),
		"link_state":         state["link_state"],
		"link_address":       state["link_address"],
	}
	for _, k := range []string{"vlan_parent_interface", "vlan_tag", "lag_protocol", "lag_ports", "bridge_members"} {
		if val, ok := iface[k]; ok && val != nil {
			if l, isList := val.([]interface{}); isList && len(l) == 0 {
				continue
			}
			v[k] = val
		}
	}
	if ip, err := netip.ParseAddr(localIP); err == nil && ifaceHasAddr(iface, ip.Unmap().WithZone("")) {
		v["this_server_connection"] = true
	}
	return v
}

func (r *Registry) registerNetworkInterfaceTools() {
	r.tools["query_network_interfaces"] = Tool{
		Definition: mcp.Tool{
			Name: "query_network_interfaces",
			Description: "List network interfaces with their saved configuration and the addresses actually on them. `configured_aliases` are the static " +
				"aliases saved in TrueNAS in saved configuration (DB) order (the first alias is the interface's own address and is not applied while DHCP is on); " +
				"`applied_addresses` are read from the running system in kernel order, each with `source` static, dynamic (SLAAC, DHCP or temporary) " +
				"or link_local. `ipv6_auto` is IPv6 autoconfiguration (SLAAC). `this_server_connection` marks the interface carrying this server's own " +
				"connection. `pending_changes` shows whether an interface change is staged or waiting for check-in (see get_pending_network_changes).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"name": map[string]interface{}{
						"type":        "string",
						"description": "Optional: one interface by name, e.g. eth0",
					},
				},
			},
		},
		Handler: handleQueryNetworkInterfaces,
	}

	r.tools["get_pending_network_changes"] = Tool{
		Definition: mcp.Tool{
			Name: "get_pending_network_changes",
			Description: "Show the state of the interface check-in window. `state` is awaiting_checkin (a committed change rolls back automatically in " +
				"`remaining_seconds` unless checkin_network_changes is called), staged (saved but not applied, for example from the web UI) or none. " +
				"`last_change` is the last change this server committed or checked in with a `checkin_token` and its `outcome` (awaiting_checkin, connection_lost, checked_in, rolled_back, " +
				"changed_elsewhere or unknown), worked out by comparing the interface with the values before and after the change. Needs an API key " +
				"with the NETWORK_INTERFACE_WRITE role, because TrueNAS guards these methods with it.",
			InputSchema: map[string]interface{}{
				"type":       "object",
				"properties": map[string]interface{}{},
			},
		},
		Handler: r.handleGetPendingNetworkChanges,
	}

	r.tools["update_network_interface"] = Tool{
		Definition: mcp.Tool{
			Name: "update_network_interface",
			Description: "Add or remove static IPv4/IPv6 aliases on one interface, choose the primary (first) saved alias (`primary_alias`), and turn IPv4 DHCP (`ipv4_dhcp`) or IPv6 autoconfiguration (`ipv6_auto`, SLAAC) on or off. " +
				"TrueNAS saves the first static alias as the interface's own address and does not apply it while DHCP is on (the other aliases are applied). Adding aliases " +
				"to a DHCP interface therefore requires `ipv4_dhcp: false` in the same call, turning `ipv4_dhcp` off with no static IPv4 alias left is refused, and " +
				"turning DHCP on is refused when this server is connected through the first static alias. Static aliases cannot be changed while both `ipv4_dhcp` and " +
				"`ipv6_auto` are on, because TrueNAS then does not report the first one. `add_aliases` preserves the given order (and `primary_alias` places the chosen alias first in the saved list); " +
				"live `applied_addresses` still follow Linux kernel subnet primary/secondary order. The change is staged (interface.update) and applied with interface.commit with rollback on. **TrueNAS then rolls it back " +
				"automatically after checkin_timeout_seconds (default 60) unless it is checked in.** After commit the interface is re-read to verify that the requested configuration " +
				"(including the first saved alias) took effect before reporting `status` awaiting_checkin (with `remaining_seconds`, `rollback_at` and a `checkin_token`); if it does not match, pending changes are rolled back and an " +
				"error is returned instead. Within the check-in window: verify with query_network_interfaces (and, if you can, reach the new address from outside), then call " +
				"checkin_network_changes to keep the change, or rollback_network_changes to revert at once; doing nothing reverts it. By default, changes that would remove the address this server is connected through are refused; " +
				"set `migrate_connection: true` to opt in when the new static configuration leaves at least one applied IPv4 address on the same interface, then reconnect to the new address and call `checkin_network_changes` with the returned `checkin_token` (from an instance configured with the same API key) before `rollback_at`. " +
				"If this server's connection drops unexpectedly during a non-migration commit it reconnects and reports the state, continuing to probe slowly until the rollback window ends so a drop that recovers on rollback reports `rolled_back`, but for at most about 50 seconds from the commit or the 20-second reconnect window after the commit error, whichever ends later (and never past the call's deadline); if it still cannot reconnect the reply is `connection_lost` with `rollback_at` (and `outcome_pending` when it stopped early): TrueNAS rolls back on its own, and get_pending_network_changes after `rollback_at` shows the outcome. Refused while other interface " +
				"changes are pending. Only one change can be pending at a time.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"interface": map[string]interface{}{
						"type":        "string",
						"description": "Required: interface name, e.g. eth0 (from query_network_interfaces)",
					},
					"add_aliases": map[string]interface{}{
						"type":        "array",
						"description": "Optional: static addresses to add in order, each address/prefix, e.g. 2001:db8::10/64 or 192.0.2.10/24",
						"items":       map[string]interface{}{"type": "string"},
						"maxItems":    maxAliasChanges,
					},
					"remove_aliases": map[string]interface{}{
						"type":        "array",
						"description": "Optional: static aliases to remove, as address/prefix or address",
						"items":       map[string]interface{}{"type": "string"},
						"maxItems":    maxAliasChanges,
					},
					"primary_alias": map[string]interface{}{
						"type":        "string",
						"description": "Optional: static alias (address/prefix or address) to place first in the interface's saved alias list (the interface's own address, not applied while ipv4_dhcp is on). Must be in the resulting static aliases",
					},
					"ipv4_dhcp": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: turn IPv4 DHCP on or off; omit to keep it as it is. Set to false in the same call when adding static aliases to a DHCP interface",
					},
					"ipv6_auto": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: turn IPv6 autoconfiguration (SLAAC) on or off; omit to keep it as it is",
					},
					"migrate_connection": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: allow removing the address this server is connected through when the new static configuration keeps at least one applied IPv4 address on the same interface (for example moving from DHCP to a static address in one step). Check in from the new address with the returned checkin_token before the timeout (default: false)",
						"default":     false,
					},
					"checkin_timeout_seconds": map[string]interface{}{
						"type":        "integer",
						"description": "Optional: seconds TrueNAS waits for checkin_network_changes before rolling back (default 60)",
						"minimum":     minCheckinTimeout,
						"maximum":     maxCheckinTimeout,
						"default":     defaultCheckinTimeout,
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: preview without changing anything (default: false)",
						"default":     false,
					},
				},
				"required": []string{"interface"},
			},
		},
		Handler: r.handleUpdateNetworkInterfaceWithDryRun,
		Plan:    planUpdateNetworkInterface,
		Execute: r.executeUpdateNetworkInterface,
	}

	r.tools["checkin_network_changes"] = Tool{
		Definition: mcp.Tool{
			Name: "checkin_network_changes",
			Description: "Keep the interface change committed by update_network_interface (calling interface.checkin to cancel TrueNAS's automatic rollback), " +
				"or roll back an unverified change from this server if its live state does not match what was requested. Call it only after verifying the new " +
				"configuration, and before `remaining_seconds` (60 by default) runs out. Refused when nothing is waiting for check-in, including changes that " +
				"are only staged, and when the waiting change was not committed by this server (for example one made in the web UI) unless the matching " +
				"`checkin_token` returned by update_network_interface is provided from an instance connected to the same TrueNAS system and configured with the " +
				"same API key (the token is signed with a key derived from it). For a token-less call on an unverified change from this server (when the " +
				"connection dropped during commit), the interface is re-read first: if its configured state does not match the request, check-in is refused " +
				"and interface.rollback is called automatically (dry_run only reports the refusal). " +
				"A successful call also shows that this server can still reach TrueNAS over the new configuration.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"checkin_token": map[string]interface{}{
						"type":        "string",
						"description": "Optional: check-in token returned by update_network_interface, allowing another server instance connected to the same TrueNAS system with the same API key (for example over a migrated address) to check in that pending change",
					},
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: show what is waiting for check-in without checking it in (default: false)",
						"default":     false,
					},
				},
			},
		},
		Handler: r.handleCheckinNetworkChangesWithDryRun,
		Plan:    r.planCheckinNetworkChanges,
	}

	r.tools["rollback_network_changes"] = Tool{
		Definition: mcp.Tool{
			Name: "rollback_network_changes",
			Description: "Revert pending interface changes now (interface.rollback): restores the interface configuration and IPv4 gateway saved before " +
				"the changes were staged, whether they are waiting for check-in or only staged (including changes made in the web UI). Changes made " +
				"with update_network_config are not reverted. Refused when nothing is pending.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"dry_run": map[string]interface{}{
						"type":        "boolean",
						"description": "Optional: show what would be reverted without reverting it (default: false)",
						"default":     false,
					},
				},
			},
		},
		Handler: r.handleRollbackNetworkChangesWithDryRun,
		Plan:    r.planRollbackNetworkChanges,
	}
}

// pendingState reads has_pending_changes and checkin_waiting. It fails
// only when both reads fail.
func pendingState(ctx context.Context, client *truenas.Client) (map[string]interface{}, error) {
	pending, perr := interfaceHasPendingChanges(ctx, client)
	remaining, werr := interfaceCheckinWaiting(ctx, client)
	if perr != nil && werr != nil {
		return nil, fmt.Errorf("could not read pending interface changes: %w", perr)
	}
	state := "none"
	switch {
	case werr == nil && remaining != nil:
		state = "awaiting_checkin"
	case perr == nil && pending:
		state = "staged"
	}
	out := map[string]interface{}{
		"state":               state,
		"has_pending_changes": pending,
		"remaining_seconds":   remaining,
	}
	if perr != nil {
		out["has_pending_changes"] = nil
		out["has_pending_changes_error"] = perr.Error()
	}
	if werr != nil {
		out["remaining_seconds_error"] = werr.Error()
	}
	return out, nil
}

func handleQueryNetworkInterfaces(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	name, _ := args["name"].(string)
	name = strings.TrimSpace(name)
	ifaces, err := queryInterfaces(ctx, client, name)
	if err != nil {
		return "", err
	}
	if name != "" && len(ifaces) == 0 {
		return "", fmt.Errorf("interface %q not found", truncateErrValue(name))
	}
	localIP, _ := websocketLocalIP(ctx, client)
	views := make([]map[string]interface{}, 0, len(ifaces))
	for _, iface := range ifaces {
		views = append(views, interfaceView(iface, localIP))
	}
	sort.Slice(views, func(i, j int) bool {
		a, _ := views[i]["name"].(string)
		b, _ := views[j]["name"].(string)
		return a < b
	})
	out := map[string]interface{}{"interfaces": views, "count": len(views)}
	if localIP != "" {
		out["connection_local_ip"] = localIP
	}
	if st, err := pendingState(ctx, client); err != nil {
		out["pending_changes_error"] = err.Error()
	} else {
		out["pending_changes"] = st
	}
	return marshalJSON(out)
}

// resolveOutcome compares the interface with the values before and after
// a committed change that is no longer waiting for check-in.
func resolveOutcome(ctx context.Context, client *truenas.Client, c *networkChange) string {
	iface, err := queryInterface(ctx, client, c.Interface)
	if err != nil {
		return "unknown"
	}
	switch s := ifaceSettingOf(iface); {
	case s.equal(c.Desired):
		return "checked_in"
	case s.equal(c.Previous):
		return "rolled_back"
	default:
		return "changed_elsewhere"
	}
}

func (r *Registry) handleGetPendingNetworkChanges(ctx context.Context, client *truenas.Client, _ map[string]interface{}) (string, error) {
	out, err := pendingState(ctx, client)
	if err != nil {
		return "", err
	}
	state, _ := out["state"].(string)
	switch state {
	case "awaiting_checkin":
		out["message"] = "A committed interface change is waiting for check-in. Verify it, then call checkin_network_changes before remaining_seconds runs out, or rollback_network_changes to revert now. If nothing is done TrueNAS rolls it back automatically."
	case "staged":
		out["message"] = "Interface changes are saved but not applied (not committed). This server only commits its own changes; rollback_network_changes discards these."
	default:
		out["message"] = "No interface changes are pending."
	}
	if c := r.netChangeCopy(); c != nil {
		if state == "none" && (c.Outcome == "awaiting_checkin" || c.Outcome == "connection_lost" || c.Outcome == "unknown") {
			c.Outcome = resolveOutcome(ctx, client, c)
			r.setNetOutcome(c.CommittedAt, c.Outcome)
		}
		if state == "awaiting_checkin" && (c.Outcome == "connection_lost" || c.Outcome == "unknown") {
			c.Outcome = "awaiting_checkin"
			r.setNetOutcome(c.CommittedAt, c.Outcome)
		}
		out["last_change"] = c.view()
		if state == "awaiting_checkin" && changeAwaitingCheckin(c) && c.CheckinToken != "" {
			out["checkin_token"] = c.CheckinToken
		}
		if iface, err := queryInterface(ctx, client, c.Interface); err == nil {
			localIP, _ := websocketLocalIP(ctx, client)
			out["interface"] = interfaceView(iface, localIP)
		}
	}
	return marshalJSON(out)
}

// trimmedStrings returns the non-blank strings of a JSON array, trimmed.
func trimmedStrings(v interface{}) []string {
	var out []string
	for _, s := range stringList(v) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func planUpdateNetworkInterface(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	name, _ := args["interface"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("interface is required")
	}
	timeout := defaultCheckinTimeout
	if v, ok := args["checkin_timeout_seconds"].(float64); ok {
		timeout = int(v)
	}
	if timeout < minCheckinTimeout || timeout > maxCheckinTimeout {
		return nil, fmt.Errorf("checkin_timeout_seconds must be between %d and %d", minCheckinTimeout, maxCheckinTimeout)
	}
	adds := trimmedStrings(args["add_aliases"])
	removes := trimmedStrings(args["remove_aliases"])
	primaryAlias, _ := args["primary_alias"].(string)
	primaryAlias = strings.TrimSpace(primaryAlias)
	wantDHCP, hasDHCP := args["ipv4_dhcp"].(bool)
	wantAuto, hasAuto := args["ipv6_auto"].(bool)
	migrateConn, _ := args["migrate_connection"].(bool)
	if len(adds) == 0 && len(removes) == 0 && !hasDHCP && !hasAuto && primaryAlias == "" {
		return nil, fmt.Errorf("give add_aliases, remove_aliases, primary_alias, ipv4_dhcp or ipv6_auto")
	}

	iface, err := queryInterface(ctx, client, name)
	if err != nil {
		return nil, err
	}
	id, _ := iface["id"].(string)
	if id == "" {
		id = name
	}
	current := parseAliases(iface["aliases"])
	curDHCP, _ := iface["ipv4_dhcp"].(bool)
	curAuto, _ := iface["ipv6_auto"].(bool)
	state, _ := iface["state"].(map[string]interface{})
	applied := parseAliases(state["aliases"])
	linkAddr, _ := state["link_address"].(string)

	next := append([]ifaceAlias{}, current...)
	var notes []string
	for _, s := range removes {
		target, bits, err := parseAliasSelector("remove_aliases entry", s)
		if err != nil {
			return nil, err
		}
		idx := -1
		for i, a := range next {
			if addr, ok := a.addr(); ok && addr == target && (bits < 0 || a.Netmask == bits) {
				idx = i
				break
			}
		}
		if idx < 0 {
			for _, a := range applied {
				if addr, ok := a.addr(); ok && addr == target {
					return nil, fmt.Errorf("%s is not a static alias on %s: it is assigned automatically (SLAAC, DHCP or temporary); turn off ipv6_auto or ipv4_dhcp instead", s, name)
				}
			}
			return nil, fmt.Errorf("%s is not configured on %s", s, name)
		}
		next = append(next[:idx], next[idx+1:]...)
	}
	for _, s := range adds {
		a, err := parseNewAlias(s)
		if err != nil {
			return nil, err
		}
		addr, _ := a.addr()
		dup := false
		for _, e := range next {
			if eAddr, ok := e.addr(); ok && eAddr == addr {
				if e.Netmask != a.Netmask {
					return nil, fmt.Errorf("%s is already configured on %s as %s; remove it first", addr, name, e.cidr())
				}
				dup = true
			}
		}
		if dup {
			notes = append(notes, a.cidr()+" is already configured")
			continue
		}
		next = append(next, a)
	}
	if primaryAlias != "" {
		target, bits, err := parseAliasSelector("primary_alias", primaryAlias)
		if err != nil {
			return nil, err
		}
		idx := -1
		for i, a := range next {
			if addr, ok := a.addr(); ok && addr == target && (bits < 0 || a.Netmask == bits) {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, fmt.Errorf("primary_alias %s is not in the resulting static aliases on %s; include it in add_aliases or omit it from remove_aliases", primaryAlias, name)
		}
		if idx > 0 {
			chosen := next[idx]
			rest := append([]ifaceAlias{}, next[:idx]...)
			rest = append(rest, next[idx+1:]...)
			next = append([]ifaceAlias{chosen}, rest...)
		}
	}
	newDHCP := curDHCP
	if hasDHCP {
		newDHCP = wantDHCP
	}
	newAuto := curAuto
	if hasAuto {
		newAuto = wantAuto
	}
	previous := settingOf(current, curDHCP, curAuto)
	desired := settingOf(next, newDHCP, newAuto)

	payload := map[string]interface{}{}
	if !aliasesEqual(previous.Aliases, desired.Aliases) {
		// The alias list is replaced as a whole: an alias that could not be
		// read would be dropped from it.
		if bad := unreadableAliases(iface["aliases"]); len(bad) > 0 {
			return nil, fmt.Errorf("the prefix length of configured alias %s on %s could not be read, so replacing the alias list would drop it; "+
				"nothing was changed. Fix the alias in the web UI first", strings.Join(bad, ", "), name)
		}
		payload["aliases"] = aliasPayload(next)
	}
	if newDHCP != curDHCP {
		payload["ipv4_dhcp"] = newDHCP
	}
	if newAuto != curAuto {
		payload["ipv6_auto"] = newAuto
	}
	commitOpts := map[string]interface{}{"rollback": true, "checkin_timeout": timeout}

	localIP, localErr := websocketLocalIP(ctx, client)
	var facts []string
	facts = append(facts, "interface: "+name)
	added, removed := diffStrings(previous.Aliases, desired.Aliases)
	if len(added) > 0 {
		facts = append(facts, "add: "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		facts = append(facts, "remove: "+strings.Join(removed, ", "))
	}
	if len(desired.Aliases) > 0 && (len(previous.Aliases) == 0 || previous.Aliases[0] != desired.Aliases[0]) {
		if len(previous.Aliases) > 0 {
			facts = append(facts, fmt.Sprintf("primary alias: %s -> %s", previous.Aliases[0], desired.Aliases[0]))
		} else {
			facts = append(facts, "primary alias: "+desired.Aliases[0])
		}
	}
	if newDHCP != curDHCP {
		facts = append(facts, fmt.Sprintf("ipv4_dhcp: %t -> %t", curDHCP, newDHCP))
	}
	if newAuto != curAuto {
		facts = append(facts, fmt.Sprintf("ipv6_auto: %t -> %t", curAuto, newAuto))
	}
	facts = append(facts, fmt.Sprintf("automatic rollback after %d seconds unless checked in", timeout))
	if localIP != "" {
		facts = append(facts, "this server is connected to "+localIP)
	}
	currentState := map[string]interface{}{
		"interface":           name,
		"type":                iface["type"],
		"ipv4_dhcp":           curDHCP,
		"ipv6_auto":           curAuto,
		"configured_aliases":  previous.Aliases,
		"applied_addresses":   appliedAddresses(iface),
		"connection_local_ip": localIP,
	}
	if len(previous.Aliases) > 0 {
		currentState["primary_alias"] = previous.Aliases[0]
	}
	plan := &writePlan{
		Tool:         "update_network_interface",
		Method:       interfaceUpdateMethod,
		CallParams:   []interface{}{id, payload},
		Description:  fmt.Sprintf("Stage the change to %s", name),
		Operation:    "update",
		CurrentState: currentState,
		Warnings:     notes,
		TargetName:   name,
		Bind:         map[string]interface{}{"previous": previous, "commit": commitOpts},
		Result: map[string]interface{}{
			"interface":    name,
			"previous":     previous,
			"desired":      desired,
			"commit_opts":  commitOpts,
			"timeout":      timeout,
			"link_address": linkAddr,
		},
		ConfirmSummary: newConfirmSummary(fmt.Sprintf("Change network interface %s and apply it with a %d-second automatic rollback window", name, timeout), facts...),
	}
	if previous.equal(desired) {
		plan.Blocked = append(plan.Blocked, fmt.Sprintf("nothing to change on %s: the aliases, ipv4_dhcp and ipv6_auto already match", name))
		return plan, nil
	}

	pending, err := interfaceHasPendingChanges(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("could not check for pending interface changes (TrueNAS requires the NETWORK_INTERFACE_WRITE role for this): %w", err)
	}
	if pending {
		plan.Blocked = append(plan.Blocked, "interface changes are already pending (staged, or committed and waiting for check-in, possibly from the web UI); "+
			"see get_pending_network_changes, then checkin_network_changes or rollback_network_changes first")
	}
	if len(added) > 0 && newDHCP {
		plan.Blocked = append(plan.Blocked, fmt.Sprintf(
			"cannot add static aliases to %s while ipv4_dhcp stays on: TrueNAS does not apply the first static alias while DHCP is on, so aliases are only added "+
				"together with ipv4_dhcp: false. Set ipv4_dhcp: false in the same call", name))
	}
	if curDHCP && !newDHCP && !hasIPv4(next) {
		plan.Blocked = append(plan.Blocked, fmt.Sprintf(
			"cannot turn ipv4_dhcp off on %s with no static IPv4 alias left: the interface would lose its IPv4 address. Pass add_aliases with a static IPv4 address/prefix in the same call", name))
	}
	// While both DHCP and SLAAC are on, interface.query leaves the first
	// static alias (saved as the interface's own address) out of
	// aliases, and interface.update rewrites the saved addresses from that
	// list, so any update drops it. Only refuse changes that would leave
	// static aliases with both still on; turning ipv4_dhcp or ipv6_auto off
	// is allowed with a warning that any hidden first alias is dropped.
	switch {
	case newDHCP && newAuto && len(next) > 0:
		plan.Blocked = append(plan.Blocked, fmt.Sprintf(
			"cannot leave static aliases on %s with both ipv4_dhcp and ipv6_auto on: TrueNAS then neither applies nor reports the first static alias, so the "+
				"change could not be verified. Remove the static aliases or turn ipv4_dhcp or ipv6_auto off", name))
	case curDHCP && curAuto:
		plan.Warnings = append(plan.Warnings, fmt.Sprintf(
			"%s has both ipv4_dhcp and ipv6_auto on, so TrueNAS does not report a static address saved earlier as its first address. If one exists, this update "+
				"removes it from the saved configuration (it is not in use while DHCP is on)", name))
	}
	if newDHCP && len(next) > 0 && !(curDHCP && !curAuto && len(current) > 0 && current[0].cidr() == next[0].cidr()) {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf(
			"While DHCP is on, TrueNAS keeps %s saved as the interface's first address but does not apply it; the other static aliases are applied", next[0].cidr()))
	}
	if len(next) > 1 && (primaryAlias != "" || len(added) > 0) {
		plan.Warnings = append(plan.Warnings, "Configured alias order sets TrueNAS's saved first (primary) alias (not applied while ipv4_dhcp is on); live applied_addresses (state.aliases) follow Linux kernel subnet primary/secondary order and may list addresses in a different order")
	}
	if curDHCP && !newDHCP {
		plan.Warnings = append(plan.Warnings, dhcpOffRouteWarnings(ctx, client, name)...)
	}

	migratingConn := false
	migratingAllExisting := false
	var migratedSubnet netip.Prefix
	newStaticV4 := appliedStaticIPv4(next, newDHCP)
	localAddr, localParseErr := netip.ParseAddr(localIP)
	localAddr = localAddr.Unmap().WithZone("")
	var knownLocal netip.Addr
	if localErr != nil || localIP == "" || localParseErr != nil {
		if len(removed) > 0 || newDHCP != curDHCP || (curAuto && !newAuto) {
			plan.Blocked = append(plan.Blocked, fmt.Sprintf("could not tell which TrueNAS address this server is connected to, and this change removes or replaces addresses on %s: "+
				"if it removed that address the connection would drop and TrueNAS would roll back after %d seconds. Make this change in the web UI", name, timeout))
		} else {
			plan.Warnings = append(plan.Warnings, "Could not tell which TrueNAS address this server is connected to; if the change removes it, the connection drops and TrueNAS rolls back after the window")
		}
	} else if ip := localAddr; ifaceHasAddr(iface, ip) {
		knownLocal = ip
		if !addrRemains(ip, next, applied, current, newAuto, newDHCP) {
			switch {
			case migrateConn && len(newStaticV4) > 0:
				migratingConn = true
				newCIDRs := cidrList(newStaticV4)
				var addedV4, existingV4 []string
				for _, a := range newStaticV4 {
					if aliasAlreadyApplied(a, applied) {
						existingV4 = append(existingV4, a.cidr())
					} else {
						addedV4 = append(addedV4, a.cidr())
					}
				}
				migratingAllExisting = len(addedV4) == 0
				facts = append(facts, fmt.Sprintf("migrate_connection: true (session drops %s; reconnect to %s and check in with checkin_token)", ip, strings.Join(newCIDRs, ", ")))
				var changeDesc string
				switch {
				case len(existingV4) == 0:
					changeDesc = fmt.Sprintf("removes %s (this server's connected address) on %s and replaces it with %s", ip, name, strings.Join(addedV4, ", "))
				case len(addedV4) == 0:
					changeDesc = fmt.Sprintf("removes %s (this server's connected address) on %s, leaving existing %s", ip, name, strings.Join(existingV4, ", "))
				default:
					changeDesc = fmt.Sprintf("removes %s (this server's connected address) on %s, adds %s, and keeps existing %s", ip, name, strings.Join(addedV4, ", "), strings.Join(existingV4, ", "))
				}
				plan.Warnings = append(plan.Warnings, fmt.Sprintf(
					"migrate_connection is enabled: this change %s. "+
						"This server's session will drop during interface.commit; reconnect to TrueNAS at %s and call checkin_network_changes with the returned checkin_token within %d seconds, "+
						"or TrueNAS rolls the change back automatically",
					changeDesc, newStaticV4[0].Address, timeout))
				plan.Warnings = append(plan.Warnings, migrationNetworkWarnings(ctx, client, name, curDHCP, newDHCP, newStaticV4)...)
				if primaryP, newP, same := sameSubnetMigration(ip, applied, next, current, newStaticV4, newDHCP); same {
					migratedSubnet = primaryP.Masked()
					plan.Warnings = append(plan.Warnings, promoteSecondariesWarning(name, primaryP, migratedSubnet, []string{newP.String()}, timeout, true, ""))
				}
			case migrateConn:
				plan.Blocked = append(plan.Blocked, fmt.Sprintf(
					"migrate_connection cannot proceed on %s: removing %s leaves no applied static IPv4 address on %s to reconnect to. "+
						"Pass add_aliases with a static IPv4 address/prefix and ipv4_dhcp: false", name, ip, name))
			case curDHCP && !curAuto && newDHCP && len(current) > 0 && sameIfaceAddr(current[0], ip) && len(next) > 0 && sameIfaceAddr(next[0], ip):
				plan.Blocked = append(plan.Blocked, fmt.Sprintf("this server is connected to TrueNAS through %s on %s, which matches both the current DHCP address and the first saved static alias: "+
					"cannot be sure this change keeps the connection up, so this tool refuses it. Connect through another address first or make this change in the web UI", ip, name))
			case newDHCP && len(next) > 0 && sameIfaceAddr(next[0], ip):
				plan.Blocked = append(plan.Blocked, fmt.Sprintf("this server is connected to TrueNAS through %s, the first static alias on %s: TrueNAS saves it as the interface's "+
					"own address and does not apply it while DHCP is on, so the connection would drop, this server could not check the change in, and TrueNAS would roll it "+
					"back after %d seconds. Connect through another address first (for example a second static alias), or make this change in the web UI", ip, name, timeout))
			default:
				hint := ""
				if len(newStaticV4) > 0 {
					hint = ", or set migrate_connection: true to migrate the session to the new static IPv4 address and check in from it with the returned checkin_token"
				}
				plan.Blocked = append(plan.Blocked, fmt.Sprintf("this server is connected to TrueNAS through %s on %s, which this change removes: the connection would drop, "+
					"this server could not check the change in, and TrueNAS would roll it back after %d seconds. Make this change in the web UI, connect through another address%s", ip, name, timeout, hint))
			}
		} else {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("This server's connection uses %s on %s. The commit reconfigures the interface and the connection may drop briefly; "+
				"if it does not come back, TrueNAS rolls back after %d seconds", ip, name, timeout))
		}
	} else {
		knownLocal = localAddr
	}
	for _, risk := range primaryIPv4RemovalRisks(applied, next, current, newDHCP, knownLocal) {
		if migratedSubnet.IsValid() && risk.subnet == migratedSubnet {
			continue
		}
		plan.Warnings = append(plan.Warnings, promoteSecondariesWarning(name, risk.primary, risk.subnet, risk.remaining, timeout, false, risk.connectedAddr))
	}
	if len(next) == 0 && !newAuto && !newDHCP {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s is left with no static address, no DHCP and no IPv6 autoconfiguration", name))
	}
	for _, a := range next {
		if a.Type == "INET6" && newAuto && !containsString(previous.Aliases, a.cidr()) {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("IPv6 autoconfiguration stays on: %s is added next to the SLAAC addresses", a.cidr()))
			break
		}
	}
	if curAuto || hasAutoconfiguredIPv6(iface) {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s uses IPv6 autoconfiguration (SLAAC): the commit can briefly remove the autoconfigured IPv6 addresses "+
			"until they are learned again from router advertisements, so connections over them may drop for a moment", name))
	}
	plan.Warnings = append(plan.Warnings,
		fmt.Sprintf("After the commit, TrueNAS rolls the change back automatically in %d seconds unless checkin_network_changes is called", timeout),
		"interface.commit re-applies the configuration of every interface and may restart services that listen on specific addresses")

	plan.Bind = map[string]interface{}{"previous": previous, "commit": commitOpts, "migrate_connection": migratingConn}
	plan.Result["migrating_connection"] = migratingConn
	plan.Result["new_static_ipv4"] = cidrList(newStaticV4)
	plan.ConfirmSummary = newConfirmSummary(fmt.Sprintf("Change network interface %s and apply it with a %d-second automatic rollback window", name, timeout), facts...)

	stageDetails := map[string]interface{}{"interface": id, "aliases": desired.Aliases, "ipv4_dhcp": desired.IPv4DHCP, "ipv6_auto": desired.IPv6Auto}
	if len(desired.Aliases) > 0 {
		stageDetails["primary_alias"] = desired.Aliases[0]
	}
	step3Desc := "Verify, then keep it with checkin_network_changes or revert with rollback_network_changes; without a check-in TrueNAS rolls back by itself"
	if migratingConn {
		targetAddrDesc := "the new static IPv4 address"
		if migratingAllExisting {
			targetAddrDesc = "the remaining static IPv4 address"
		}
		step3Desc = fmt.Sprintf("Reconnect to TrueNAS on %s, verify, and call checkin_network_changes with the returned checkin_token (or revert with rollback_network_changes); without a check-in TrueNAS rolls back by itself", targetAddrDesc)
	}
	plan.Actions = []PlannedAction{
		{Step: 1, Description: fmt.Sprintf("Stage the new configuration of %s (not applied yet)", name), Operation: "update", Target: interfaceUpdateMethod,
			Details: stageDetails},
		{Step: 2, Description: fmt.Sprintf("Apply it; TrueNAS starts a %d-second check-in window", timeout), Operation: "commit", Target: "interface.commit",
			Details: commitOpts},
		{Step: 3, Description: step3Desc,
			Operation: "checkin", Target: interfaceCheckinMethod},
	}
	plan.EstimatedTime = &EstimatedTime{MinSeconds: 1, MaxSeconds: 60,
		Note: fmt.Sprintf("The commit usually takes a few seconds; the check-in window of %d seconds starts when it returns", timeout)}
	return plan, nil
}

func parseAliasSelector(field, s string) (netip.Addr, int, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, 0, fmt.Errorf("%s %q must be address/prefix or address", field, s)
		}
		return p.Addr().WithZone(""), p.Bits(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("%s %q must be address/prefix or address", field, s)
	}
	return addr.WithZone(""), -1, nil
}

// appliedStaticIPv4 returns the static IPv4 aliases in as that TrueNAS will
// actually apply (the first alias is skipped while ipv4_dhcp is on).
func appliedStaticIPv4(as []ifaceAlias, ipv4DHCP bool) []ifaceAlias {
	var out []ifaceAlias
	for i, a := range as {
		if i == 0 && ipv4DHCP {
			continue
		}
		if addr, ok := a.addr(); ok && addr.Is4() {
			out = append(out, a)
		}
	}
	return out
}

func cidrList(as []ifaceAlias) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.cidr())
	}
	return out
}

// aliasAlreadyApplied reports whether a is already applied on the interface
// with the same address and prefix length.
func aliasAlreadyApplied(a ifaceAlias, applied []ifaceAlias) bool {
	addr, ok := a.addr()
	if !ok {
		return false
	}
	for _, ap := range applied {
		if sameIfaceAddr(ap, addr) && ap.Netmask == a.Netmask {
			return true
		}
	}
	return false
}

// sameSubnetMigration reports whether a migrate_connection change removes
// the subnet's kernel-primary IPv4 address (the first applied IPv4 address on
// dropped's subnet) while adding a new static IPv4 address on that subnet.
// Removing a secondary address while the kernel-primary stays does not trigger
// promote_secondaries, and removing the primary when only already-applied
// secondaries remain is handled by primaryIPv4RemovalRisks.
func sameSubnetMigration(dropped netip.Addr, applied, next, current, newStaticV4 []ifaceAlias, newDHCP bool) (primaryPrefix, newPrefix netip.Prefix, ok bool) {
	if !dropped.Is4() {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	var oldP netip.Prefix
	for _, a := range applied {
		if sameIfaceAddr(a, dropped) {
			if p, valid := a.prefix(); valid && p.Addr().Is4() {
				oldP = p
				break
			}
		}
	}
	if !oldP.IsValid() {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	sub := oldP.Masked()
	var primaryAlias ifaceAlias
	var primaryP netip.Prefix
	for _, a := range applied {
		p, valid := a.prefix()
		if valid && p.Addr().Is4() && p.Masked() == sub {
			primaryAlias = a
			primaryP = p
			break
		}
	}
	if !primaryP.IsValid() || appliedIPv4Remains(primaryAlias, next, applied, current, newDHCP) {
		return netip.Prefix{}, netip.Prefix{}, false
	}
	for _, a := range newStaticV4 {
		if aliasAlreadyApplied(a, applied) {
			continue
		}
		p, valid := a.prefix()
		if !valid || !p.Addr().Is4() {
			continue
		}
		if primaryP.Contains(p.Addr()) || p.Contains(primaryP.Addr()) {
			return primaryP, p, true
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}

type primaryRemovalRisk struct {
	primary       netip.Prefix
	subnet        netip.Prefix
	remaining     []string
	connectedAddr string
}

// appliedIPv4Remains reports whether an applied IPv4 alias stays on the
// interface with the same address and prefix length after the change.
func appliedIPv4Remains(a ifaceAlias, next, applied, current []ifaceAlias, ipv4DHCP bool) bool {
	addr, ok := a.addr()
	if !ok || !addr.Is4() {
		return false
	}
	for i, n := range next {
		if i == 0 && ipv4DHCP {
			continue
		}
		if sameIfaceAddr(n, addr) {
			return n.Netmask == a.Netmask
		}
	}
	for _, c := range current {
		if sameIfaceAddr(c, addr) {
			return false
		}
	}
	for _, ap := range applied {
		if sameIfaceAddr(ap, addr) {
			return ipv4DHCP
		}
	}
	return false
}

// primaryIPv4RemovalRisks inspects applied addresses in kernel order
// (state.aliases, primaries first) and reports each IPv4 subnet whose first
// applied address is removed by this change while at least one other applied
// IPv4 address in the same subnet remains.
func primaryIPv4RemovalRisks(applied, next, current []ifaceAlias, newDHCP bool, localAddr netip.Addr) []primaryRemovalRisk {
	type subnetEntry struct {
		primary       ifaceAlias
		primaryPrefix netip.Prefix
		secondaries   []ifaceAlias
	}
	var order []netip.Prefix
	bySubnet := map[netip.Prefix]*subnetEntry{}
	for _, a := range applied {
		p, ok := a.prefix()
		if !ok || !p.Addr().Is4() {
			continue
		}
		sub := p.Masked()
		entry, exists := bySubnet[sub]
		if !exists {
			order = append(order, sub)
			bySubnet[sub] = &subnetEntry{primary: a, primaryPrefix: p}
			continue
		}
		if sameIfaceAddr(a, entry.primaryPrefix.Addr()) {
			continue
		}
		entry.secondaries = append(entry.secondaries, a)
	}
	var risks []primaryRemovalRisk
	for _, sub := range order {
		entry := bySubnet[sub]
		if appliedIPv4Remains(entry.primary, next, applied, current, newDHCP) {
			continue
		}
		var rem []string
		connected := ""
		for _, sec := range entry.secondaries {
			if !appliedIPv4Remains(sec, next, applied, current, newDHCP) {
				continue
			}
			cidr := sec.cidr()
			rem = append(rem, cidr)
			if localAddr.IsValid() && sameIfaceAddr(sec, localAddr) {
				connected = cidr
			}
		}
		if len(rem) == 0 {
			continue
		}
		risks = append(risks, primaryRemovalRisk{
			primary:       entry.primaryPrefix,
			subnet:        sub,
			remaining:     rem,
			connectedAddr: connected,
		})
	}
	return risks
}

// promoteSecondariesWarning formats the conditional warning when removing a
// subnet's kernel-primary IPv4 address while another address on that subnet
// remains (or is added during a same-subnet migration).
func promoteSecondariesWarning(ifaceName string, primary, subnet netip.Prefix, otherAddrs []string, timeout int, migrating bool, connectedAddr string) string {
	others := strings.Join(otherAddrs, ", ")
	core := fmt.Sprintf(
		"If net.ipv4.conf.%s.promote_secondaries is 0 on TrueNAS, removing the subnet's kernel-primary address (%s) can also remove the other addresses on that subnet that the kernel holds as its secondaries",
		ifaceName, primary,
	)
	switch {
	case migrating:
		return fmt.Sprintf(
			"Same-subnet primary/secondary risk: %s and %s are on the same subnet (%s). %s, "+
				"which could leave %s unreachable until automatic rollback after %d seconds. "+
				"To avoid removing the old primary in the same commit that adds the new address, keep the old address alongside the new one in a first commit and remove it in a second commit; "+
				"otherwise keep a generous checkin_timeout_seconds and rely on automatic rollback as the safety net",
			primary, others, subnet, core, ifaceName, timeout)
	case connectedAddr != "":
		remDesc := fmt.Sprintf("this server's connected address (%s) remains as a secondary on the same subnet", connectedAddr)
		if len(otherAddrs) > 1 {
			remDesc = fmt.Sprintf("remaining secondary addresses on the same subnet (%s) include this server's connected address (%s)", others, connectedAddr)
		}
		return fmt.Sprintf(
			"HIGH RISK (same-subnet primary/secondary): %s is the first applied (kernel-primary) IPv4 address on %s (%s), while %s. %s, "+
				"dropping this connection and leaving the system unreachable until the automatic rollback after %d seconds. "+
				"Use a short checkin_timeout_seconds (for example 30-60 seconds) so automatic rollback recovers quickly if the connection drops",
			primary, ifaceName, subnet, remDesc, core, timeout)
	default:
		return fmt.Sprintf(
			"Same-subnet primary/secondary risk: %s is the first applied (kernel-primary) IPv4 address on %s (%s), while %s remains on the same subnet. %s, "+
				"which may leave the system unreachable on %s until the automatic rollback after %d seconds. "+
				"Consider a short checkin_timeout_seconds so automatic rollback recovers quickly if the remaining address is dropped",
			primary, ifaceName, subnet, others, core, others, timeout)
	}
}

// migrationNetworkWarnings reports gateway and DNS implications when
// migrate_connection moves the server's connection to newStaticV4.
func migrationNetworkWarnings(ctx context.Context, client *truenas.Client, name string, curDHCP, newDHCP bool, newStaticV4 []ifaceAlias) []string {
	raw, err := client.Call(ctx, "network.configuration.config")
	if err != nil {
		return []string{"Could not read global network configuration: verify that saved ipv4gateway and nameservers match the new address's network before migrating"}
	}
	var cfg map[string]interface{}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	gw, _ := cfg["ipv4gateway"].(string)
	gw = strings.TrimSpace(gw)
	var ns []string
	for _, k := range []string{"nameserver1", "nameserver2", "nameserver3"} {
		if v, _ := cfg[k].(string); strings.TrimSpace(v) != "" {
			ns = append(ns, strings.TrimSpace(v))
		}
	}
	var out []string
	if curDHCP && !newDHCP && gw != "" && len(ns) > 0 {
		out = append(out, fmt.Sprintf("Gateway and DNS after leaving DHCP: saved IPv4 gateway %s and nameservers %s will be used (DHCP-supplied routes and DNS stop applying)", gw, strings.Join(ns, ", ")))
	}
	if gw != "" {
		if gwAddr, err := netip.ParseAddr(gw); err == nil && gwAddr.Is4() {
			var prefixes []netip.Prefix
			for _, a := range newStaticV4 {
				if p, ok := a.prefix(); ok {
					prefixes = append(prefixes, p.Masked())
				}
			}
			if ifaces, err := queryInterfaces(ctx, client, ""); err == nil {
				for _, other := range ifaces {
					if n, _ := other["name"].(string); n == name {
						continue
					}
					op, _ := interfacePrefixes([]map[string]interface{}{other})
					prefixes = append(prefixes, op...)
				}
			}
			if !prefixContains(prefixes, gwAddr) {
				out = append(out, fmt.Sprintf("Saved IPv4 default gateway %s is not inside the new static IPv4 subnet on %s (or any other interface): clients on other subnets will not be able to reach the new address to check in until the gateway is updated, and TrueNAS will roll back", gw, name))
			}
		}
	} else if !curDHCP {
		out = append(out, fmt.Sprintf("No saved IPv4 default gateway is configured: clients on other subnets will not be able to reach the new static address on %s", name))
	}
	if !curDHCP && len(ns) == 0 {
		out = append(out, "No saved DNS nameservers are configured; verify DNS reachability if clients connect by hostname")
	}
	return out
}

// addrRemains reports whether ip is still expected on the interface after
// the change: a static alias that stays and is applied, or an automatic
// address whose source (SLAAC or DHCP) stays on. While DHCP is on TrueNAS
// does not apply the first static alias, which it saves as the
// interface's own address.
func addrRemains(ip netip.Addr, next, applied, current []ifaceAlias, ipv6Auto, ipv4DHCP bool) bool {
	for i, a := range next {
		if i == 0 && ipv4DHCP {
			continue
		}
		if sameIfaceAddr(a, ip) {
			return true
		}
	}
	for _, a := range current {
		if addr, ok := a.addr(); ok && addr == ip {
			return false
		}
	}
	for _, a := range applied {
		if addr, ok := a.addr(); ok && addr == ip {
			if ip.IsLinkLocalUnicast() {
				return true
			}
			if ip.Is6() {
				return ipv6Auto
			}
			return ipv4DHCP
		}
	}
	return false
}

func sameIfaceAddr(a ifaceAlias, ip netip.Addr) bool {
	addr, ok := a.addr()
	return ok && addr == ip
}

func hasIPv4(as []ifaceAlias) bool {
	for _, a := range as {
		if addr, ok := a.addr(); ok && addr.Is4() {
			return true
		}
	}
	return false
}

// dhcpOffRouteWarnings warns that without a saved IPv4 gateway (or
// nameservers) the default route (or DNS servers) come from the DHCP
// lease and go away when DHCP is turned off.
func dhcpOffRouteWarnings(ctx context.Context, client *truenas.Client, name string) []string {
	raw, err := client.Call(ctx, "network.configuration.config")
	if err != nil {
		return nil
	}
	var cfg map[string]interface{}
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	var missing []string
	if gw, _ := cfg["ipv4gateway"].(string); strings.TrimSpace(gw) == "" {
		missing = append(missing, "IPv4 default gateway")
	}
	if ns, _ := cfg["nameserver1"].(string); strings.TrimSpace(ns) == "" {
		missing = append(missing, "nameservers")
	}
	if len(missing) == 0 {
		return nil
	}
	what := strings.Join(missing, " and ")
	return []string{fmt.Sprintf("The network configuration has no saved %s, so the DHCP lease may be providing them; turning ipv4_dhcp off on %s removes them, "+
		"and clients on other subnets can lose the connection (the change then rolls back). Set them first with update_network_config if needed", what, name)}
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func diffStrings(before, after []string) (added, removed []string) {
	for _, s := range after {
		if !containsString(before, s) {
			added = append(added, s)
		}
	}
	for _, s := range before {
		if !containsString(after, s) {
			removed = append(removed, s)
		}
	}
	return added, removed
}

func (r *Registry) handleUpdateNetworkInterfaceWithDryRun(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := planUpdateNetworkInterface(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, _ := args["dry_run"].(bool); dryRun {
		return plan.marshalDryRun()
	}
	return r.executeUpdateNetworkInterface(ctx, client, args, plan)
}

// discardStaged rolls back changes left staged (saved but not committed)
// by a failed update or commit, and says what it did. A change that is
// waiting for check-in is left to TrueNAS's own timer.
func discardStaged(ctx context.Context, client *truenas.Client) string {
	pending, err := interfaceHasPendingChanges(ctx, client)
	if err != nil {
		return "could not check for staged changes (" + err.Error() + "); check get_pending_network_changes"
	}
	if !pending {
		return "no changes were left staged"
	}
	if remaining, err := interfaceCheckinWaiting(ctx, client); err == nil && remaining != nil {
		return fmt.Sprintf("a committed change is waiting for check-in and rolls back automatically in %d seconds", *remaining)
	}
	if _, err := client.Call(ctx, "interface.rollback"); err != nil {
		return "the staged change could not be discarded (" + err.Error() + "); call rollback_network_changes"
	}
	return "the staged change was discarded with interface.rollback"
}

// rollbackPending reverts staged or awaiting-check-in interface changes
// with interface.rollback and reports whether no pending changes remain.
func rollbackPending(ctx context.Context, client *truenas.Client) (bool, string) {
	pending, err := interfaceHasPendingChanges(ctx, client)
	if err != nil {
		if _, rbErr := client.Call(ctx, "interface.rollback"); rbErr == nil {
			return true, "pending changes were reverted with interface.rollback"
		}
		return false, "could not check for pending changes (" + err.Error() + "); call rollback_network_changes if changes are still pending"
	}
	if !pending {
		return true, "no pending interface changes remained"
	}
	if _, err := client.Call(ctx, "interface.rollback"); err != nil {
		return false, "automatic rollback failed (" + err.Error() + "); call rollback_network_changes or wait for the check-in window to expire"
	}
	return true, "pending changes were reverted with interface.rollback"
}

func networkNextSteps(remaining int) []string {
	return []string{
		"Verify: query_network_interfaces (applied_addresses) and get_network_config; if you can, check that the new address is reachable from outside",
		fmt.Sprintf("Keep: call checkin_network_changes within %d seconds (pass checkin_token if calling from another server instance)", remaining),
		"Revert now: call rollback_network_changes",
		"Do nothing: TrueNAS rolls the change back automatically at rollback_at",
	}
}

func migrationNextSteps(newAddrs []string, remaining int) []string {
	target := strings.Join(newAddrs, ", ")
	return []string{
		fmt.Sprintf("Reconnect: connect an MCP server instance to TrueNAS at %s", target),
		"Verify: call query_network_interfaces (configured_aliases and applied_addresses) and get_network_config",
		fmt.Sprintf("Keep: call checkin_network_changes with checkin_token within %d seconds", remaining),
		"Revert now: call rollback_network_changes (or do nothing and TrueNAS rolls back automatically at rollback_at)",
	}
}

// finishMigrationHandoff returns the migration reply when this server
// cannot reach TrueNAS after a migrating commit: the change is recorded as
// unverified (connection_lost), so checkin_network_changes without a token
// re-reads and compares it before checking it in. If the check-in window has
// already elapsed and TrueNAS could not be reached to confirm remaining
// time, it returns connection_lost with outcome_pending instead of claiming
// awaiting_checkin after rollback.
func (r *Registry) finishMigrationHandoff(change *networkChange, key []byte, sysID string, newStaticV4 []string, remaining *int, left int) (string, error) {
	if left < 0 {
		left = 0
	}
	if remaining == nil && left <= 0 {
		change.Outcome = "connection_lost"
		change.Verified = false
		r.setNetChange(change)
		reply := map[string]interface{}{
			"status":                  "connection_lost",
			"executed":                "unknown",
			"migrating_connection":    true,
			"connection_dropped":      true,
			"outcome_pending":         true,
			"verified":                false,
			"interface":               change.Interface,
			"committed_at":            change.CommittedAt.Format(time.RFC3339),
			"checkin_timeout_seconds": change.Timeout,
			"remaining_seconds":       0,
			"rollback_at":             change.RollbackAt.Format(time.RFC3339),
			"new_addresses":           newStaticV4,
			"message": fmt.Sprintf(
				"The connection to TrueNAS dropped during interface.commit for migrate_connection on %s, and the %d-second check-in window (rollback_at %s) has already elapsed on this server's clock. "+
					"TrueNAS may have already rolled back to the previous address, or the change may still be pending if TrueNAS armed its timer after commit started. "+
					"Call get_pending_network_changes (reconnecting to %s or the previous address) to see the current state.",
				change.Interface, change.Timeout, change.RollbackAt.Format(time.RFC3339), strings.Join(newStaticV4, ", ")),
		}
		return "", replyError("connection to TrueNAS lost during migrate_connection and check-in window elapsed; call get_pending_network_changes", reply)
	}
	tokExpires := checkinTokenExpiry(change, remaining != nil)
	tok, nonce, err := mintCheckinTokenUntil(key, sysID, change.Interface, change.Desired, change.Previous, change.CommittedAt, change.RollbackAt, tokExpires)
	if err != nil {
		return "", err
	}
	change.Outcome = "connection_lost"
	change.Verified = false
	change.CheckinToken = tok
	change.CheckinNonce = nonce
	change.CheckinExpiresAt = tokExpires
	r.setNetChange(change)
	reply := map[string]interface{}{
		"status":                  "awaiting_checkin",
		"executed":                true,
		"migrating_connection":    true,
		"connection_dropped":      true,
		"verified":                false,
		"interface":               change.Interface,
		"checkin_token":           tok,
		"committed_at":            change.CommittedAt.Format(time.RFC3339),
		"checkin_timeout_seconds": change.Timeout,
		"remaining_seconds":       left,
		"rollback_at":             change.RollbackAt.Format(time.RFC3339),
		"previous":                change.Previous,
		"desired":                 change.Desired,
		"new_addresses":           newStaticV4,
		"next_steps":              migrationNextSteps(newStaticV4, left),
		"message": fmt.Sprintf(
			"The connection to TrueNAS dropped during interface.commit as expected for migrate_connection on %s. "+
				"Reconnect to TrueNAS at %s, verify the interface configuration, and call checkin_network_changes with checkin_token before %s (%d seconds); "+
				"if nobody checks in before the timeout, TrueNAS rolls back automatically to the previous address.",
			change.Interface, strings.Join(newStaticV4, ", "), change.RollbackAt.Format(time.RFC3339), left),
	}
	if remaining == nil {
		reply["remaining_seconds_note"] = "interface.checkin_waiting could not be read after the connection dropped; remaining_seconds is estimated from the commit start on this server's clock"
	}
	return marshalJSON(reply)
}

func (r *Registry) executeUpdateNetworkInterface(ctx context.Context, client *truenas.Client, _ map[string]interface{}, plan *writePlan) (string, error) {
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	name, _ := plan.Result["interface"].(string)
	previous, _ := plan.Result["previous"].(ifaceSetting)
	desired, _ := plan.Result["desired"].(ifaceSetting)
	timeout, _ := plan.Result["timeout"].(int)
	commitOpts, _ := plan.Result["commit_opts"].(map[string]interface{})
	migratingConn, _ := plan.Result["migrating_connection"].(bool)
	newStaticV4, _ := plan.Result["new_static_ipv4"].([]string)
	linkAddr, _ := plan.Result["link_address"].(string)

	// One interface change at a time: the lock is held from the pending
	// check through the commit, so two approved calls cannot both pass it.
	if !r.netWriteMu.TryLock() {
		return "", fmt.Errorf("update_network_interface was NOT executed: another interface change from this server is in progress; nothing was changed. Call get_pending_network_changes and try again")
	}
	defer r.netWriteMu.Unlock()
	if pending, err := interfaceHasPendingChanges(ctx, client); err != nil {
		return "", fmt.Errorf("update_network_interface was NOT executed: could not check for pending interface changes: %w; nothing was changed", err)
	} else if pending {
		return "", fmt.Errorf("update_network_interface was NOT executed: interface changes are already pending; nothing was changed. See get_pending_network_changes")
	}

	sysID, err := readSystemIdentity(ctx, client, linkAddr)
	if err != nil {
		return "", fmt.Errorf("update_network_interface was NOT executed: could not read TrueNAS system identity: %w; nothing was changed", err)
	}

	gen0, _ := client.SessionGeneration(ctx)
	if _, err := callPlan(ctx, client, plan); err != nil {
		return "", fmt.Errorf("interface.update failed: %w; %s; nothing was applied", err, discardStaged(ctx, client))
	}

	commitStart := time.Now().UTC()
	committedAt := commitStart
	change := &networkChange{
		Interface:   name,
		Previous:    previous,
		Desired:     desired,
		CommittedAt: committedAt,
		Timeout:     timeout,
		RollbackAt:  committedAt.Add(time.Duration(timeout) * time.Second),
		Outcome:     "awaiting_checkin",
	}

	commitWait := commitCallTimeout(ctx, timeout, migratingConn)
	_, commitErr := client.CallWithTimeout(ctx, commitWait, "interface.commit", commitOpts)

	var apiErr *truenas.APICallError
	if commitErr != nil && errors.As(commitErr, &apiErr) {
		reply := map[string]interface{}{
			"status":    "commit_failed",
			"executed":  false,
			"interface": name,
			"error":     commitErr.Error(),
			"rollback":  discardStaged(ctx, client),
		}
		if iface, err := queryInterface(ctx, client, name); err == nil {
			reply["interface_now"] = interfaceView(iface, "")
		}
		msg := fmt.Sprintf("interface.commit failed on %s: %v; TrueNAS rolls back a commit that fails to apply", name, commitErr)
		return "", replyError(msg, reply)
	}

	key := checkinKey(client)
	secondsLeft := func() int {
		if d := time.Until(change.RollbackAt); d > 0 {
			return int(d / time.Second)
		}
		return 0
	}

	reconnected := false
	var remaining *int
	if commitErr != nil {
		// If interface.commit timed out locally, the WebSocket it used may
		// be half-open (for example, after the old IP disappeared). Drop
		// that connection only, so post-error probes dial a fresh one
		// instead of hanging on the dead socket until keepalive expiry.
		// Other errors, and a connection still receiving frames, leave the
		// connection (and calls in flight on it) alone.
		client.ResetAfterTimeout(commitErr)
		change.Outcome = "connection_lost"
		r.setNetChange(change)
		// The fast reconnect window always runs after the commit error,
		// even when a quiet link delivered the error after dropWaitCap.
		fastDeadline := probeDeadline(timeout)
		capAt := dropCapAt(commitStart, fastDeadline)
		deadline := dropWaitDeadline(ctx, capAt, fastDeadline)
		probeUntil := deadline
		if migratingConn {
			// A migrating commit is expected to drop the session for
			// good. Try the original address briefly anyway: if it still
			// answers, the change may not have applied, so verify it as
			// usual instead of handing off an unverified change.
			probeUntil = dropWaitDeadline(ctx, capAt, migrationProbeDeadline(commitStart, timeout))
		}
		var reached bool
		remaining, reached = probeCheckinWaiting(ctx, client, probeUntil)
		if !reached && migratingConn {
			return r.finishMigrationHandoff(change, key, sysID, newStaticV4, nil, secondsLeft())
		}
		slowProbed := false
		waitCapped := false
		var slowDeadline time.Time
		if !reached {
			// Keep probing slowly until the rollback window plus grace so a
			// drop that recovers on rollback reports rolled_back instead of
			// an open-ended connection_lost, but never past dropWaitCap or
			// the call's deadline: then get_pending_network_changes reports
			// the outcome.
			fullDeadline := rollbackProbeDeadline(change.RollbackAt)
			slowDeadline = dropWaitDeadline(ctx, capAt, fullDeadline)
			waitCapped = slowDeadline.Before(fullDeadline)
			if ctx.Err() == nil && time.Now().Before(slowDeadline) {
				slowProbed = true
				remaining, reached = probeCheckinWaitingSlow(ctx, client, slowDeadline, rollbackProbeInterval)
			}
		}
		if !reached {
			reply := map[string]interface{}{
				"status":       "connection_lost",
				"executed":     "unknown",
				"interface":    name,
				"error":        commitErr.Error(),
				"committed_at": change.CommittedAt.Format(time.RFC3339),
				"rollback_at":  change.RollbackAt.Format(time.RFC3339),
				"message": fmt.Sprintf("The connection to TrueNAS dropped during interface.commit and could not be re-established. If the commit ran, "+
					"TrueNAS rolls the change back automatically about %d seconds after it (by %s), because this server cannot check it in. "+
					"After that time, call get_pending_network_changes to confirm the outcome.", timeout, change.RollbackAt.Format(time.RFC3339)),
			}
			if waitCapped {
				waited := int(time.Since(commitStart).Round(time.Second) / time.Second)
				reply["outcome_pending"] = true
				reply["waited_seconds"] = waited
				reply["message"] = fmt.Sprintf("The connection to TrueNAS dropped during interface.commit and was not re-established within %d seconds. "+
					"This server stopped waiting so this reply arrives before client request timeouts; the outcome is not known yet. "+
					"If the commit ran, TrueNAS rolls the change back at rollback_at (%s) because this server cannot check it in. "+
					"Call get_pending_network_changes now: once TrueNAS is reachable it reports awaiting_checkin if the change can still be verified and checked in. "+
					"After rollback_at, reconnect if needed and call it again to see the final outcome.", waited, change.RollbackAt.Format(time.RFC3339))
				return "", replyError("connection to TrueNAS lost during interface.commit; outcome pending until rollback_at, see get_pending_network_changes", reply)
			}
			return "", replyError("connection to TrueNAS lost during interface.commit; TrueNAS rolls the change back automatically", reply)
		}
		reconnected = true
		if remaining == nil {
			// TrueNAS keeps running interface.commit after the connection
			// drops and arms the check-in timer only once the apply has
			// finished. Changes still pending with no timer can mean the
			// commit is still applying, so keep looking for the timer and
			// never roll back here.
			var pending bool
			var pendErr error
			if slowProbed {
				remaining, pending, pendErr = waitForCheckinTimer(ctx, client, slowDeadline, rollbackProbeInterval)
			} else {
				waitDeadline := deadline
				if migratingConn {
					waitDeadline = dropWaitDeadline(ctx, capAt, commitStart.Add(migrationTotalBudget(timeout)))
				}
				remaining, pending, pendErr = waitForCheckinTimer(ctx, client, waitDeadline, networkProbeInterval)
			}
			if remaining == nil && migratingConn && pendErr != nil && !errors.As(pendErr, &apiErr) {
				return r.finishMigrationHandoff(change, key, sysID, newStaticV4, nil, secondsLeft())
			}
			if remaining == nil {
				outcome := "unknown"
				msg := "The connection dropped during interface.commit. After reconnecting, interface changes are still pending but TrueNAS is not (yet) waiting for check-in, " +
					"so the commit may still be applying. Nothing was rolled back. Call get_pending_network_changes: if it shows awaiting_checkin, verify and check in or roll back; " +
					"a committed change rolls back on its own when its window ends."
				errSummary := "the outcome of interface.commit is " + outcome + " after the connection dropped; see get_pending_network_changes"
				if pendErr != nil {
					msg = "The connection dropped during interface.commit and the pending state could not be read after reconnecting (" + pendErr.Error() + "). Nothing was rolled back. Call get_pending_network_changes to see the state."
				} else if !pending {
					outcome = resolveOutcome(ctx, client, change)
					if outcome == "rolled_back" {
						msg = "The connection to TrueNAS dropped during interface.commit; after reconnecting, the change had been rolled back (automatically by the check-in timeout, or manually, for example in the web UI) and the previous configuration is in place. " +
							"You can retry the change (if removing a subnet's kernel-primary IPv4 address dropped a remaining secondary, retrying after rollback often succeeds, or remove the secondary first or use two commits)."
						errSummary = "the connection dropped during interface.commit and the change was rolled back; the previous configuration is in place"
					} else {
						msg = "The connection dropped during interface.commit. After reconnecting nothing is pending or waiting for check-in (outcome " + outcome + ")."
						errSummary = "the outcome of interface.commit is " + outcome + " after the connection dropped; see get_pending_network_changes"
					}
				}
				r.setNetOutcome(change.CommittedAt, outcome)
				executed := interface{}("unknown")
				if outcome == "rolled_back" {
					executed = false
				}
				reply := map[string]interface{}{
					"status":      outcome,
					"executed":    executed,
					"reconnected": true,
					"interface":   name,
					"error":       commitErr.Error(),
					"message":     msg,
				}
				if iface, err := queryInterface(ctx, client, name); err == nil {
					localIP, _ := websocketLocalIP(ctx, client)
					reply["interface_now"] = interfaceView(iface, localIP)
				}
				return "", replyError(errSummary, reply)
			}
		}
		change.Outcome = "awaiting_checkin"
	} else {
		var err error
		remaining, err = interfaceCheckinWaiting(ctx, client)
		if err != nil {
			remaining = nil
		}
	}
	if gen1, err := client.SessionGeneration(ctx); err == nil && gen1 != gen0 {
		reconnected = true
	}
	left := secondsLeft()
	if remaining != nil {
		left = *remaining
		change.RollbackAt = time.Now().UTC().Add(time.Duration(left) * time.Second)
	}

	localIP, _ := websocketLocalIP(ctx, client)
	iface, readErr := queryInterface(ctx, client, name)
	if readErr != nil {
		if migratingConn && !errors.As(readErr, &apiErr) {
			return r.finishMigrationHandoff(change, key, sysID, newStaticV4, remaining, left)
		}
		rolledBack, rollbackNote := rollbackPending(ctx, client)
		if rolledBack {
			change.Outcome = "rolled_back"
		} else {
			change.Outcome = "verification_failed"
		}
		r.setNetChange(change)
		reply := map[string]interface{}{
			"status":      "verification_failed",
			"executed":    false,
			"interface":   name,
			"requested":   desired,
			"previous":    previous,
			"error":       readErr.Error(),
			"rollback":    rollbackNote,
			"reconnected": reconnected,
			"message": fmt.Sprintf("Could not re-read %s after interface.commit to verify the change (%v). %s. Do not check in this change.",
				name, readErr, rollbackNote),
		}
		msg := fmt.Sprintf("could not verify %s after interface.commit: %v; %s", name, readErr, rollbackNote)
		return "", replyError(msg, reply)
	}
	actual := ifaceSettingOf(iface)
	if !actual.equal(desired) {
		diffs := settingDiffs(desired, actual)
		rolledBack, rollbackNote := rollbackPending(ctx, client)
		if rolledBack {
			change.Outcome = "rolled_back"
		} else {
			change.Outcome = "verification_failed"
		}
		r.setNetChange(change)
		nowIface := iface
		if refreshed, err := queryInterface(ctx, client, name); err == nil {
			nowIface = refreshed
		}
		reply := map[string]interface{}{
			"status":        "verification_failed",
			"executed":      false,
			"interface":     name,
			"requested":     desired,
			"configured":    actual,
			"previous":      previous,
			"differences":   diffs,
			"rollback":      rollbackNote,
			"reconnected":   reconnected,
			"interface_now": interfaceView(nowIface, localIP),
			"message": fmt.Sprintf("Post-commit verification failed on %s: configured state does not match requested change (%s). %s. Do not check in this change.",
				name, strings.Join(diffs, "; "), rollbackNote),
		}
		msg := fmt.Sprintf("interface %s did not match the requested configuration after interface.commit (%s); %s",
			name, strings.Join(diffs, "; "), rollbackNote)
		return "", replyError(msg, reply)
	}

	change.Verified = true
	tok, nonce, tokErr := mintCheckinToken(key, sysID, name, desired, previous, committedAt, change.RollbackAt)
	if tokErr == nil {
		change.CheckinToken = tok
		change.CheckinNonce = nonce
	}
	r.setNetChange(change)

	nextSteps := networkNextSteps(left)
	if migratingConn {
		nextSteps = migrationNextSteps(newStaticV4, left)
	}
	reply := map[string]interface{}{
		"status":                  "awaiting_checkin",
		"executed":                true,
		"interface":               name,
		"committed_at":            change.CommittedAt.Format(time.RFC3339),
		"checkin_timeout_seconds": timeout,
		"remaining_seconds":       left,
		"rollback_at":             change.RollbackAt.Format(time.RFC3339),
		"previous":                previous,
		"desired":                 desired,
		"reconnected":             reconnected,
		"next_steps":              nextSteps,
		"interface_now":           interfaceView(iface, localIP),
		"message": fmt.Sprintf("Applied to %s. TrueNAS rolls it back automatically in %d seconds unless checkin_network_changes is called.", name, left) +
			ifThen(reconnected, " The connection to TrueNAS dropped during the commit and was re-established."),
	}
	if tok != "" {
		reply["checkin_token"] = tok
	}
	if migratingConn {
		reply["migrating_connection"] = true
		reply["new_addresses"] = newStaticV4
	}
	if remaining == nil {
		reply["remaining_seconds_note"] = "interface.checkin_waiting could not be read; remaining_seconds is estimated from the commit start on this server's clock"
	}
	return marshalJSON(reply)
}

func ifThen(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}

func replyError(msg string, reply map[string]interface{}) error {
	body, err := marshalJSON(reply)
	if err != nil {
		return errors.New(msg)
	}
	return &mcp.ReplyError{Message: msg, Reply: body}
}

// probeDeadline is when the server stops trying to reach TrueNAS after
// the connection dropped during a commit: networkProbeBudget from now,
// and never later than the check-in window.
func probeDeadline(timeout int) time.Time {
	budget := networkProbeBudget
	if w := time.Duration(timeout) * time.Second; w < budget {
		budget = w
	}
	return time.Now().Add(budget)
}

// migrationTotalBudget is the maximum time from commitStart that a
// migrate_connection commit (wait + post-error probe) may spend before
// returning, leaving at least half the check-in window for the caller to
// reconnect on the new address and check in.
func migrationTotalBudget(timeout int) time.Duration {
	return time.Duration(timeout) * time.Second / 2
}

// migrationProbeWindow is how long the server probes the original address
// after a migrating commit fails or times out: migrationProbeBudget, capped
// to a third of migrationTotalBudget so short check-in windows still leave
// room for both commit and caller check-in.
func migrationProbeWindow(timeout int) time.Duration {
	budget := migrationProbeBudget
	if maxProbe := migrationTotalBudget(timeout) / 3; maxProbe < budget {
		budget = maxProbe
	}
	return budget
}

// commitCallTimeout returns how long executeUpdateNetworkInterface waits
// for interface.commit to reply before resetting the connection and probing.
// It never waits past half the check-in window (leaving room to probe and
// for the caller to check in), and for migrate_connection it also reserves
// space for migrationProbeWindow and caps at migrationCommitWaitCap.
func commitCallTimeout(ctx context.Context, timeout int, migrating bool) time.Duration {
	window := time.Duration(timeout) * time.Second
	wait := commitWaitCap
	if migrating {
		wait = migrationCommitWaitCap
		if maxCommit := migrationTotalBudget(timeout) - migrationProbeWindow(timeout); maxCommit < wait {
			wait = maxCommit
		}
	} else if half := window / 2; half < wait {
		wait = half
	}
	if dl, ok := ctx.Deadline(); ok {
		if h, ok := ctxHardStop(ctx); ok {
			if d := time.Until(h); d > 0 && d < wait {
				wait = d
			} else if d <= 0 {
				if half := time.Until(dl) / 2; half > 0 && half < wait {
					wait = half
				}
			}
		}
	}
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return wait
}

// migrationProbeDeadline returns when post-error probing stops for a
// migrating commit: migrationProbeWindow(timeout) from now, and never past
// commitStart + migrationTotalBudget(timeout) so the caller always keeps
// margin to reconnect and check in.
func migrationProbeDeadline(commitStart time.Time, timeout int) time.Time {
	d := time.Now().Add(migrationProbeWindow(timeout))
	if maxAt := commitStart.Add(migrationTotalBudget(timeout)); maxAt.Before(d) {
		d = maxAt
	}
	return d
}

// dropCapAt is when probing after a dropped commit stops at the latest:
// dropWaitCap after commitStart, but never before minProbeUntil (the fast
// reconnect window after the commit error), so an error that arrives late
// still gets a reconnect attempt.
func dropCapAt(commitStart, minProbeUntil time.Time) time.Time {
	capAt := commitStart.Add(dropWaitCap)
	if minProbeUntil.After(capAt) {
		capAt = minProbeUntil
	}
	return capAt
}

// dropWaitDeadline bounds d by capAt and by the call context's deadline
// less dropReplyMargin, so probing after a dropped commit always leaves
// time to deliver an informative reply.
func dropWaitDeadline(ctx context.Context, capAt, d time.Time) time.Time {
	if capAt.Before(d) {
		d = capAt
	}
	if h, ok := ctxHardStop(ctx); ok && h.Before(d) {
		d = h
	}
	return d
}

// ctxHardStop is dropReplyMargin before ctx's deadline, if it has one.
func ctxHardStop(ctx context.Context) (time.Time, bool) {
	dl, ok := ctx.Deadline()
	if !ok {
		return time.Time{}, false
	}
	return dl.Add(-dropReplyMargin), true
}

// probeContext limits one probe to networkProbeTimeout, to limit (when not
// zero) and to the call context's hard stop.
func probeContext(ctx context.Context, limit time.Time) (context.Context, context.CancelFunc) {
	d := time.Now().Add(networkProbeTimeout)
	if !limit.IsZero() && limit.Before(d) {
		d = limit
	}
	if h, ok := ctxHardStop(ctx); ok && h.Before(d) {
		d = h
	}
	return context.WithDeadline(ctx, d)
}

// probeCheckinWaiting tries to reach TrueNAS again after the connection
// dropped, until deadline. reached is false when every try failed.
func probeCheckinWaiting(ctx context.Context, client *truenas.Client, deadline time.Time) (remaining *int, reached bool) {
	for {
		pctx, cancel := probeContext(ctx, deadline)
		rem, err := interfaceCheckinWaiting(pctx, client)
		cancel()
		if err == nil {
			return rem, true
		}
		if ctx.Err() != nil || time.Now().Add(networkProbeInterval).After(deadline) {
			return nil, false
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-time.After(networkProbeInterval):
		}
	}
}

// probeCheckinWaitingSlow waits between attempts at interval and probes
// interface.checkin_waiting until TrueNAS answers, deadline passes, or ctx
// is done. It starts with a wait because it runs right after the fast probe
// budget was spent.
func probeCheckinWaitingSlow(ctx context.Context, client *truenas.Client, deadline time.Time, interval time.Duration) (remaining *int, reached bool) {
	for {
		wait := time.Until(deadline)
		if ctx.Err() != nil || wait <= 0 {
			return nil, false
		}
		if wait > interval {
			wait = interval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, false
		case <-timer.C:
		}
		pctx, cancel := probeContext(ctx, deadline)
		rem, err := interfaceCheckinWaiting(pctx, client)
		cancel()
		if err == nil {
			return rem, true
		}
	}
}

// waitForCheckinTimer polls after a reconnect while interface changes are
// pending but nothing waits for check-in yet, until the timer appears,
// nothing is pending any more, or deadline passes. remaining is nil when
// no timer appeared; pending and pendErr are from the last read.
func waitForCheckinTimer(ctx context.Context, client *truenas.Client, deadline time.Time, interval time.Duration) (remaining *int, pending bool, pendErr error) {
	for {
		// Every read gets a full probe timeout (bounded only by the call's
		// deadline) so a reconnect right at deadline still reads the state.
		pctx, cancel := probeContext(ctx, time.Time{})
		pending, pendErr = interfaceHasPendingChanges(pctx, client)
		if pendErr == nil && pending {
			if rem, err := interfaceCheckinWaiting(pctx, client); err == nil && rem != nil {
				cancel()
				return rem, true, nil
			}
		}
		cancel()
		if pendErr == nil && !pending {
			return nil, false, nil
		}
		wait := time.Until(deadline)
		if ctx.Err() != nil || wait <= 0 {
			return nil, pending, pendErr
		}
		if wait > interval {
			wait = interval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, pending, pendErr
		case <-timer.C:
		}
	}
}

// checkinGrace is how long after its expected rollback time a change this
// server committed still counts as the one waiting for check-in (the
// timer is armed when the apply finishes, after the commit was sent).
const checkinGrace = 30 * time.Second

// ownsWaitingChange reports whether the change waiting for check-in is the
// last one this server committed: it is still unresolved and its window
// has not ended.
func (r *Registry) ownsWaitingChange() bool {
	return changeAwaitingCheckin(r.netChangeCopy())
}

// verifyCheckinToken validates a cross-instance check-in token against the
// connected TrueNAS system, expiry window and pending interface configuration.
func (r *Registry) verifyCheckinToken(ctx context.Context, client *truenas.Client, tok string) (*networkChange, time.Time, string) {
	p, err := parseCheckinToken(checkinKey(client), tok)
	if errors.Is(err, errCheckinSignature) {
		return nil, time.Time{}, err.Error()
	}
	if err != nil {
		return nil, time.Time{}, fmt.Sprintf("invalid checkin_token: %v", err)
	}
	if r.isCheckinNonceUsed(p.Nonce) {
		return nil, time.Time{}, "checkin_token was already used or is for a change that is no longer awaiting check-in"
	}
	expiresAt := time.Unix(p.ExpiresAt, 0).UTC()
	if time.Now().UTC().After(expiresAt) {
		return nil, time.Time{}, "checkin_token has expired; if a change is still waiting for check-in, roll it back with rollback_network_changes or check it in where it was made"
	}
	iface, err := queryInterface(ctx, client, p.Interface)
	if err != nil {
		return nil, time.Time{}, fmt.Sprintf("checkin_token could not be verified: %v", err)
	}
	state, _ := iface["state"].(map[string]interface{})
	linkAddr, _ := state["link_address"].(string)
	actualSysID, err := readSystemIdentity(ctx, client, linkAddr)
	if err != nil {
		return nil, time.Time{}, fmt.Sprintf("checkin_token could not verify TrueNAS system identity: %v", err)
	}
	if actualSysID != p.SystemID {
		return nil, time.Time{}, "checkin_token was issued for a different TrueNAS system and cannot be used here"
	}
	actual := ifaceSettingOf(iface)
	if !actual.equal(p.Desired) {
		diffs := settingDiffs(p.Desired, actual)
		return nil, time.Time{}, fmt.Sprintf("the pending change on %s does not match checkin_token (%s); refusing to check in a different change. Use rollback_network_changes to revert it or let the window expire",
			p.Interface, strings.Join(diffs, "; "))
	}
	rollbackAt := expiresAt.Add(-checkinGrace)
	if p.RollbackAt > 0 {
		rollbackAt = time.Unix(p.RollbackAt, 0).UTC()
	}
	committedAt := time.Unix(p.CommittedAt, 0).UTC()
	timeout := int(rollbackAt.Sub(committedAt) / time.Second)
	if timeout < 0 {
		timeout = 0
	}
	change := &networkChange{
		Interface:    p.Interface,
		Previous:     p.Previous,
		Desired:      p.Desired,
		CommittedAt:  committedAt,
		Timeout:      timeout,
		RollbackAt:   rollbackAt,
		Outcome:      "awaiting_checkin",
		CheckinNonce: p.Nonce,
	}
	return change, expiresAt, ""
}

func (r *Registry) planCheckinNetworkChanges(ctx context.Context, client *truenas.Client, args map[string]interface{}) (*writePlan, error) {
	remaining, err := interfaceCheckinWaiting(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("could not read the check-in window: %w", err)
	}
	pending, _ := interfaceHasPendingChanges(ctx, client)
	tokStr, _ := args["checkin_token"].(string)
	tokStr = strings.TrimSpace(tokStr)

	current := map[string]interface{}{"remaining_seconds": remaining, "has_pending_changes": pending}
	if c := r.netChangeCopy(); c != nil {
		current["last_change"] = c.view()
	}
	plan := &writePlan{
		Tool:         "checkin_network_changes",
		Method:       interfaceCheckinMethod,
		CallParams:   []interface{}{},
		Description:  "Check in the committed interface change: TrueNAS keeps it and cancels the automatic rollback",
		Operation:    "checkin",
		CurrentState: current,
		TargetName:   "pending interface changes",
		Result:       map[string]interface{}{},
	}
	switch {
	case remaining == nil && pending:
		plan.Blocked = append(plan.Blocked, "interface changes are staged but not committed, so there is nothing to check in; checking in now would keep them saved without applying them. Use rollback_network_changes to discard them")
	case remaining == nil:
		plan.Blocked = append(plan.Blocked, "nothing is waiting for check-in: no committed change is pending (it may already have been checked in or rolled back; see get_pending_network_changes)")
	case tokStr != "":
		change, expiresAt, reason := r.verifyCheckinToken(ctx, client, tokStr)
		if reason != "" {
			plan.Blocked = append(plan.Blocked, reason)
		} else {
			current["matched_change"] = change.view()
			plan.Result["token_change"] = change
			plan.Result["token_expires_at"] = expiresAt
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("%d seconds left before TrueNAS rolls back; after check-in there is no automatic rollback", *remaining))
		}
	case !r.ownsWaitingChange():
		plan.Blocked = append(plan.Blocked, "the change waiting for check-in was not committed by this server (for example it was made in the web UI, committed by another server instance, or this server restarted since). "+
			"This server only checks in its own changes unless given the checkin_token returned by update_network_interface: pass checkin_token, check it in where it was made, or use rollback_network_changes to revert it now; otherwise TrueNAS rolls it back when the window ends")
	default:
		if own := r.netChangeCopy(); own != nil && !own.Verified {
			r.verifyOwnPendingChange(ctx, client, own, plan)
			if len(plan.Blocked) > 0 {
				return plan, nil
			}
		}
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%d seconds left before TrueNAS rolls back; after check-in there is no automatic rollback", *remaining))
	}
	return plan, nil
}

// verifyOwnPendingChange compares the live configured state with what an
// unverified change from this server requested (its commit dropped the
// connection before it could be read back). Reconnecting through the old
// address works exactly when the change did not apply, so a token-less
// check-in must not keep it unchecked. On a mismatch the plan is blocked
// and records the differences; the handler then rolls the change back.
func (r *Registry) verifyOwnPendingChange(ctx context.Context, client *truenas.Client, own *networkChange, plan *writePlan) {
	iface, err := queryInterface(ctx, client, own.Interface)
	if err != nil {
		plan.Blocked = append(plan.Blocked, fmt.Sprintf("the change this server committed on %s was never verified (the connection dropped during the commit) and %s cannot be read now (%v); refusing to check in an unverified change. "+
			"Call get_pending_network_changes and try again, or use rollback_network_changes; otherwise TrueNAS rolls it back when the window ends", own.Interface, own.Interface, err))
		return
	}
	actual := ifaceSettingOf(iface)
	if actual.equal(own.Desired) {
		plan.Result["verified_own_change"] = true
		if cs, ok := plan.CurrentState.(map[string]interface{}); ok {
			cs["verified"] = "the configured state of " + own.Interface + " matches the requested change"
		}
		return
	}
	diffs := settingDiffs(own.Desired, actual)
	plan.Blocked = append(plan.Blocked, fmt.Sprintf("the change waiting for check-in on %s does not match what this server requested (%s): the commit did not apply as requested. "+
		"Refusing to check it in; when not a dry run, the pending change is rolled back with interface.rollback", own.Interface, strings.Join(diffs, "; ")))
	plan.Result["own_mismatch"] = diffs
	plan.Result["own_configured"] = actual
	plan.Result["own_change"] = own
}

// refuseMismatchedOwnChange rolls back an unverified change from this
// server whose configured state does not match the request, and returns
// the refusal.
func (r *Registry) refuseMismatchedOwnChange(ctx context.Context, client *truenas.Client, plan *writePlan) error {
	diffs, _ := plan.Result["own_mismatch"].([]string)
	actual, _ := plan.Result["own_configured"].(ifaceSetting)
	own, _ := plan.Result["own_change"].(*networkChange)
	rolledBack, rollbackNote := rollbackPending(ctx, client)
	outcome := "verification_failed"
	if rolledBack {
		outcome = "rolled_back"
	}
	r.setNetOutcome(own.CommittedAt, outcome)
	if own.CheckinNonce != "" {
		r.markCheckinNonceUsed(own.CheckinNonce, own.nonceExpiry())
	}
	reply := map[string]interface{}{
		"status":      "verification_failed",
		"executed":    false,
		"checked_in":  false,
		"rolled_back": rolledBack,
		"interface":   own.Interface,
		"requested":   own.Desired,
		"configured":  actual,
		"previous":    own.Previous,
		"differences": diffs,
		"rollback":    rollbackNote,
		"message": fmt.Sprintf("Refused to check in: the change this server committed on %s was not verified after the connection dropped, and its configured state does not match the request (%s). %s.",
			own.Interface, strings.Join(diffs, "; "), rollbackNote),
	}
	if iface, err := queryInterface(ctx, client, own.Interface); err == nil {
		localIP, _ := websocketLocalIP(ctx, client)
		reply["interface_now"] = interfaceView(iface, localIP)
	}
	msg := fmt.Sprintf("refused to check in the change on %s: it does not match the request (%s); %s", own.Interface, strings.Join(diffs, "; "), rollbackNote)
	return replyError(msg, reply)
}

func (r *Registry) handleCheckinNetworkChangesWithDryRun(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := r.planCheckinNetworkChanges(ctx, client, args)
	if err != nil {
		return "", err
	}
	dryRun, _ := args["dry_run"].(bool)
	if _, mismatch := plan.Result["own_mismatch"]; mismatch && !dryRun {
		return "", r.refuseMismatchedOwnChange(ctx, client, plan)
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun {
		return plan.marshalDryRun()
	}
	if _, err := callPlan(ctx, client, plan); err != nil {
		var apiErr *truenas.APICallError
		if errors.As(err, &apiErr) {
			return "", fmt.Errorf("interface.checkin failed: %w", err)
		}
		return "", fmt.Errorf("could not confirm that the check-in reached TrueNAS (%w). Call get_pending_network_changes now: if remaining_seconds is still shown, call checkin_network_changes again before it runs out", err)
	}
	remaining, _ := interfaceCheckinWaiting(ctx, client)
	if remaining != nil {
		return "", fmt.Errorf("interface.checkin returned but TrueNAS still waits for check-in (%d seconds left); call checkin_network_changes again", *remaining)
	}
	reply := map[string]interface{}{
		"status":   "checked_in",
		"executed": true,
		"message":  "TrueNAS keeps the change and the automatic rollback is cancelled. This call reached TrueNAS after the change was applied, so this server's connection works.",
	}
	tokenChange, _ := plan.Result["token_change"].(*networkChange)
	tokenExpires, _ := plan.Result["token_expires_at"].(time.Time)
	if tokenChange != nil {
		r.markCheckinNonceUsed(tokenChange.CheckinNonce, tokenExpires)
		reply["checked_in_with_token"] = true
	}
	own := r.netChangeCopy()
	if own != nil && own.CheckinNonce != "" && (tokenChange == nil || own.CheckinNonce == tokenChange.CheckinNonce) {
		r.markCheckinNonceUsed(own.CheckinNonce, own.nonceExpiry())
	}
	c := own
	if tokenChange != nil && (own == nil || own.CheckinNonce != tokenChange.CheckinNonce) {
		c = tokenChange
	}
	if c != nil {
		outcome := resolveOutcome(ctx, client, c)
		if outcome == "rolled_back" {
			if own != nil && own.CommittedAt.Equal(c.CommittedAt) {
				r.setNetOutcome(own.CommittedAt, outcome)
			}
			reply["status"] = "rolled_back"
			reply["executed"] = false
			reply["message"] = "The automatic rollback ran before the check-in arrived; the interface has its previous configuration."
			return "", replyError("the change was rolled back before the check-in arrived", reply)
		}
		if outcome == "checked_in" {
			if own != nil && own.CommittedAt.Equal(c.CommittedAt) && (tokenChange == nil || own.CheckinNonce == tokenChange.CheckinNonce) {
				r.setNetOutcome(own.CommittedAt, outcome)
			} else if tokenChange != nil && c == tokenChange {
				stored := *tokenChange
				stored.Outcome = outcome
				stored.Verified = true
				stored.CheckinToken = ""
				r.setNetChange(&stored)
			}
		}
		c.Outcome = outcome
		reply["last_change"] = c.view()
		if iface, err := queryInterface(ctx, client, c.Interface); err == nil {
			localIP, _ := websocketLocalIP(ctx, client)
			reply["interface_now"] = interfaceView(iface, localIP)
		}
	}
	return marshalJSON(reply)
}

func (r *Registry) planRollbackNetworkChanges(ctx context.Context, client *truenas.Client, _ map[string]interface{}) (*writePlan, error) {
	pending, err := interfaceHasPendingChanges(ctx, client)
	if err != nil {
		return nil, fmt.Errorf("could not check for pending interface changes: %w", err)
	}
	remaining, _ := interfaceCheckinWaiting(ctx, client)
	current := map[string]interface{}{"has_pending_changes": pending, "remaining_seconds": remaining}
	if c := r.netChangeCopy(); c != nil {
		current["last_change"] = c.view()
	}
	plan := &writePlan{
		Tool:         "rollback_network_changes",
		Method:       interfaceRollbackMethod,
		CallParams:   []interface{}{},
		Description:  "Revert pending interface changes to the configuration saved before they were staged",
		Operation:    "rollback",
		CurrentState: current,
		TargetName:   "pending interface changes",
		Warnings: []string{
			"Reverts every pending interface change, including ones made outside this server (for example in the web UI), and the IPv4 gateway saved with them",
			"Changes made with update_network_config are not reverted",
		},
	}
	if !pending {
		plan.Blocked = append(plan.Blocked, "nothing to roll back: no interface changes are pending")
	}
	return plan, nil
}

func (r *Registry) handleRollbackNetworkChangesWithDryRun(ctx context.Context, client *truenas.Client, args map[string]interface{}) (string, error) {
	plan, err := r.planRollbackNetworkChanges(ctx, client, args)
	if err != nil {
		return "", err
	}
	if err := plan.blockedReply(); err != nil {
		return "", err
	}
	if dryRun, _ := args["dry_run"].(bool); dryRun {
		return plan.marshalDryRun()
	}
	if _, err := callPlan(ctx, client, plan); err != nil {
		var apiErr *truenas.APICallError
		if errors.As(err, &apiErr) {
			return "", fmt.Errorf("interface.rollback failed: %w", err)
		}
		return "", fmt.Errorf("the connection dropped during interface.rollback (%w); call get_pending_network_changes to see whether it completed. A committed change still rolls back on its own when its window ends", err)
	}
	pending, _ := interfaceHasPendingChanges(ctx, client)
	reply := map[string]interface{}{
		"status":              "rolled_back",
		"executed":            true,
		"has_pending_changes": pending,
		"message":             "Pending interface changes were reverted.",
	}
	if c := r.netChangeCopy(); c != nil {
		if c.Outcome == "awaiting_checkin" || c.Outcome == "connection_lost" || c.Outcome == "unknown" {
			c.Outcome = resolveOutcome(ctx, client, c)
			r.setNetOutcome(c.CommittedAt, c.Outcome)
			if c.CheckinNonce != "" {
				r.markCheckinNonceUsed(c.CheckinNonce, c.nonceExpiry())
			}
		}
		reply["last_change"] = c.view()
		if iface, err := queryInterface(ctx, client, c.Interface); err == nil {
			localIP, _ := websocketLocalIP(ctx, client)
			reply["interface_now"] = interfaceView(iface, localIP)
		}
	}
	return marshalJSON(reply)
}
