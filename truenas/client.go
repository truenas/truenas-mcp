package truenas

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/gorilla/websocket"

	"github.com/truenas/truenas-mcp/internal/safego"
	"github.com/truenas/truenas-mcp/redact"
)

// debugLogging controls whether full request/response bodies are written to
// the log. Off by default: normal operation logs only metadata (method, id,
// result size). Enabled via the TRUENAS_MCP_DEBUG environment variable or the
// --debug flag (see SetDebugLogging). Even when enabled, credential-bearing
// values are redacted before logging.
var debugLogging atomic.Bool

func init() {
	switch strings.ToLower(os.Getenv("TRUENAS_MCP_DEBUG")) {
	case "", "0", "false", "no", "off":
	default:
		debugLogging.Store(true)
	}
}

// SetDebugLogging enables or disables verbose request/response body logging.
func SetDebugLogging(enabled bool) { debugLogging.Store(enabled) }

// DebugLogging reports whether verbose body logging is enabled.
func DebugLogging() bool { return debugLogging.Load() }

type Client struct {
	endpoint  string
	apiKey    string
	apiUser   string
	proxy     string
	tlsConfig *tls.Config

	// authMu serializes connecting and logging in, so concurrent callers
	// share a single auth.login_ex per connection.
	authMu sync.Mutex

	// connMu protects conn, authedConn and authGen.
	connMu sync.Mutex
	conn   *websocket.Conn
	// authedConn is the connection auth.login_ex last succeeded on. Requests
	// are only sent once authedConn == conn, so a reconnect is never mistaken
	// for an authenticated session.
	authedConn *websocket.Conn
	// authGen counts successful logins, so a stale ENOTAUTHENTICATED reply
	// only discards the login it was sent under.
	authGen uint64

	// Keepalive: a ping every pingInterval; the connection is dropped when
	// nothing (not even a pong) arrives within pongWait.
	pingInterval   time.Duration
	pongWait       time.Duration
	resetProbeWait time.Duration
	// recvFrames maps each live connection to its inbound frame counter and
	// wake-up signal (responses, notifications and pongs), so a timed-out
	// request can tell a silent socket from a healthy one.
	recvFrames sync.Map // *websocket.Conn -> *connActivity

	legacyWarning sync.Once

	// extraSecrets are further values (a setup password, OTP or new API
	// key) scrubbed from server-supplied text like apiKey.
	secretsMu    sync.Mutex
	extraSecrets []string

	// frameHook, if set, sees every decoded frame before it is routed.
	// Tests use it to inject a panic into the read loop.
	frameHook func(*rpcResponse)

	// writeMu protects concurrent WebSocket writes
	writeMu sync.Mutex

	// pending maps request ID -> in-flight request, for concurrent request
	// multiplexing. Each entry records the connection it was written to, so
	// a dying connection only fails its own requests.
	pendingMu sync.Mutex
	pending   map[string]*pendingCall
	// lateSensitive holds the request IDs of token-minting calls whose
	// caller stopped waiting, so a response that arrives later is still
	// masked in debug logs. Guarded by pendingMu; at most maxLateSensitive.
	lateSensitive []string

	requestID atomic.Uint64

	// versionMu protects the cached TrueNAS version, which is read from
	// system.info once per session and again after a reconnect.
	// versionFetchMu serializes a cache miss so concurrent callers share
	// one system.info call.
	versionMu      sync.Mutex
	versionFetchMu sync.Mutex
	versionLoaded  bool
	versionGen     uint64
	nasVersion     Version
	versionErr     error
}

type pendingCall struct {
	conn            *websocket.Conn
	ch              chan *responseResult
	sensitiveResult bool
}

type connActivity struct {
	frames atomic.Uint64
	signal chan struct{} // buffered(1); notified on any inbound frame or pong
}

func (a *connActivity) bump() {
	a.frames.Add(1)
	select {
	case a.signal <- struct{}{}:
	default:
	}
}

const defaultResetProbeWait = 1 * time.Second

// maxLateSensitive bounds Client.lateSensitive.
const maxLateSensitive = 64

func isSensitiveResultMethod(method string) bool {
	return method == "auth.generate_token" || method == "auth.generate_onetime_password"
}

const (
	callTimeout         = 120 * time.Second
	loginTimeout        = 30 * time.Second
	defaultPingInterval = 30 * time.Second
	defaultPongWait     = 75 * time.Second
)

// dialTimeout bounds TCP connect, TLS handshake, and WebSocket upgrade so an
// unreachable host fails fast instead of hanging on OS socket timeouts.
// Package var so tests can shorten it.
var dialTimeout = 10 * time.Second

// maxRequestBytes is the largest JSON-RPC message the TrueNAS API accepts
// on an authenticated connection (64 KiB). The middleware closes the
// connection with code 1009 (message too big) on anything larger, without
// running the request, so larger requests are refused before sending.
const maxRequestBytes = 64 * 1024

// maxResponseBytes is the largest TrueNAS response this client will read
// (10 MiB). A larger frame is not delivered; the connection is dropped
// and readError explains that the query should be narrowed.
const maxResponseBytes = 10 * 1024 * 1024

// errRequestTooLarge explains a request over maxRequestBytes.
func errRequestTooLarge(method string, size int) error {
	return fmt.Errorf("request too large for the TrueNAS API: the %s request is %.1f KiB, over the %d KiB limit for a single API message; "+
		"nothing was sent to TrueNAS and nothing was executed. Reduce the size of the input and try again",
		method, float64(size)/1024, maxRequestBytes/1024)
}

// readError words a read failure that drops the connection. A close with
// code 1009 means TrueNAS refused a message over its size limit; the raw
// "websocket: close 1009 (message too big)" text does not say what to do.
// websocket.ErrReadLimit means a response exceeded maxResponseBytes; the
// raw "websocket: read limit exceeded" text looks like a lost connection
// and does not say to narrow the query.
func readError(err error) error {
	if websocket.IsCloseError(err, websocket.CloseMessageTooBig) {
		return fmt.Errorf("TrueNAS closed the connection because a request was too large for its API (limit %d KiB per message); "+
			"the oversized request was not executed. Reduce the size of the input and try again; the connection is re-established on the next request (%w)",
			maxRequestBytes/1024, err)
	}
	if errors.Is(err, websocket.ErrReadLimit) {
		return fmt.Errorf("the TrueNAS response was larger than %d MiB; narrow the query with filters or a limit and try again. The connection is re-established on the next request (%w)",
			maxResponseBytes/(1024*1024), err)
	}
	return fmt.Errorf("failed to read response: %w", err)
}

type responseResult struct {
	resp *rpcResponse
	err  error
}

// apiPath is TrueNAS's JSON-RPC 2.0 endpoint. This server keeps
// /api/current (rather than pinning a versioned path such as
// /api/v25.10) and gates tools by the connected release. The
// oldest supported release is TrueNAS 25.10; the version is checked
// after login. /api/current replaces the legacy /websocket protocol,
// which is deprecated and planned for removal in TrueNAS 28.
const apiPath = "/api/current"

// legacyPath is the old DDP-style endpoint. URLs naming it are rewritten to
// apiPath so existing configurations keep working.
const legacyPath = "/websocket"

// ConnectError is returned when the connection to TrueNAS could not be
// established (name resolution, dial, proxy, TLS or WebSocket handshake), as
// opposed to a failed login on a connection that was established. Err is the
// underlying cause, including any hint on how to fix it. LoginAttempted is
// true if a login had already been sent on an earlier connection of the same
// attempt, which then dropped: the failed connection was a reconnect.
type ConnectError struct {
	Err            error
	LoginAttempted bool
}

func (e *ConnectError) Error() string { return "connection failed: " + e.Err.Error() }
func (e *ConnectError) Unwrap() error { return e.Err }

// errNotSent marks a request that never reached the socket. Only such
// requests are retried: once written, the server may already have acted on it.
var errNotSent = errors.New("request not sent")

// rpcRequest is a JSON-RPC 2.0 request. Params is always sent, as an array.
type rpcRequest struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      uint64        `json:"id"`
	Method  string        `json:"method"`
	Params  []interface{} `json:"params"`
}

// rpcResponse is a JSON-RPC 2.0 response, or a server notification (which
// carries a method and no id).
type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int           `json:"code"`
	Message string        `json:"message"`
	Data    *rpcErrorData `json:"data,omitempty"`
}

// rpcErrorData is the TrueNAS middleware's error detail.
type rpcErrorData struct {
	Error   int         `json:"error"`
	Errname string      `json:"errname"`
	Reason  string      `json:"reason"`
	Trace   interface{} `json:"trace,omitempty"`
	Extra   interface{} `json:"extra,omitempty"`
}

type APIError struct {
	Code    int         `json:"code"`
	Message string      `json:"message"`
	Trace   interface{} `json:"trace,omitempty"` // Can be string or object
	Extra   interface{} `json:"extra,omitempty"` // Validation details, e.g. [[field, reason, errno]]
}

// toAPIError maps a JSON-RPC error onto the APIError the client formats.
// TrueNAS puts the useful detail (errno, errname, reason) in data.
func (e *rpcError) toAPIError() *APIError {
	out := &APIError{Code: e.Code, Message: e.Message}
	if d := e.Data; d != nil {
		if d.Error != 0 {
			out.Code = d.Error
		}
		if d.Reason != "" {
			out.Message = d.Reason
		}
		if d.Errname != "" && !strings.Contains(out.Message, d.Errname) {
			out.Message = "[" + d.Errname + "] " + out.Message
		}
		out.Trace = d.Trace
		out.Extra = d.Extra
	}
	return out
}

// notAuthenticated reports whether the server refused a call because the
// session is not logged in; such a call was not executed.
func (e *rpcError) notAuthenticated() bool {
	return e.Data != nil && e.Data.Errname == "ENOTAUTHENTICATED"
}

// responseKey normalizes a JSON-RPC id (number or string) to a pending-map
// key. Notifications (no id) and responses with a null id yield "".
func responseKey(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var n uint64
	if json.Unmarshal(raw, &n) == nil {
		return strconv.FormatUint(n, 10)
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return ""
}

// Options configures a Client beyond the endpoint, key and TLS settings.
type Options struct {
	// APIUser is the user that owns the API key, sent to auth.login_ex.
	// Required.
	APIUser string
	// Proxy overrides TRUENAS_PROXY, HTTPS_PROXY and ALL_PROXY for the
	// TrueNAS connection (NO_PROXY still applies); "none" disables
	// proxying. Optional.
	Proxy string
}

func NewClientWithOptions(endpoint, apiKey string, tlsConfig *tls.Config, opts Options) (*Client, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("endpoint cannot be empty")
	}
	if apiKey == "" {
		return nil, fmt.Errorf("apiKey cannot be empty")
	}
	if opts.APIUser == "" {
		return nil, fmt.Errorf("API user cannot be empty: it must name the user that owns the API key")
	}
	return &Client{
		endpoint:  endpoint,
		apiKey:    apiKey,
		apiUser:   opts.APIUser,
		proxy:     strings.TrimSpace(opts.Proxy),
		tlsConfig: tlsConfig,
		pending:   make(map[string]*pendingCall),

		pingInterval: defaultPingInterval,
		pongWait:     defaultPongWait,
	}, nil
}

// tlsHint suggests a fix for a certificate verification failure, or returns
// "" if err is not one.
func tlsHint(err error, host string) string {
	var pinErr *PinMismatchError
	if errors.As(err, &pinErr) {
		return "the certificate changed since it was pinned (TRUENAS_TLS_PIN / --tls-pin); a pin stops matching whenever the certificate is replaced, reissued or renewed (even with the same key); if that was done on purpose, check the new fingerprint and update the pin, for example by running truenas-mcp setup again"
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		fix := "connect using a host name listed in the certificate, or install a TrueNAS certificate whose subject alternative names include " + host
		if net.ParseIP(host) != nil {
			fix = "connect using a host name listed in the certificate instead of the IP address, or install a TrueNAS certificate with IP " + host + " in its subject alternative names"
		}
		return "the TrueNAS certificate is not valid for " + host + ": " + fix + "; --tls-ca cannot fix a name mismatch, and --insecure (which disables verification at the cost of man-in-the-middle protection) is the last resort"
	}
	if strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "certificate") {
		return "TrueNAS uses a self-signed certificate by default: pass --tls-ca <cert.pem> to trust it, or --insecure to disable verification at the cost of man-in-the-middle protection"
	}
	return ""
}

// logURL is u as it may appear in logs and error text: scheme, host and path
// only. The query and fragment can carry tokens, and user info is a
// credential, so none of them is ever logged.
func logURL(u *url.URL) string {
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
}

// wsDial performs the WebSocket handshake. Tests may replace it.
var wsDial = func(ctx context.Context, d *websocket.Dialer, urlStr string) (*websocket.Conn, *http.Response, error) {
	return d.DialContext(ctx, urlStr, nil)
}

// safeDial calls wsDial and converts an unexpected panic into an error, so
// a failed dial never takes the process down.
func safeDial(ctx context.Context, d *websocket.Dialer, urlStr string) (conn *websocket.Conn, resp *http.Response, err error) {
	defer func() {
		if r := recover(); r != nil {
			conn, resp = nil, nil
			err = fmt.Errorf("websocket dial failed unexpectedly: %v", r)
		}
	}()
	return wsDial(ctx, d, urlStr)
}

func isDialTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// effectiveDialTimeoutText describes the limit that bounds a connection
// attempt: limit, or the caller's own deadline when that comes first, so a
// timeout error names the limit that actually applied.
func effectiveDialTimeoutText(ctx context.Context, limit time.Duration) string {
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < limit {
			if rem < 0 {
				rem = 0
			}
			return fmt.Sprintf("%s, the caller's deadline", rem.Round(time.Millisecond))
		}
	}
	return limit.String()
}

func isUnreachableDialError(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

// connect establishes the WebSocket connection and starts the read loop.
// Must be called with connMu held. ctx cancels the handshake.
func (c *Client) connect(ctx context.Context) error {
	if c.conn != nil {
		return nil
	}

	u, err := c.endpointURL()
	if err != nil {
		return err
	}

	timeoutText := effectiveDialTimeoutText(ctx, dialTimeout)
	dialCtx, cancelDial := context.WithTimeout(ctx, dialTimeout)
	defer cancelDial()

	netDialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	wsDialer := websocket.Dialer{
		NetDialContext:   netDialer.DialContext,
		HandshakeTimeout: dialTimeout,
		TLSClientConfig:  c.tlsConfig, // Always use TLS config (only wss:// allowed)
		ReadBufferSize:   65536,       // 64KB read buffer to handle large messages
		WriteBufferSize:  65536,       // 64KB write buffer to handle large messages
	}
	proxy, err := c.proxyFor(u)
	if err != nil {
		return err
	}
	via := ""
	if proxy != nil {
		// TLS still runs end to end inside the proxy tunnel.
		wsDialer.Proxy = http.ProxyURL(dialerProxy(proxy.url))
		via = " via proxy " + proxy.String()
	}

	log.Printf("Connecting to %s%s...", logURL(u), via)
	conn, resp, err := safeDial(dialCtx, &wsDialer, u.String())
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			if u.Path == apiPath {
				err = fmt.Errorf("%w (HTTP 404 for %s: TrueNAS 25.10 or later required)", err, logURL(u))
			} else {
				err = fmt.Errorf("%w (HTTP 404 for %s: check the path; the JSON-RPC endpoint is %s, and TrueNAS 25.10 or later is required)", err, logURL(u), apiPath)
			}
		} else if hint := tlsHint(err, u.Hostname()); hint != "" {
			err = fmt.Errorf("%w (%s)", err, hint)
		} else if proxy != nil && proxyDialFailed(err) {
			// Through a proxy, the only TCP dial is to the proxy itself.
			err = fmt.Errorf("connecting via proxy %s from %s: proxy unreachable: %w", proxy, proxy.source, err)
		} else if proxy != nil {
			if reason, ok := socksReplyFailure(err); ok {
				err = socksReplyError(proxy, u, reason)
			} else if isDialTimeout(err) || (dialCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil) {
				err = fmt.Errorf("cannot reach host %s%s (timed out after %s): %w", u.Host, via, timeoutText, err)
			}
		} else if isDialTimeout(err) || (dialCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil) {
			err = fmt.Errorf("cannot reach host %s (timed out after %s): %w", u.Host, timeoutText, err)
		} else if isUnreachableDialError(err) {
			err = fmt.Errorf("cannot reach host %s: %w", u.Host, err)
		}
		return &ConnectError{Err: err}
	}

	// Set read limit to handle large responses (e.g., large upgrade summaries)
	conn.SetReadLimit(maxResponseBytes)

	// JSON-RPC 2.0 has no connect handshake: the socket is ready once upgraded.
	c.conn = conn
	c.authedConn = nil

	// Keepalive: any inbound frame or pong extends the read deadline, so a
	// half-open connection is noticed instead of every call timing out.
	pongWait := c.pongWait
	act := &connActivity{signal: make(chan struct{}, 1)}
	c.recvFrames.Store(conn, act)
	conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		act.bump()
		return conn.SetReadDeadline(time.Now().Add(pongWait))
	})
	done := make(chan struct{})
	go c.keepalive(conn, done)

	// Start the read loop to multiplex concurrent responses
	go c.readLoop(conn, done)

	log.Printf("Successfully connected to %s%s", logURL(u), via)
	return nil
}

// keepalive pings conn until done is closed. WriteControl may be called
// concurrently with other writes.
func (c *Client) keepalive(conn *websocket.Conn, done <-chan struct{}) {
	defer func() {
		// A panic here must not take down the process. Pings stop; the
		// read deadline then expires and readLoop drops the connection, so
		// the next call reconnects.
		if r := recover(); r != nil {
			log.Printf("keepalive panicked: %s\n%s", safego.Describe(r), debug.Stack())
		}
	}()
	ticker := time.NewTicker(c.pingInterval)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			if err := conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(10*time.Second)); err != nil {
				return // readLoop notices the broken connection
			}
		}
	}
}

// readLoop reads all WebSocket responses and routes them to the waiting callers
// via the pending map. Runs as a goroutine for the lifetime of the connection.
func (c *Client) readLoop(conn *websocket.Conn, done chan struct{}) {
	defer close(done)
	defer func() {
		// A panic while handling a frame must not take down the process, nor
		// leave callers waiting on a connection nobody reads any more: drop
		// the connection and fail its requests like any read error. The
		// next call reconnects and logs in again.
		if r := recover(); r != nil {
			log.Printf("read loop panicked: %s\n%s", safego.Describe(r), debug.Stack())
			c.dropConn(conn, errors.New("failed to read response: internal error in the read loop"))
		}
	}()
	for {
		var resp rpcResponse
		err := conn.ReadJSON(&resp)
		if err == nil {
			conn.SetReadDeadline(time.Now().Add(c.pongWait))
			if act, ok := c.recvFrames.Load(conn); ok {
				act.(*connActivity).bump()
			}
		}
		if err != nil {
			c.dropConn(conn, readError(err))
			return
		}

		if c.frameHook != nil {
			c.frameHook(&resp)
		}

		key := responseKey(resp.ID)
		if key == "" && resp.Error != nil {
			// A null id means the server could not parse a frame. It keeps
			// serving the connection and answers every other request, so
			// only fail a request when it is the only one in flight here.
			err := fmt.Errorf("API error without a request id: %s (code %d)",
				c.scrubSecrets(resp.Error.toAPIError().Message), resp.Error.Code)
			log.Printf("Received %v", err)
			if call := c.takeOnlyPending(conn); call != nil {
				call.ch <- &responseResult{err: err}
			}
			continue
		}
		if key == "" {
			// Server notification (no id): nothing is waiting for it.
			if debugLogging.Load() {
				log.Printf("Ignoring server notification: method=%s", resp.Method)
			}
			continue
		}

		// Look up the waiting caller before debug logging so responses to
		// token-minting methods (whose bare string result is not under a
		// sensitive JSON key) are masked before they reach stderr.
		c.pendingMu.Lock()
		call, ok := c.pending[key]
		if ok {
			delete(c.pending, key)
		}
		sensitive := ok && call.sensitiveResult
		if i := slices.Index(c.lateSensitive, key); i >= 0 {
			c.lateSensitive = slices.Delete(c.lateSensitive, i, i+1)
			sensitive = true
		}
		c.pendingMu.Unlock()

		if debugLogging.Load() {
			// Full bodies only in debug mode, and even then with known
			// credential keys masked and any server echo of the API key
			// scrubbed - responses can carry secrets (e.g. job arguments,
			// app configs) that the server is not guaranteed to redact.
			logResp := resp
			if sensitive && len(logResp.Result) > 0 {
				logResp.Result = json.RawMessage(`"` + redact.Marker + `"`)
			}
			respJSON, _ := json.Marshal(logResp)
			log.Printf("Received response: %s", c.scrubSecrets(string(RedactJSONForLog(respJSON))))
		} else {
			log.Printf("Received response: id=%s result=%d bytes", key, len(resp.Result))
		}

		if ok {
			call.ch <- &responseResult{resp: &resp}
		} else {
			log.Printf("Warning: received response for unknown request ID %s (may have timed out)", key)
		}
	}
}

// abandonPending forgets the in-flight request key after its caller stopped
// waiting. For a token-minting call it remembers key, so a late response is
// still masked in debug logs.
func (c *Client) abandonPending(key string) {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	call, ok := c.pending[key]
	if !ok {
		return
	}
	delete(c.pending, key)
	if !call.sensitiveResult {
		return
	}
	if len(c.lateSensitive) >= maxLateSensitive {
		c.lateSensitive = slices.Delete(c.lateSensitive, 0, 1) // drop the oldest
	}
	c.lateSensitive = append(c.lateSensitive, key)
}

// dropConn forgets conn, closes it and fails the requests in flight on it
// with err.
func (c *Client) dropConn(conn *websocket.Conn, err error) {
	// Clear the connection BEFORE failing waiters, so their retry
	// reconnects instead of reusing this dead socket.
	c.connMu.Lock()
	if c.conn == conn {
		c.conn = nil
		c.authedConn = nil
	}
	c.connMu.Unlock()
	conn.Close()
	c.recvFrames.Delete(conn)
	c.failPending(conn, err)
}

// framesReceived returns how many frames have been received on conn, or 0
// once conn has been dropped.
func (c *Client) framesReceived(conn *websocket.Conn) uint64 {
	if act, ok := c.recvFrames.Load(conn); ok {
		return act.(*connActivity).frames.Load()
	}
	return 0
}

// failPending delivers err to every request in flight on conn (called when
// conn breaks). Requests on other connections are left alone.
func (c *Client) failPending(conn *websocket.Conn, err error) {
	c.pendingMu.Lock()
	var failed []*pendingCall
	for key, call := range c.pending {
		if call.conn == conn {
			failed = append(failed, call)
			delete(c.pending, key)
		}
	}
	c.pendingMu.Unlock()

	for _, call := range failed {
		call.ch <- &responseResult{err: err}
	}
}

// takeOnlyPending removes and returns the request in flight on conn if it is
// the only one, and returns nil otherwise.
func (c *Client) takeOnlyPending(conn *websocket.Conn) *pendingCall {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	var only *pendingCall
	var onlyKey string
	for key, call := range c.pending {
		if call.conn != conn {
			continue
		}
		if only != nil {
			return nil
		}
		only, onlyKey = call, key
	}
	if only != nil {
		delete(c.pending, onlyKey)
	}
	return only
}

// errUserinfo rejects credentials embedded in the URL. The error never
// echoes the input, which would leak them.
var errUserinfo = errors.New("TrueNAS URL must not contain user info (user:password@); pass the API key with --api-key and the user with --api-user")

// endpointURL returns the JSON-RPC 2.0 endpoint to dial. A bare host (name,
// IPv4, IPv6, optionally bracketed and with a port) becomes
// wss://<host>:<port or 443>/api/current. A wss:// URL is used as given,
// except that trailing slashes are dropped and an empty path or the legacy
// /websocket path is replaced with /api/current, so existing configurations
// keep working. Errors never quote input that could hold credentials.
func (c *Client) endpointURL() (*url.URL, error) {
	u, err := c.parseEndpoint()
	if err != nil {
		return nil, &EndpointError{Err: err}
	}
	return u, nil
}

// EndpointError is returned when the TrueNAS host or URL is unusable: a bad
// host name, port or scheme, user info in the URL, and so on. It is a
// configuration error, not a failure to connect. The message never quotes
// input that could hold credentials.
type EndpointError struct{ Err error }

func (e *EndpointError) Error() string { return "invalid TrueNAS host or URL: " + e.Err.Error() }
func (e *EndpointError) Unwrap() error { return e.Err }

// ValidateEndpoint checks the TrueNAS host or URL without connecting, so a
// bad value fails at startup with an *EndpointError.
func (c *Client) ValidateEndpoint() error {
	_, err := c.endpointURL()
	return err
}

// schemeRE matches what may be quoted back as a URL scheme: short and made
// of scheme characters only, so it cannot hold user info or other input.
var schemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]{0,15}$`)

// validScheme reports whether s looks like a URL scheme, so that it is safe
// to quote.
func validScheme(s string) bool { return schemeRE.MatchString(s) }

func (c *Client) parseEndpoint() (*url.URL, error) {
	e := strings.TrimSpace(c.endpoint)
	if i := strings.Index(e, "://"); i >= 0 {
		switch strings.ToLower(e[:i]) {
		case "wss":
		case "ws":
			// SECURITY: TrueNAS revokes API keys used over unencrypted connections
			return nil, fmt.Errorf("SECURITY ERROR: ws:// (unencrypted) connections are not allowed. TrueNAS will revoke API keys used over ws://. Use wss:// instead")
		case "http", "https":
			// Not mapped to wss://: the scheme is refused, with the fix spelled out.
			return nil, fmt.Errorf("the %s:// scheme is not accepted; use the host name alone (for example truenas.local) or a wss://host[:port] URL", strings.ToLower(e[:i]))
		default:
			if !validScheme(e[:i]) {
				// Not a scheme at all, and may hold user info; do not quote it.
				return nil, errors.New("not a host name or a wss://host[:port] URL")
			}
			return nil, fmt.Errorf("unsupported URL scheme %q: use the host name alone or a wss://host[:port] URL", e[:i])
		}
		u, err := url.Parse("wss" + e[i:])
		if err != nil {
			if strings.Contains(e, "@") {
				return nil, errUserinfo
			}
			// url.Parse errors quote parts of the input (a bad port, an
			// escape), so only a fixed reason is given.
			return nil, fmt.Errorf("malformed URL: %s", proxyParseReason(err))
		}
		if u.User != nil {
			return nil, errUserinfo
		}
		if u.Hostname() == "" {
			return nil, errors.New("the URL has no host")
		}
		if strings.IndexFunc(u.Hostname(), func(r rune) bool { return !bareHostRune(r) }) >= 0 {
			// url.Parse accepts ";", "," and similar in a host. They end up
			// in the dial error and the log, so refuse them without echoing.
			return nil, errors.New("the host is not a host name or IPv6 address (it has characters that cannot be part of one)")
		}
		if strings.HasSuffix(u.Host, ":") {
			return nil, errors.New("empty port after the host's colon")
		}
		if strings.Contains(u.Hostname(), ":") && !strings.HasPrefix(u.Host, "[") {
			// url.Parse accepts "host:443:443" and splits at the last colon.
			return nil, errors.New("the host is not a host name or bracketed IPv6 address")
		}
		if port := u.Port(); port != "" {
			n, err := parsePort(port)
			if err != nil {
				return nil, err
			}
			u.Host = net.JoinHostPort(u.Hostname(), strconv.Itoa(n)) // "0443" -> "443"
		}
		u.Path, u.RawPath = strings.TrimRight(u.Path, "/"), ""
		switch u.Path {
		case "":
			u.Path = apiPath
		case legacyPath:
			c.legacyWarning.Do(func() {
				log.Printf("Warning: %s is the legacy protocol (deprecated, planned for removal in TrueNAS 28); using %s instead", legacyPath, apiPath)
			})
			u.Path = apiPath
		}
		return u, nil
	}
	if strings.Contains(e, "@") {
		return nil, errUserinfo
	}
	// From here on e holds no userinfo. "/", "?", "#", ";" and "\" start a
	// path, query or parameters, so only what comes before the first of them
	// is quoted. Everything echoed below is cut by hostPrefix in the same way.
	if i := strings.IndexAny(e, `/?#;\`); i >= 0 {
		return nil, fmt.Errorf("%q: a bare host cannot include a path, query or fragment; pass a full wss://host[:port]%s URL instead", hostPrefix(e[:i]), apiPath)
	}
	host, port := e, "443"
	if h, p, err := net.SplitHostPort(e); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(e, "[") && strings.HasSuffix(e, "]") {
		host = e[1 : len(e)-1] // bracketed IPv6 without a port
	} // otherwise a name or an unbracketed IPv6 address, without a port
	if host == "" || strings.ContainsAny(host, "[]") {
		return nil, fmt.Errorf("%q: no host name", hostPrefix(e))
	}
	if i := strings.IndexFunc(host, func(r rune) bool { return !bareHostRune(r) }); i >= 0 {
		return nil, fmt.Errorf("%q: not a host name or IPv6 address (write IPv6 as [addr]:port)", hostPrefix(e))
	}
	if strings.Contains(host, ":") && !validIPv6(host) {
		// More than one colon and not an IPv6 address, e.g. "host:443:443".
		return nil, fmt.Errorf("%q: not a host name or IPv6 address (write IPv6 as [addr]:port)", hostPrefix(e))
	}
	n, err := parsePort(port)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", hostPrefix(e), err)
	}
	port = strconv.Itoa(n)
	return &url.URL{Scheme: "wss", Host: net.JoinHostPort(host, port), Path: apiPath}, nil
}

// bareHostRune reports whether r may appear in a bare host: letters, digits,
// and the punctuation of names, ports and IPv6 addresses ("[fe80::1%eth0]:443").
func bareHostRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".-_:[]%", r)
}

// hostPrefix returns the leading part of s that is made of host characters,
// the only part of a bare-host input that error messages may quote.
func hostPrefix(s string) string {
	if i := strings.IndexFunc(s, func(r rune) bool { return !bareHostRune(r) }); i >= 0 {
		return s[:i]
	}
	return s
}

// parsePort parses a TCP port written as plain decimal digits, 1-65535.
// strconv.Atoi alone would also accept "+443" and "-1".
func parsePort(s string) (int, error) {
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, badPort(s)
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, badPort(s)
	}
	return n, nil
}

// badPort describes a bad port. The text is quoted only when it is made of
// digits and signs ("+443", "99999"); anything else may be part of a query
// or other input, so it is not echoed.
func badPort(s string) error {
	if len(s) <= 8 && strings.Trim(s, "0123456789+-") == "" {
		return fmt.Errorf("bad port %q", s)
	}
	return errors.New("bad port: not a number")
}

// validIPv6 reports whether s is an IPv6 address, with an optional zone.
func validIPv6(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6()
}

// Authenticate connects if needed and logs in with auth.login_ex.
func (c *Client) Authenticate(ctx context.Context) error {
	_, _, err := c.session(ctx, true, true)
	return err
}

// APIUser returns the username this client logs in as with auth.login_ex
// (the owner of its API key). It is "" for a nil client.
func (c *Client) APIUser() string {
	if c == nil {
		return ""
	}
	return c.apiUser
}

// SessionGeneration connects and logs in if needed, then returns the login
// generation of the current session. It changes on every reconnect or new
// login, so callers can key per-session caches by it.
func (c *Client) SessionGeneration(ctx context.Context) (uint64, error) {
	_, gen, err := c.session(ctx, false, false)
	return gen, err
}

// authedSession returns the current connection and its login generation if
// it is logged in.
func (c *Client) authedSession() (*websocket.Conn, uint64) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.conn != nil && c.authedConn == c.conn {
		return c.conn, c.authGen
	}
	return nil, 0
}

// forgetSession marks conn as no longer logged in, unless it has logged in
// again since login generation gen.
func (c *Client) forgetSession(conn *websocket.Conn, gen uint64) {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	if c.authedConn == conn && c.authGen == gen {
		c.authedConn = nil
	}
}

// session returns a logged-in connection, connecting and logging in first
// if needed. authMu serializes this, so concurrent callers share one login.
// force logs in again even if the current connection is already logged in.
//
// A failure to connect is logged here unless quiet is set, for callers that
// report the returned error themselves (startup), so it is logged once.
func (c *Client) session(ctx context.Context, force, quiet bool) (*websocket.Conn, uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if !force {
		if conn, gen := c.authedSession(); conn != nil {
			return conn, gen, nil
		}
	}
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if !force {
		// Another caller may have logged in while we waited.
		if conn, gen := c.authedSession(); conn != nil {
			return conn, gen, nil
		}
	}

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}
		c.connMu.Lock()
		err := c.connect(ctx)
		conn := c.conn
		c.connMu.Unlock()
		if err != nil {
			var ce *ConnectError
			if errors.As(err, &ce) {
				if !quiet {
					log.Printf("Connection failed: %v", ce.Err)
				}
				if attempt > 0 {
					// Reconnecting after a connection dropped mid-login:
					// a login was attempted, just not on this connection.
					err = &ConnectError{Err: ce.Err, LoginAttempted: true}
				}
			}
			return nil, 0, err
		}

		err = c.login(ctx, conn)
		c.connMu.Lock()
		current := c.conn == conn
		gen := c.authGen
		if err == nil && current {
			c.authGen++
			gen = c.authGen
			c.authedConn = conn
		}
		c.connMu.Unlock()
		if err == nil && current {
			log.Println("TrueNAS middleware authentication successful")
			return conn, gen, nil
		}
		if err == nil {
			err = errors.New("authentication failed: connection lost during login")
		}
		// The connection dropped during login. Logging in again on a new
		// connection is safe: nothing else has been sent on it.
		if !current && attempt == 0 {
			log.Printf("Connection lost during login, reconnecting: %v", err)
			continue
		}
		return nil, 0, err
	}
}

// login sends auth.login_ex on conn.
func (c *Client) login(ctx context.Context, conn *websocket.Conn) error {
	log.Println("Authenticating with TrueNAS middleware...")

	// auth.login_ex replaces auth.login_with_api_key, which is deprecated and
	// planned for removal in TrueNAS 28. API_KEY_PLAIN sends the key over the
	// TLS socket.
	params := []interface{}{map[string]interface{}{
		"mechanism": "API_KEY_PLAIN",
		"username":  c.apiUser,
		"api_key":   c.apiKey,
	}}
	loginCtx, cancel := context.WithTimeout(ctx, loginTimeout)
	defer cancel()
	resp, err := c.roundTrip(loginCtx, conn, "auth.login_ex", params, loginTimeout)
	if err != nil {
		return fmt.Errorf("authentication failed: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("authentication failed: %w", c.formatAPIErrorWithContext(resp.Error.toAPIError(), "auth.login_ex", params))
	}

	var result struct {
		ResponseType string `json:"response_type"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return fmt.Errorf("failed to parse authentication response: %w", err)
	}
	if result.ResponseType != "SUCCESS" {
		if result.ResponseType == "AUTH_ERR" {
			return fmt.Errorf("authentication failed: response_type=%s (check that --api-user / TRUENAS_API_USER names the user that owns the API key)", result.ResponseType)
		}
		return fmt.Errorf("authentication failed: response_type=%s", result.ResponseType)
	}
	return nil
}

// Call invokes a middleware method, connecting and logging in first if
// needed. A request is retried once only when it is known not to have run:
// it never reached the socket, or the server refused it as not
// authenticated (then after logging in again). Safe for concurrent use.
func (c *Client) Call(ctx context.Context, method string, params ...interface{}) (json.RawMessage, error) {
	return c.CallWithTimeout(ctx, callTimeout, method, params...)
}

// CallWithTimeout is Call with a per-request response timeout instead of
// the default. ctx cancellation stops waiting for a response; a request
// already written is not withdrawn and may still complete on TrueNAS.
func (c *Client) CallWithTimeout(ctx context.Context, timeout time.Duration, method string, params ...interface{}) (json.RawMessage, error) {
	if params == nil {
		params = []interface{}{} // JSON-RPC: always send params as an array
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		retry := attempt == 0
		conn, gen, err := c.session(ctx, false, false)
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		resp, err := c.roundTrip(ctx, conn, method, params, timeout)
		if err != nil {
			if retry && errors.Is(err, errNotSent) && ctx.Err() == nil {
				log.Printf("Retrying %s on a new connection: %v", method, err)
				continue
			}
			return nil, err
		}
		if resp.Error != nil {
			if retry && resp.Error.notAuthenticated() {
				log.Printf("Session not authenticated; logging in again and retrying %s", method)
				c.forgetSession(conn, gen)
				continue
			}
			return nil, c.formatAPIErrorWithContext(resp.Error.toAPIError(), method, params)
		}
		return resp.Result, nil
	}
}

// redactValue returns a deep copy of v with secrets masked. Redaction rules
// live in the redact package, which is also applied to every tool result.
func redactValue(v interface{}) interface{} {
	return redact.Value(v)
}

// RedactJSONForLog returns raw with secrets (values under credential-bearing
// keys such as password, bindpw, secret, token or private_key, and PEM
// private keys) replaced by redact.Marker. Intended for sanitizing JSON
// messages before writing them to logs. Input that is not valid JSON is
// redacted as text.
func RedactJSONForLog(raw []byte) []byte {
	return redact.JSON(raw)
}

// scrubSecrets removes the client's API key from server-supplied text (error
// messages, traces, response bodies) in case the server echoes it back, and
// redacts other secrets embedded in the text (see redact.Text).
func (c *Client) scrubSecrets(s string) string {
	if c.apiKey != "" {
		s = strings.ReplaceAll(s, c.apiKey, redact.Marker)
	}
	c.secretsMu.Lock()
	for _, secret := range c.extraSecrets {
		s = strings.ReplaceAll(s, secret, redact.Marker)
	}
	c.secretsMu.Unlock()
	return redact.Text(s)
}

// redactParams returns a copy of params that is safe for logging. Auth methods
// carry credentials (e.g. auth.login_ex), so every
// parameter is masked; for all other methods, values under sensitive keys are
// masked. The original params are never modified.
func redactParams(method string, params []interface{}) []interface{} {
	if strings.HasPrefix(method, "auth.") {
		redacted := make([]interface{}, len(params))
		for i := range redacted {
			redacted[i] = redact.Marker
		}
		return redacted
	}
	redacted := make([]interface{}, len(params))
	for i, p := range params {
		redacted[i] = redactValue(p)
	}
	return redacted
}

// roundTrip sends one request on conn and waits up to timeout for its
// response via the pending map. It never retries. A failed write is wrapped
// in errNotSent; a request that cannot be encoded is never written.
func (c *Client) roundTrip(ctx context.Context, conn *websocket.Conn, method string, params []interface{}, timeout time.Duration) (*rpcResponse, error) {
	id := c.requestID.Add(1)
	key := strconv.FormatUint(id, 10)

	req := rpcRequest{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	}
	// Encode before touching the socket: a marshal error must not send an
	// empty frame or tear down a healthy connection.
	frame, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to encode request for %s: %w", method, err)
	}
	// TrueNAS would drop the connection rather than run an oversized request.
	if len(frame) > maxRequestBytes {
		return nil, errRequestTooLarge(method, len(frame))
	}

	// Register the response channel BEFORE writing, to avoid a race where
	// the response arrives before we add the channel to the pending map.
	ch := make(chan *responseResult, 1)
	framesAtSend := c.framesReceived(conn)
	c.pendingMu.Lock()
	c.pending[key] = &pendingCall{conn: conn, ch: ch, sensitiveResult: isSensitiveResultMethod(method)}
	c.pendingMu.Unlock()

	if debugLogging.Load() {
		logReq := req
		logReq.Params = redactParams(method, req.Params)
		reqJSON, _ := json.Marshal(logReq)
		log.Printf("Sending request: %s", string(reqJSON))
	} else {
		log.Printf("Sending request: id=%s method=%s", key, method)
	}

	// writeMu ensures only one goroutine writes to the WebSocket at a time
	c.writeMu.Lock()
	err = conn.WriteMessage(websocket.TextMessage, frame)
	c.writeMu.Unlock()

	if err != nil {
		// Remove our pending channel since we failed to send
		c.pendingMu.Lock()
		delete(c.pending, key)
		c.pendingMu.Unlock()

		// Clear the connection if it's still this one
		c.connMu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.authedConn = nil
		}
		c.connMu.Unlock()
		conn.Close()

		return nil, fmt.Errorf("failed to send request: %w: %w", errNotSent, err)
	}

	// Wait for the response router to deliver our response, or until
	// the per-request timeout or ctx (tool cancellation / deadline) fires.
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case result := <-ch:
		if result.err != nil {
			return nil, result.err
		}
		return result.resp, nil
	case <-ctx.Done():
		c.abandonPending(key)
		return nil, fmt.Errorf("request cancelled (method: %s): %w", method, ctx.Err())
	case <-timer.C:
		c.abandonPending(key)
		return nil, &RequestTimeoutError{Method: method, Timeout: timeout, conn: conn, framesAtSend: framesAtSend}
	}
}

// ErrRequestTimeout matches (via errors.Is) a request whose per-request
// response timeout expired on this client before TrueNAS replied.
var ErrRequestTimeout = errors.New("request timed out")

// RequestTimeoutError is returned when a request's per-request response
// timeout expires locally. The request may still run on TrueNAS. It records
// the connection the request was sent on, for ResetAfterTimeout.
type RequestTimeoutError struct {
	Method       string
	Timeout      time.Duration
	conn         *websocket.Conn
	framesAtSend uint64 // frames received on conn before the request was sent
}

func (e *RequestTimeoutError) Error() string {
	return fmt.Sprintf("request timed out after %s (method: %s)", e.Timeout, e.Method)
}

func (e *RequestTimeoutError) Is(target error) bool { return target == ErrRequestTimeout }

// ResetAfterTimeout drops the connection a timed-out request was sent on,
// so the next call dials a fresh session instead of waiting on a socket
// that may be half-open (for example, after interface.commit moved the
// interface IP). It does nothing unless err is a local RequestTimeoutError
// and the connection has received nothing since the request was sent: if
// no frame has arrived yet, it sends one WebSocket ping and waits briefly
// for a pong or frame before dropping, so a live quiet connection whose
// timeout was shorter than pingInterval is left alone along with other
// calls in flight on it. It never closes a newer connection dialed since
// that request was sent. It reports whether a connection was dropped.
func (c *Client) ResetAfterTimeout(err error) bool {
	var te *RequestTimeoutError
	if c == nil || !errors.As(err, &te) || te.conn == nil {
		return false
	}
	raw, ok := c.recvFrames.Load(te.conn)
	if !ok {
		return false
	}
	act := raw.(*connActivity)
	if act.frames.Load() != te.framesAtSend {
		return false
	}
	// Drain any earlier signal before probing so we only wake on traffic
	// that arrives after the ping is sent.
	select {
	case <-act.signal:
	default:
	}
	wait := c.resetProbeWait
	if wait <= 0 {
		wait = defaultResetProbeWait
	}
	if err := te.conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(wait)); err == nil {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		for act.frames.Load() == te.framesAtSend {
			select {
			case <-act.signal:
			case <-timer.C:
				goto drop
			}
		}
		return false
	}
drop:
	if act.frames.Load() != te.framesAtSend {
		return false
	}
	c.dropConn(te.conn, errors.New("connection reset after request timeout"))
	return true
}

func (c *Client) Close() error {
	c.connMu.Lock()
	defer c.connMu.Unlock()
	c.authedConn = nil
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

// APICallError is the error for a failed middleware call. Its text is the
// server's message, the request context (method and already masked params),
// and the server's details. The server trace is kept on the struct so a
// caller can inspect or log it, but Error() never includes it: a Python
// traceback has no value to the model. When debug logging is on,
// formatAPIErrorWithContext writes the trace to stderr. The parts are
// kept apart so a caller can post-process only the server-supplied text
// (Message, Details, Trace) without touching the request block, which was
// masked by key name already.
type APICallError struct {
	Message string // server message, scrubbed of the API key
	Code    int
	Method  string
	Params  string // masked request params as indented JSON; empty if none
	Details string // server "extra" as indented JSON, scrubbed; empty if none
	Trace   string // server trace, scrubbed; empty if none
}

// Error renders the client-facing message in a fixed layout. The server
// trace is omitted; see the type comment.
func (e *APICallError) Error() string {
	errMsg := fmt.Sprintf("API error: %s (code %d)", e.Message, e.Code)
	errMsg = fmt.Sprintf("%s\n\nRequest:\n  Method: %s", errMsg, e.Method)
	if e.Params != "" {
		errMsg = fmt.Sprintf("%s\n  Params: %s", errMsg, e.Params)
	}
	if e.Details != "" {
		errMsg = fmt.Sprintf("%s\n\nDetails: %s", errMsg, e.Details)
	}
	return errMsg
}

// MapServerText returns a copy with f applied to the server-supplied parts
// (Message, Details and Trace). The request block is left as it is.
func (e *APICallError) MapServerText(f func(string) string) *APICallError {
	out := *e
	out.Message = f(e.Message)
	out.Details = f(e.Details)
	out.Trace = f(e.Trace)
	return &out
}

// formatAPIErrorWithContext formats API error with request context for
// debugging. Our own params are redacted, and the server-supplied message and
// trace are scrubbed of the API key in case the server echoes it back.
func (c *Client) formatAPIErrorWithContext(apiErr *APIError, method string, params []interface{}) error {
	e := &APICallError{Message: c.scrubSecrets(apiErr.Message), Code: apiErr.Code, Method: method}

	if len(params) > 0 {
		if paramsJSON, err := json.MarshalIndent(redactParams(method, params), "  ", "  "); err == nil {
			e.Params = string(paramsJSON)
		}
	}

	if apiErr.Extra != nil {
		if extraJSON, err := json.MarshalIndent(redactValue(apiErr.Extra), "", "  "); err == nil {
			e.Details = c.scrubSecrets(string(extraJSON))
		}
	}

	if apiErr.Trace != nil {
		if traceStr, ok := apiErr.Trace.(string); ok && traceStr != "" {
			e.Trace = c.scrubSecrets(traceStr)
		} else {
			if traceJSON, err := json.MarshalIndent(redactValue(apiErr.Trace), "", "  "); err == nil {
				e.Trace = c.scrubSecrets(string(traceJSON))
			}
		}
	}

	if debugLogging.Load() && e.Trace != "" {
		log.Printf("TrueNAS API error trace for %s: %s", method, e.Trace)
	}

	return e
}
