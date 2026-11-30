package truenas

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestConnectRecoversFromDialPanic(t *testing.T) {
	orig := wsDial
	wsDial = func(context.Context, *websocket.Dialer, string) (*websocket.Conn, *http.Response, error) {
		panic("injected dial panic")
	}
	t.Cleanup(func() { wsDial = orig })

	for _, tc := range []struct {
		name  string
		proxy string
	}{
		{"direct", "none"},
		{"proxied", "http://proxyuser:proxysecret@proxy.invalid:3128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClientWithOptions("wss://truenas.invalid", testAPIKey, &tls.Config{}, Options{APIUser: testAPIUser, Proxy: tc.proxy})
			if err != nil {
				t.Fatalf("NewClientWithOptions: %v", err)
			}

			c.connMu.Lock()
			err = c.connect(context.Background())
			conn := c.conn
			c.connMu.Unlock()

			if err == nil {
				t.Fatal("connect succeeded despite a panicking dial")
			}
			if !strings.Contains(err.Error(), "websocket dial failed unexpectedly: injected dial panic") {
				t.Errorf("unexpected error: %v", err)
			}
			for _, secret := range []string{testAPIKey, "proxysecret", "proxyuser"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error contains %q: %v", secret, err)
				}
			}
			if conn != nil {
				t.Error("connection set after a failed dial")
			}
		})
	}
}

func TestConnectFailsFastOnUnreachableHost(t *testing.T) {
	clearProxyEnv(t)
	origTimeout := dialTimeout
	origDial := wsDial
	dialTimeout = 150 * time.Millisecond
	t.Cleanup(func() {
		dialTimeout = origTimeout
		wsDial = origDial
	})

	wsDial = func(ctx context.Context, d *websocket.Dialer, _ string) (*websocket.Conn, *http.Response, error) {
		if d.HandshakeTimeout != dialTimeout {
			t.Errorf("HandshakeTimeout = %v, want %v", d.HandshakeTimeout, dialTimeout)
		}
		if d.NetDialContext == nil {
			t.Error("NetDialContext is nil; want bounded net.Dialer")
		}
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}

	c, err := NewClientWithOptions("192.0.2.1", testAPIKey, &tls.Config{}, Options{APIUser: testAPIUser, Proxy: "none"})
	if err != nil {
		t.Fatalf("NewClientWithOptions: %v", err)
	}

	start := time.Now()
	err = c.Authenticate(context.Background())
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Authenticate succeeded against stalled dial")
	}
	if elapsed > 2*time.Second {
		t.Errorf("Authenticate took %v, want fast failure near %v", elapsed, dialTimeout)
	}
	var ce *ConnectError
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v (%T), want *ConnectError", err, err)
	}
	for _, want := range []string{"cannot reach host", "192.0.2.1:443", "timed out"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}

func TestConnectUnreachableHostWording(t *testing.T) {
	clearProxyEnv(t)
	origDial := wsDial
	t.Cleanup(func() { wsDial = origDial })

	cases := []struct {
		name    string
		dialErr error
	}{
		{
			name:    "dns lookup failure",
			dialErr: &net.DNSError{Err: "no such host", Name: "truenas.invalid", IsNotFound: true},
		},
		{
			name:    "network unreachable",
			dialErr: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wsDial = func(context.Context, *websocket.Dialer, string) (*websocket.Conn, *http.Response, error) {
				return nil, nil, tc.dialErr
			}
			c, err := NewClientWithOptions("192.0.2.10", testAPIKey, &tls.Config{}, Options{APIUser: testAPIUser, Proxy: "none"})
			if err != nil {
				t.Fatalf("NewClientWithOptions: %v", err)
			}
			err = c.Authenticate(context.Background())
			var ce *ConnectError
			if !errors.As(err, &ce) {
				t.Fatalf("err = %v (%T), want *ConnectError", err, err)
			}
			if !strings.Contains(err.Error(), "cannot reach host 192.0.2.10:443") {
				t.Errorf("error = %q, want 'cannot reach host 192.0.2.10:443'", err)
			}
		})
	}
}
