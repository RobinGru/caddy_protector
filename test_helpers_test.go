package caddyprotector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap/zaptest"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate/gatetest"
)

type hijackableResponseWriter struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
	conn        *testConn
}

func newHijackableResponseWriter() *hijackableResponseWriter {
	return &hijackableResponseWriter{header: make(http.Header), conn: &testConn{}}
}

func (w *hijackableResponseWriter) Header() http.Header { return w.header }
func (w *hijackableResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(p)
}
func (w *hijackableResponseWriter) WriteHeader(statusCode int) {
	if w.wroteHeader {
		return
	}
	w.wroteHeader = true
	w.status = statusCode
}
func (w *hijackableResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	rw := bufio.NewReadWriter(bufio.NewReader(strings.NewReader("")), bufio.NewWriter(io.Discard))
	return w.conn, rw, nil
}

type testConn struct{ closed bool }

func (c *testConn) Read(_ []byte) (int, error) { return 0, io.EOF }
func (c *testConn) Write(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	return len(p), nil
}
func (c *testConn) Close() error                       { c.closed = true; return nil }
func (c *testConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *testConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *testConn) SetDeadline(_ time.Time) error      { return nil }
func (c *testConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *testConn) SetWriteDeadline(_ time.Time) error { return nil }
func tlsServerTransport(t *testing.T, server *httptest.Server) http.RoundTripper {
	t.Helper()
	transport, ok := server.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("TLS test server did not provide an HTTP transport")
	}
	clone := transport.Clone()
	serverAddress := strings.TrimPrefix(server.URL, "https://")
	clone.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, serverAddress)
	}
	return clone
}

// zeroHasher makes every nonce a valid solution, so flow tests need no solving.
type zeroHasher struct{}

func (zeroHasher) Hash(context.Context, [32]byte, uint64) (uint64, error) { return 0, nil }

const testSecret = "0123456789abcdef0123456789abcdef-test"

func newTestProtector(t *testing.T) *CaddyProtector {
	t.Helper()
	bb := &CaddyProtector{
		AllowFor:                   caddy.Duration(defaultAllowFor),
		EndpointPrefix:             defaultEndpointPrefix,
		Secret:                     testSecret,
		Difficulty:                 40,
		ChallengeRateLimit:         defaultChallengeRateLimit,
		CookieMaxRequestsPerMinute: defaultCookieMaxRequestsPerMinute,
		CookieMaxIPs:               defaultCookieMaxIPs,
		CookieName:                 defaultCookieName,
		CookiePath:                 "/",
		CookieSecure:               boolPtr(true),
		CookieHTTPOnly:             boolPtr(true),
		CookieSameSite:             "Lax",
		logger:                     zaptest.NewLogger(t),
	}
	if err := bb.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if err := bb.buildGate(zeroHasher{}); err != nil {
		t.Fatalf("buildGate() error = %v", err)
	}
	bb.allowlist.Store(&ipAllowlist{exactIPs: make(map[netip.Addr]struct{})})
	bb.blacklist.Store(&ipAllowlist{exactIPs: make(map[netip.Addr]struct{})})
	return bb
}

// grantCookie runs the built-in flow (challenge, solve, redeem) against bb and
// returns the allow cookies of the redeem response.
func grantCookie(t *testing.T, bb *CaddyProtector, clientIP, userAgent, returnPath string) []*http.Cookie {
	t.Helper()
	next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Fatal("endpoint request must not reach upstream")
		return nil
	})
	post := func(name string, body []byte) *httptest.ResponseRecorder {
		req := newChallengeRequest(http.MethodPost, "http://example.com"+bb.EndpointPrefix+name, clientIP, userAgent)
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		if err := bb.ServeHTTP(rr, req, next); err != nil {
			t.Fatalf("ServeHTTP() error = %v", err)
		}
		return rr
	}
	rr := post("challenge", []byte(`{}`))
	if rr.Code != http.StatusOK {
		t.Fatalf("challenge status = %d: %s", rr.Code, rr.Body)
	}
	var ch capcore.Challenge
	if err := json.Unmarshal(rr.Body.Bytes(), &ch); err != nil {
		t.Fatalf("challenge JSON: %v", err)
	}
	sols, err := gatetest.Solve(t.Context(), zeroHasher{}, ch)
	if err != nil {
		t.Fatalf("Solve() error = %v", err)
	}
	state, err := bb.gate.NewReturnState(returnPath)
	if err != nil {
		t.Fatal(err)
	}
	rr = post("redeem", gatetest.RedeemBody(ch.Token, sols, state))
	if rr.Code != http.StatusOK {
		t.Fatalf("redeem status = %d: %s", rr.Code, rr.Body)
	}
	return rr.Result().Cookies()
}

func newChallengeRequest(method, rawURL, clientIP, userAgent string) *http.Request {
	ctx := context.WithValue(context.Background(), caddy.ReplacerCtxKey, caddy.NewReplacer())
	ctx = context.WithValue(ctx, caddyhttp.VarsCtxKey, map[string]any{"client_ip": clientIP})
	req := httptest.NewRequestWithContext(ctx, method, rawURL, nil)
	req.Header.Set("User-Agent", userAgent)
	return req
}
