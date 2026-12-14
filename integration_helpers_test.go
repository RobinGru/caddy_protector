//go:build integration

package caddyprotector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap/zaptest"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
	"github.com/RobinGru/caddy_protector/v2/internal/gate/gatetest"
	"github.com/RobinGru/caddy_protector/v2/internal/hashwx"
)

const integrationCaddyVersion = "v2.11.9"

type integrationConfig struct {
	ListenPort       int
	UpstreamURL      string
	AllowlistURL     string
	AllowlistRefresh bool
	AllowlistIP      string
}

func writeIntegrationConfig(t *testing.T, path string, config integrationConfig) {
	t.Helper()
	var options strings.Builder
	options.WriteString("    secret integration-secret-0123456789abcdef\n    difficulty 40\n    cookie_secure false\n    deny_path_prefix /blocked\n")
	if config.AllowlistURL != "" {
		fmt.Fprintf(&options, "    whitelist_url %s\n", config.AllowlistURL)
	}
	if config.AllowlistRefresh {
		options.WriteString("    whitelist_refresh 1\n")
	}
	if config.AllowlistIP != "" {
		fmt.Fprintf(&options, "    whitelist_ip %s\n", config.AllowlistIP)
	}
	content := fmt.Sprintf("{\n  auto_https off\n}\n\nhttp://127.0.0.1:%d {\n  caddy_protector {\n%s  }\n  reverse_proxy %s\n}\n", config.ListenPort, options.String(), config.UpstreamURL)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write Caddyfile %s: %v", path, err)
	}
}

func buildIntegrationCaddy(t *testing.T) string {
	t.Helper()
	if binary := os.Getenv("CADDY_INTEGRATION_BINARY"); binary != "" {
		return binary
	}
	xcaddy, err := exec.LookPath("xcaddy")
	if err != nil {
		t.Fatalf("integration environment requires xcaddy or CADDY_INTEGRATION_BINARY: %v", err)
	}
	output := filepath.Join(t.TempDir(), "caddy")
	if runtime.GOOS == "windows" {
		output += ".exe"
	}
	command := exec.Command(xcaddy, "build", integrationCaddyVersion, "--output", output, "--with", "github.com/RobinGru/caddy_protector/v2=.")
	command.Dir = repositoryRoot(t)
	if result, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build Caddy %s with local module: %v\n%s", integrationCaddyVersion, err, result)
	}
	return output
}

func repositoryRoot(t *testing.T) string {
	t.Helper()
	root, err := os.Getwd()
	if err != nil {
		t.Fatalf("get repository root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("test must run from repository root: %v", err)
	}
	return root
}

func assertRegisteredModule(t *testing.T, binary string) {
	t.Helper()
	output, err := exec.Command(binary, "list-modules").CombinedOutput()
	if err != nil {
		t.Fatalf("list Caddy modules: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "http.handlers.caddy_protector") {
		t.Fatal("custom Caddy binary does not register http.handlers.caddy_protector")
	}
}

type integrationCaddy struct {
	cmd    *exec.Cmd
	done   chan error
	output *lockedBuffer
	once   sync.Once
}

func startIntegrationCaddy(t *testing.T, binary, config string) *integrationCaddy {
	t.Helper()
	output := new(lockedBuffer)
	cmd := exec.Command(binary, "run", "--config", config, "--adapter", "caddyfile")
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatalf("start Caddy: %v", err)
	}
	caddy := &integrationCaddy{cmd: cmd, done: make(chan error, 1), output: output}
	go func() { caddy.done <- cmd.Wait() }()
	t.Cleanup(func() { caddy.stop(t) })
	return caddy
}

func (c *integrationCaddy) stop(t *testing.T) {
	t.Helper()
	c.once.Do(func() {
		if c.cmd.ProcessState == nil {
			_ = c.cmd.Process.Signal(os.Interrupt)
		}
		select {
		case err := <-c.done:
			if err != nil {
				t.Logf("Caddy exit error: %v\n%s", err, c.output.String())
			}
		case <-time.After(5 * time.Second):
			_ = c.cmd.Process.Kill()
			<-c.done
		}
	})
}

func reloadIntegrationConfig(t *testing.T, binary, config string) {
	t.Helper()
	output, err := exec.Command(binary, "reload", "--config", config, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		t.Fatalf("reload Caddy: %v\n%s", err, output)
	}
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func newIntegrationClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create cookie jar: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 5 * time.Second}
}

func getIntegrationResponse(t *testing.T, client *http.Client, rawURL string) *http.Response {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		response, err := client.Get(rawURL)
		if err == nil {
			return response
		}
		if time.Now().After(deadline) {
			t.Fatalf("request %s: %v", rawURL, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func readIntegrationBody(t *testing.T, response *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return string(body)
}

var challengeConfigPattern = regexp.MustCompile(`(?s)<script type="application/json" id="caddy-protector-config"[^>]*>(.*?)</script>`)

type challengePageConfig struct {
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
	WASMURL  string `json:"wasmURL"`
}

func parseChallengePage(t *testing.T, body string) challengePageConfig {
	t.Helper()
	matches := challengeConfigPattern.FindStringSubmatch(body)
	if len(matches) != 2 {
		t.Fatal("challenge response did not contain the widget configuration")
	}
	var config challengePageConfig
	if err := json.Unmarshal([]byte(matches[1]), &config); err != nil {
		t.Fatalf("decode challenge configuration: %v", err)
	}
	if config.State == "" || config.Endpoint == "" {
		t.Fatal("challenge configuration is incomplete")
	}
	return config
}

func postIntegrationJSON(t *testing.T, client *http.Client, rawURL string, payload []byte) *http.Response {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, rawURL, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("create request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("send request: %v", err)
	}
	return response
}

// solveAndRedeem performs the widget's protocol against the running Caddy:
// fetch a challenge, solve it with the hashwx reference implementation and
// redeem it. The cookie lands in client's jar when it succeeds.
func solveAndRedeem(t *testing.T, client *http.Client, baseURL string, config challengePageConfig) *http.Response {
	t.Helper()
	pool, err := hashwx.NewPool(t.Context(), 2)
	if err != nil {
		t.Fatalf("create hashwx pool: %v", err)
	}
	defer pool.Close(context.Background())

	response := postIntegrationJSON(t, client, baseURL+config.Endpoint+"challenge", []byte(`{}`))
	challengeBody := readIntegrationBody(t, response)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("challenge status = %d: %s", response.StatusCode, challengeBody)
	}
	var challenge capcore.Challenge
	if err := json.Unmarshal([]byte(challengeBody), &challenge); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}
	solutions, err := gatetest.Solve(t.Context(), pool, challenge)
	if err != nil {
		t.Fatalf("solve challenge: %v", err)
	}
	return postIntegrationJSON(t, client, baseURL+config.Endpoint+"redeem", gatetest.RedeemBody(challenge.Token, solutions, config.State))
}

// mintIntegrationCookie obtains a valid allow cookie for baseURL without the
// browser script: an in-process protector with the same secret (instrumentation
// off) runs the redeem, and its cookie goes into the client's jar.
func mintIntegrationCookie(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	bb := &CaddyProtector{
		AllowFor: caddy.Duration(defaultAllowFor), EndpointPrefix: defaultEndpointPrefix,
		Secret: "integration-secret-0123456789abcdef", Difficulty: 40,
		ChallengeRateLimit:         defaultChallengeRateLimit,
		CookieMaxRequestsPerMinute: defaultCookieMaxRequestsPerMinute, CookieMaxIPs: defaultCookieMaxIPs,
		CookieName: defaultCookieName, CookiePath: "/", CookieSecure: boolPtr(false),
		CookieHTTPOnly: boolPtr(true), CookieSameSite: "Lax",
		logger: zaptest.NewLogger(t),
	}
	if err := bb.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if err := bb.derive(); err != nil {
		t.Fatalf("derive: %v", err)
	}
	if err := bb.buildGate(zeroHasher{}, gateOptions{noInstrumentation: true}); err != nil {
		t.Fatalf("buildGate: %v", err)
	}
	t.Cleanup(func() { _ = bb.Cleanup() })
	target, err := url.Parse(baseURL)
	if err != nil {
		t.Fatal(err)
	}
	post := func(name string, body []byte) *httptest.ResponseRecorder {
		req := newChallengeRequest(http.MethodPost, baseURL+bb.EndpointPrefix+name, "127.0.0.1", "Go-http-client/1.1")
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		if err := bb.ServeHTTP(rr, req, nil); err != nil {
			t.Fatal(err)
		}
		return rr
	}
	var ch capcore.Challenge
	if err := json.Unmarshal(post("challenge", []byte(`{}`)).Body.Bytes(), &ch); err != nil {
		t.Fatal(err)
	}
	sols, err := gatetest.Solve(t.Context(), zeroHasher{}, ch)
	if err != nil {
		t.Fatal(err)
	}
	state, err := bb.gate.NewReturnState("/protected")
	if err != nil {
		t.Fatal(err)
	}
	rr := post("redeem", gatetest.RedeemBody(ch.Token, sols, state))
	if rr.Code != http.StatusOK || len(rr.Result().Cookies()) == 0 {
		t.Fatalf("in-process redeem = %d %s", rr.Code, rr.Body)
	}
	client.Jar.SetCookies(target, rr.Result().Cookies())
}
