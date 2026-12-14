// Package gate implements the HTTP side of the built-in challenge: the
// challenge/redeem endpoints, the widget asset server, the allow cookie with
// its per-cookie budget, and per-IP rate limiting. It depends on capcore only
// through the small Core interface.
package gate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/RobinGru/caddy_protector/v2/internal/capcore"
)

// Core is the challenge engine the gate drives (*capcore.Server).
type Core interface {
	Challenge(scope string, now time.Time) (capcore.Challenge, error)
	Redeem(ctx context.Context, scope string, req capcore.RedeemRequest, now time.Time) capcore.Result
}

// CookieConfig describes the allow cookie's attributes.
type CookieConfig struct {
	Name     string
	Path     string
	Domain   string
	Secure   bool
	HTTPOnly bool
	SameSite http.SameSite
}

// Config configures a Gate. Zero Now/Random/Logger select time.Now,
// crypto/rand and a no-op logger.
type Config struct {
	Core   Core
	Prefix string // starts and ends with "/"

	AllowFor time.Duration
	Cookie   CookieConfig

	// Policy fingerprints the security-relevant configuration of the handler.
	// Challenges and allow cookies are bound to it, so a handler with another
	// policy (but the same secret and host) does not accept them.
	Policy string

	// ReturnStateKey and CookieKey are 32-byte derived keys.
	ReturnStateKey []byte
	CookieKey      []byte

	ChallengeRateLimit         int // challenge+redeem attempts per IP per minute
	CookieMaxRequestsPerMinute int
	CookieMaxIPs               int

	// State optionally supplies the rate limiter and cookie budget, built by
	// NewState with the same limits, so they can outlive this Gate (e.g.
	// across config reloads). Nil creates private state.
	State *State

	// RedeemTimeout bounds one redeem; default 5s. It is checked before each
	// hashwx verification and while waiting for a free instance; a single
	// running verification is not interrupted.
	RedeemTimeout time.Duration

	Logger *zap.Logger
	Now    func() time.Time
	Random io.Reader
}

// Gate serves the challenge endpoints and validates allow cookies.
type Gate struct {
	core           Core
	prefix         string
	allowFor       time.Duration
	cookie         CookieConfig
	policy         string
	returnStateKey []byte
	cookieKey      []byte
	redeemTimeout  time.Duration
	lastOverflow   atomic.Int64 // unix nanoseconds of the last overflow warning
	logger         *zap.Logger
	nowFn          func() time.Time
	random         io.Reader

	limiter *rateLimiter
	budget  *cookieBudget
	assets  map[string]asset
}

// State holds the in-memory per-client state of a Gate: the challenge rate
// limiter and the per-cookie budget.
type State struct {
	limiter *rateLimiter
	budget  *cookieBudget
}

// NewState creates state for the given limits (see Config).
func NewState(challengeRateLimit, cookieMaxRequestsPerMinute, cookieMaxIPs int) *State {
	return &State{
		limiter: newRateLimiter(challengeRateLimit),
		budget:  newCookieBudget(cookieMaxRequestsPerMinute, cookieMaxIPs),
	}
}

// New validates cfg and returns a Gate.
func New(cfg Config) (*Gate, error) {
	if cfg.Core == nil {
		return nil, errors.New("gate: core is required")
	}
	if len(cfg.Prefix) < 2 || cfg.Prefix[0] != '/' || cfg.Prefix[len(cfg.Prefix)-1] != '/' {
		return nil, errors.New("gate: prefix must start and end with '/'")
	}
	if len(cfg.ReturnStateKey) != 32 || len(cfg.CookieKey) != 32 {
		return nil, errors.New("gate: keys must be 32 bytes")
	}
	if cfg.AllowFor <= 0 || cfg.ChallengeRateLimit < 1 || cfg.CookieMaxRequestsPerMinute < 1 || cfg.CookieMaxIPs < 1 {
		return nil, errors.New("gate: allow_for and limits must be positive")
	}
	g := &Gate{
		core:           cfg.Core,
		prefix:         cfg.Prefix,
		allowFor:       cfg.AllowFor,
		cookie:         cfg.Cookie,
		policy:         cfg.Policy,
		returnStateKey: cfg.ReturnStateKey,
		cookieKey:      cfg.CookieKey,
		redeemTimeout:  cfg.RedeemTimeout,
		logger:         cfg.Logger,
		nowFn:          cfg.Now,
		random:         cfg.Random,
	}
	state := cfg.State
	if state == nil {
		state = NewState(cfg.ChallengeRateLimit, cfg.CookieMaxRequestsPerMinute, cfg.CookieMaxIPs)
	}
	g.limiter, g.budget = state.limiter, state.budget
	if g.redeemTimeout <= 0 {
		g.redeemTimeout = 5 * time.Second
	}
	if g.logger == nil {
		g.logger = zap.NewNop()
	}
	if g.nowFn == nil {
		g.nowFn = time.Now
	}
	if g.random == nil {
		g.random = rand.Reader
	}
	assets, err := loadAssets()
	if err != nil {
		return nil, err
	}
	g.assets = assets
	return g, nil
}

// warnOverflow logs that the rate-limit table is full, at most once a minute.
func (g *Gate) warnOverflow(now time.Time) {
	last := g.lastOverflow.Load()
	if last != 0 && now.UnixNano()-last < int64(time.Minute) {
		return
	}
	if g.lastOverflow.CompareAndSwap(last, now.UnixNano()) {
		g.logger.Warn("Rate-Limit-Tabelle voll: älteste Einträge werden verdrängt")
	}
}

func (g *Gate) now() time.Time { return g.nowFn() }

// Handles reports whether urlPath belongs to the gate's endpoint prefix.
func (g *Gate) Handles(urlPath string) bool { return strings.HasPrefix(urlPath, g.prefix) }

// ServeEndpoint answers a request below the prefix: POST challenge, POST
// redeem, GET/HEAD assets. clientIP is the Caddy-resolved client address.
func (g *Gate) ServeEndpoint(w http.ResponseWriter, r *http.Request, clientIP string) {
	g.ServeEndpointAt(w, r, clientIP, r.URL.Path)
}

// ServeEndpointAt is ServeEndpoint for a request whose endpoint path differs
// from r.URL.Path, e.g. because handle_path stripped a prefix: urlPath is the
// original path (it must satisfy Handles).
func (g *Gate) ServeEndpointAt(w http.ResponseWriter, r *http.Request, clientIP, urlPath string) {
	name := strings.TrimPrefix(urlPath, g.prefix)
	switch name {
	case "challenge":
		g.serveAPI(w, r, clientIP, g.handleChallenge)
	case "redeem":
		g.serveAPI(w, r, clientIP, g.handleRedeem)
	default:
		g.serveAsset(w, r, name)
	}
}

func (g *Gate) serveAPI(w http.ResponseWriter, r *http.Request, clientIP string, handle func(http.ResponseWriter, *http.Request, netip.Addr)) {
	setNoStore(w)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "HTTP-Methode nicht erlaubt", http.StatusMethodNotAllowed)
		return
	}
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		http.Error(w, "Ungültige Client-IP", http.StatusBadRequest)
		return
	}
	addr = addr.Unmap()
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		http.Error(w, "Medientyp wird nicht unterstützt", http.StatusUnsupportedMediaType)
		return
	}
	now := g.now()
	allowed, retryAfter, evicted := g.limiter.allow(addr, now)
	if evicted {
		g.warnOverflow(now)
	}
	if !allowed {
		g.logger.Info("Challenge-Endpunkt lokal begrenzt",
			zap.String("client_ip", truncateIP(clientIP)), zap.Duration("retry_after", retryAfter))
		w.Header().Set("Retry-After", fmt.Sprint(retryAfterSeconds(retryAfter)))
		writeJSON(w, http.StatusTooManyRequests, apiError{Reason: "rate_limited", Retry: true})
		return
	}
	handle(w, r, addr)
}

// requestHost is the lower-cased request host without port.
func requestHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
}

// challengeScope is the capcore scope of a request: host and policy.
func (g *Gate) challengeScope(r *http.Request) string {
	return requestHost(r) + "|" + g.policy
}

// truncateIP shortens an address for logs: IPv4 to /24, IPv6 to /48.
func truncateIP(raw string) string {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return "unbekannt"
	}
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked().String()
}

func setNoStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}
