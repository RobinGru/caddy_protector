package gate

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

const (
	cookieVersion = 2
	// maxBudgetEntries bounds the per-cookie budget table. When it is full,
	// entries that expired or were inactive for budgetIdle are dropped and, if
	// that is not enough, the least recently active entry is evicted, so new
	// cookies are never rejected for lack of space.
	maxBudgetEntries = 100000
	budgetIdle       = 10 * time.Minute
	budgetSweepEvery = time.Second
	uaHashLen        = 12
)

type allowCookieClaims struct {
	Version   int    `json:"v"`
	ID        string `json:"id"`
	Host      string `json:"h"`
	UA        string `json:"ua"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// uaFingerprint binds a cookie to the User-Agent: base64url(SHA-256(UA))[:12].
func uaFingerprint(userAgent string) string {
	sum := sha256.Sum256([]byte(userAgent))
	return base64.RawURLEncoding.EncodeToString(sum[:])[:uaHashLen]
}

// cookieScope is what the allow cookie is bound to: the cookie domain when one
// is configured (the cookie is then valid on all its hosts), else the request
// host, plus the policy fingerprint.
func (g *Gate) cookieScope(r *http.Request) string {
	host := requestHost(r)
	if g.cookie.Domain != "" {
		host = strings.ToLower(strings.TrimPrefix(g.cookie.Domain, "."))
	}
	return host + "|" + g.policy
}

// writeCookie issues the allow cookie for the request's scope and User-Agent.
func (g *Gate) writeCookie(w http.ResponseWriter, r *http.Request, now time.Time) error {
	id := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, id); err != nil {
		return err
	}
	expires := now.Add(g.allowFor)
	value, err := signValue(allowCookieClaims{
		Version:   cookieVersion,
		ID:        hex.EncodeToString(id),
		Host:      g.cookieScope(r),
		UA:        uaFingerprint(r.UserAgent()),
		IssuedAt:  now.Unix(),
		ExpiresAt: expires.Unix(),
	}, g.cookieKey)
	if err != nil {
		return err
	}
	// Cookie security attributes are intentionally configurable by the Caddy administrator.
	// #nosec G124
	http.SetCookie(w, &http.Cookie{
		Name:     g.cookie.Name,
		Value:    value,
		Path:     g.cookie.Path,
		Domain:   g.cookie.Domain,
		HttpOnly: g.cookie.HTTPOnly,
		Secure:   g.cookie.Secure,
		SameSite: g.cookie.SameSite,
		Expires:  expires,
		MaxAge:   int(g.allowFor.Seconds()),
	})
	return nil
}

// CheckCookie reports whether r carries a valid allow cookie: signature,
// version, validity window, host and User-Agent binding and per-cookie budget. A
// rejected binding or budget is logged at Info and counts as "no cookie".
func (g *Gate) CheckCookie(r *http.Request, clientIP string) bool {
	cookie, err := r.Cookie(g.cookie.Name)
	if err != nil {
		return false
	}
	var claims allowCookieClaims
	if err := verifySignedValue(cookie.Value, g.cookieKey, &claims); err != nil {
		return false
	}
	now := g.now()
	if claims.Version != cookieVersion || claims.ID == "" || claims.ExpiresAt <= now.Unix() || claims.IssuedAt > now.Unix() {
		return false
	}
	if claims.Host != g.cookieScope(r) {
		g.logger.Info("Freigabe-Cookie wurde für einen anderen Host ausgestellt", zap.String("client_ip", truncateIP(clientIP)))
		return false
	}
	if subtle.ConstantTimeCompare([]byte(claims.UA), []byte(uaFingerprint(r.UserAgent()))) != 1 {
		g.logger.Info("Freigabe-Cookie passt nicht zum User-Agent", zap.String("client_ip", truncateIP(clientIP)))
		return false
	}
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return false
	}
	if reason := g.budget.allow(claims.ID, budgetAddr(addr), time.Unix(claims.ExpiresAt, 0), now); reason != "" {
		g.logger.Info("Freigabe-Cookie hat sein Budget überschritten",
			zap.String("client_ip", truncateIP(clientIP)), zap.String("reason", reason))
		return false
	}
	return true
}

// budgetAddr normalises the address counted as "distinct IP": IPv6 clients
// are counted per /64 because they commonly rotate addresses inside it.
func budgetAddr(addr netip.Addr) netip.Addr {
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	return addr
}

type budgetEntry struct {
	expires     time.Time
	lastSeen    time.Time
	windowStart time.Time
	requests    int
	ips         []netip.Addr
}

// cookieBudget limits how often and from how many IPs one cookie id is used.
type cookieBudget struct {
	maxRequests int // per minute
	maxIPs      int

	mu        sync.Mutex
	entries   *lru[string, *budgetEntry]
	nextSweep time.Time
}

func newCookieBudget(maxRequestsPerMinute, maxIPs int) *cookieBudget {
	return &cookieBudget{maxRequests: maxRequestsPerMinute, maxIPs: maxIPs, entries: newLRU[string, *budgetEntry]()}
}

// allow records one request. It returns "" when allowed, otherwise the reason
// ("requests" or "ips").
func (b *cookieBudget) allow(id string, addr netip.Addr, expires, now time.Time) string {
	b.mu.Lock()
	defer b.mu.Unlock()

	e, ok := b.entries.get(id)
	if !ok {
		b.makeRoom(now)
		e = &budgetEntry{expires: expires, windowStart: now}
		b.entries.add(id, e)
	}
	e.lastSeen = now

	if now.Sub(e.windowStart) >= time.Minute {
		e.windowStart, e.requests = now, 0
	}
	if e.requests >= b.maxRequests {
		return "requests"
	}
	known := false
	for _, a := range e.ips {
		if a == addr {
			known = true
			break
		}
	}
	if !known {
		if len(e.ips) >= b.maxIPs {
			return "ips"
		}
		e.ips = append(e.ips, addr)
	}
	e.requests++
	return ""
}

// makeRoom frees one slot when the table is full: first by dropping expired
// and inactive entries, then by evicting the least recently active one.
func (b *cookieBudget) makeRoom(now time.Time) {
	if b.entries.len() < maxBudgetEntries {
		return
	}
	b.sweep(now)
	if b.entries.len() < maxBudgetEntries {
		return
	}
	if k, _, found := b.entries.oldest(); found {
		b.entries.remove(k)
	}
}

// sweep evicts expired and long-inactive entries, at most once per
// budgetSweepEvery.
func (b *cookieBudget) sweep(now time.Time) {
	if now.Before(b.nextSweep) {
		return
	}
	b.nextSweep = now.Add(budgetSweepEvery)
	b.entries.each(func(id string, e *budgetEntry) {
		if !now.Before(e.expires) || now.Sub(e.lastSeen) > budgetIdle {
			b.entries.remove(id)
		}
	})
}
