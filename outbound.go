package caddyprotector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxOutboundRedirects = 3
	httpScheme           = "http"
	httpsScheme          = "https"
)

type outboundPolicy struct {
	kind            string
	origin          *url.URL
	capVerification bool
}

type redirectRejection struct {
	kind   string
	reason string
}

func (e *redirectRejection) Error() string {
	return e.kind + "-Weiterleitung abgelehnt: " + e.reason
}

func (bb *CaddyProtector) newOutboundHTTPClient(kind, rawURL string, capVerification bool, timeout time.Duration) (*http.Client, error) {
	origin, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%s_url konnte nicht gelesen werden", kind)
	}
	policy := outboundPolicy{kind: kind, origin: origin, capVerification: capVerification}
	if err := policy.validateInitialURL(); err != nil {
		return nil, err
	}

	transport := bb.testOutboundTransport
	if transport == nil {
		defaultTransport, ok := http.DefaultTransport.(*http.Transport)
		if !ok {
			return nil, fmt.Errorf("HTTP-Transport für %s ist nicht verfügbar", kind)
		}
		transport = defaultTransport.Clone()
		transport.(*http.Transport).DialContext = policy.dialContext
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxOutboundRedirects {
				return &redirectRejection{kind: kind, reason: fmt.Sprintf("Weiterleitungslimit von %d überschritten", maxOutboundRedirects)}
			}
			return policy.validateRedirectURL(req.URL)
		},
	}, nil
}

func (p outboundPolicy) validateInitialURL() error {
	return p.validateURL(p.origin, true)
}

func (p outboundPolicy) validateRedirectURL(target *url.URL) error {
	if p.capVerification {
		if p.origin.Scheme == httpsScheme && target.Scheme != httpsScheme {
			return &redirectRejection{kind: p.kind, reason: "Weiterleitung von HTTPS zu HTTP ist nicht erlaubt"}
		}
		if !sameOrigin(p.origin, target) {
			return &redirectRejection{kind: p.kind, reason: "Weiterleitung zu einer anderen Herkunft ist nicht erlaubt"}
		}
	}
	if err := p.validateURL(target, false); err != nil {
		return &redirectRejection{kind: p.kind, reason: err.Error()}
	}
	return nil
}

func (p outboundPolicy) validateURL(target *url.URL, initial bool) error {
	if target == nil || target.Scheme == "" || target.Host == "" {
		return fmt.Errorf("das Weiterleitungsziel ist keine absolute URL")
	}

	isOriginalLocalOrigin := p.origin.Scheme == httpScheme && isLoopbackHost(p.origin.Hostname()) && sameOrigin(p.origin, target)
	switch target.Scheme {
	case httpsScheme:
		if err := validateLiteralPublicAddress(target.Hostname()); err != nil {
			return err
		}
	case httpScheme:
		if !isOriginalLocalOrigin {
			return fmt.Errorf("das Weiterleitungsziel muss HTTPS verwenden")
		}
	default:
		return fmt.Errorf("das Weiterleitungsziel muss HTTP(S) verwenden")
	}

	if initial && target.Scheme == httpScheme && !isOriginalLocalOrigin {
		return fmt.Errorf("konfigurierte URL muss HTTPS verwenden, außer für lokale Entwicklung über eine Loopback-Adresse")
	}
	return nil
}

func (p outboundPolicy) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	allowLoopback := p.origin.Scheme == httpScheme && isLoopbackHost(p.origin.Hostname())
	for _, address := range addresses {
		if allowLoopback && address.IsLoopback() {
			continue
		}
		if !isPublicAddress(address) {
			return nil, fmt.Errorf("das Ziel für %s wird zu einer nicht öffentlichen Adresse aufgelöst", p.kind)
		}
	}
	if len(addresses) == 0 {
		return nil, fmt.Errorf("für das Ziel %s konnte keine Adresse aufgelöst werden", p.kind)
	}

	return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(addresses[0].String(), port))
}

func validateLiteralPublicAddress(host string) error {
	address, _ := netip.ParseAddr(host)
	if !address.IsValid() {
		return nil
	}
	if !isPublicAddress(address) {
		return fmt.Errorf("das Weiterleitungsziel verwendet eine nicht öffentliche Adresse")
	}
	return nil
}

func isPublicAddress(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.IsPrivate() && !address.IsLoopback() && !address.IsLinkLocalUnicast()
}

func sameOrigin(left, right *url.URL) bool {
	return left != nil && right != nil && strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func redactOutboundError(kind string, err error) error {
	var rejected *redirectRejection
	if errors.As(err, &rejected) {
		return fmt.Errorf("%s-Weiterleitung abgelehnt: %s", kind, rejected.reason)
	}
	return fmt.Errorf("ausgehende Anfrage für %s fehlgeschlagen", kind)
}
