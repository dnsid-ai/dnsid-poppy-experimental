// Package fetch performs the receiver's outbound HTTPS GETs (client metadata
// and JWKS) under SEC §2.1 (F2): one DNS resolution per fetch, every address
// validated, dial only validated addresses, original TLS server name, no
// redirects, no proxy, explicit deadlines and a bounded body.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Error classes recorded in traces.
const (
	ClassURL        = "fetch_url"
	ClassResolve    = "fetch_resolve"
	ClassAddress    = "fetch_address_disallowed"
	ClassTLS        = "fetch_tls"
	ClassRedirect   = "fetch_redirect"
	ClassStatus     = "fetch_status"
	ClassTooLarge   = "fetch_too_large"
	ClassTimeout    = "fetch_timeout"
	ClassConnection = "fetch_connection"
)

// Error carries a trace class; it never includes the response body.
type Error struct {
	Class  string
	Detail string
}

func (e *Error) Error() string { return e.Class + ": " + e.Detail }

func ferr(class, format string, a ...any) error {
	return &Error{Class: class, Detail: fmt.Sprintf(format, a...)}
}

// Resolver resolves a host to addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// DialFunc dials a TCP address ("ip:port"). Tests use it to observe dials.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Config configures a Fetcher.
type Config struct {
	RootCAs  *x509.CertPool
	Resolver Resolver
	Dial     DialFunc // default: net.Dialer
	// AllowPrivate maps an exact lowercase hostname to the only non-public
	// prefixes that host may resolve into (explicit test destinations).
	AllowPrivate map[string][]netip.Prefix
	MaxBody      int64
	DialTimeout, TLSTimeout, HeaderTimeout, Total time.Duration
}

// Fetcher is safe for concurrent use.
type Fetcher struct{ c Config }

// New returns a Fetcher with SEC §2.1 defaults for unset values.
func New(c Config) *Fetcher {
	if c.Resolver == nil {
		c.Resolver = net.DefaultResolver
	}
	if c.Dial == nil {
		d := &net.Dialer{}
		c.Dial = d.DialContext
	}
	if c.MaxBody == 0 {
		c.MaxBody = 64 * 1024
	}
	if c.DialTimeout == 0 {
		c.DialTimeout = 3 * time.Second
	}
	if c.TLSTimeout == 0 {
		c.TLSTimeout = 3 * time.Second
	}
	if c.HeaderTimeout == 0 {
		c.HeaderTimeout = 3 * time.Second
	}
	if c.Total == 0 {
		c.Total = 5 * time.Second
	}
	return &Fetcher{c: c}
}

// CheckURL applies the URL rules: https, host present, no userinfo or
// fragment, at most 2048 octets.
func CheckURL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, ferr(ClassURL, "length")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" || strings.Contains(raw, "#") {
		return nil, ferr(ClassURL, "not an acceptable https URL")
	}
	return u, nil
}

// disallowed reports whether an address is not a public unicast address.
func disallowed(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, p := range specialPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

var specialPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "255.255.255.255/32",
		"64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "fc00::/7", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func (f *Fetcher) permitted(host string, a netip.Addr) bool {
	a = a.Unmap()
	if !disallowed(a) {
		return true
	}
	for _, p := range f.c.AllowPrivate[strings.ToLower(host)] {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Get fetches rawURL and returns its body (status 200 only).
func (f *Fetcher) Get(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := CheckURL(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, f.c.Total)
	defer cancel()

	// One resolution; every address must be permitted.
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		rctx, rcancel := context.WithTimeout(ctx, f.c.DialTimeout)
		addrs, err = f.c.Resolver.LookupNetIP(rctx, "ip", host)
		rcancel()
		if err != nil || len(addrs) == 0 {
			return nil, ferr(ClassResolve, "no addresses")
		}
	}
	for _, a := range addrs {
		if !f.permitted(host, a) {
			return nil, ferr(ClassAddress, "%s resolved to a disallowed address", host)
		}
	}
	validated := make(map[string]bool, len(addrs))
	var targets []string
	for _, a := range addrs {
		t := net.JoinHostPort(a.Unmap().String(), port)
		if !validated[t] {
			validated[t] = true
			targets = append(targets, t)
		}
	}
	wantAddr := net.JoinHostPort(host, port)

	tr := &http.Transport{
		Proxy: nil, // never honour HTTP(S)_PROXY
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != wantAddr { // the transport may only reach the validated host:port
				return nil, ferr(ClassAddress, "unexpected dial target")
			}
			var last error
			for _, t := range targets {
				if !validated[t] {
					return nil, ferr(ClassAddress, "unvalidated target")
				}
				dctx, dcancel := context.WithTimeout(ctx, f.c.DialTimeout)
				c, err := f.c.Dial(dctx, "tcp", t)
				dcancel()
				if err == nil {
					return c, nil
				}
				last = err
			}
			return nil, ferr(ClassConnection, "%v", last)
		},
		TLSClientConfig:       &tls.Config{RootCAs: f.c.RootCAs, MinVersion: tls.VersionTLS12, ServerName: host},
		TLSHandshakeTimeout:   f.c.TLSTimeout,
		ResponseHeaderTimeout: f.c.HeaderTimeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		MaxResponseHeaderBytes: 16 * 1024,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ferr(ClassRedirect, "redirects are not followed")
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, ferr(ClassURL, "request")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var fe *Error
		if errors.As(err, &fe) {
			return nil, fe
		}
		var tlsErr *tls.CertificateVerificationError
		var hostErr x509.HostnameError
		var uaErr x509.UnknownAuthorityError
		switch {
		case errors.As(err, &tlsErr), errors.As(err, &hostErr), errors.As(err, &uaErr), strings.Contains(err.Error(), "tls:"):
			return nil, ferr(ClassTLS, "TLS verification failed")
		case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
			return nil, ferr(ClassTimeout, "deadline exceeded")
		}
		return nil, ferr(ClassConnection, "request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, ferr(ClassRedirect, "status %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, ferr(ClassStatus, "status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, f.c.MaxBody+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, ferr(ClassTimeout, "body deadline")
		}
		return nil, ferr(ClassConnection, "body read")
	}
	if int64(len(body)) > f.c.MaxBody {
		return nil, ferr(ClassTooLarge, "body exceeds %d bytes", f.c.MaxBody)
	}
	return body, nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
