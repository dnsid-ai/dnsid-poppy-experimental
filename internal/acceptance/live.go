package acceptance

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Live is an Env against a running receiver over the network. Traces are
// not visible to it, so rows check status and error codes only; trace
// assertions are covered in-process and by inspecting the receiver's trace
// file after the run.
type Live struct {
	origin string
	client *http.Client
}

// NewLive returns a live Env trusting only caPEM.
func NewLive(origin string, caPEM []byte) (*Live, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no CA certificates")
	}
	return &Live{origin: origin, client: &http.Client{
		Timeout: 20 * time.Second,
		Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, MaxIdleConnsPerHost: 64},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (l *Live) Now() int64        { return time.Now().Unix() }
func (l *Live) Origin() string    { return l.origin }
func (l *Live) Audience() string  { return l.origin }
func (l *Live) LastTrace() []byte { return nil }

func (l *Live) Do(method, path, q string, h http.Header) Resp {
	u := l.origin + path
	if q != "" {
		u += "?" + q
	}
	req, err := http.NewRequest(method, u, nil)
	if err != nil {
		return Resp{Err: err}
	}
	if h != nil {
		req.Header = h.Clone()
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return Resp{Err: err}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var m map[string]any
	json.Unmarshal(b, &m)
	return Resp{Status: resp.StatusCode, Body: m, Header: resp.Header}
}

// Quarantine sends one otherwise-valid request and reports the response
// (used immediately after receiver start: expect 503 + Retry-After).
func Quarantine(e Env, f *Fixtures) Resp {
	x := newSess(e, f, "main", "A", "GET", ord)
	return e.Do("GET", ord, "", hdr(x.jwt()))
}
