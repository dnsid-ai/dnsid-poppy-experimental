// Command p3static serves test Personal Agent metadata over HTTPS from an
// explicit route table: exact paths only, no directory listing, no implicit
// redirects. A route may be a deliberate redirect (negative tests).
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/sjson"
)

func main() {
	routesPath := flag.String("routes", "", "routes JSON: {\"/path\": \"file-or-redirect:URL\"}")
	cert := flag.String("cert", "", "TLS certificate")
	key := flag.String("key", "", "TLS key")
	addr := flag.String("addr", ":443", "listen address")
	flag.Parse()
	b, err := os.ReadFile(*routesPath)
	if err != nil {
		log.Fatal(err)
	}
	routes, err := sjson.Object(b)
	if err != nil {
		log.Fatal(err)
	}
	base := filepath.Dir(*routesPath)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := routes[r.URL.Path].(string)
		if !ok || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		if strings.HasPrefix(v, "redirect:") {
			http.Redirect(w, r, strings.TrimPrefix(v, "redirect:"), http.StatusFound)
			return
		}
		data, err := os.ReadFile(filepath.Join(base, filepath.Clean("/"+v)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(data)
	})
	srv := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
