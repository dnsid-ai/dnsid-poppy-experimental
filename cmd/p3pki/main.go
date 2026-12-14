// Command p3pki creates the separate Phase 3 test PKI: a root CA and leaf
// certificates. Private keys are written 0600. Usage:
//   p3pki -dir DIR -leaf shop.p3.test -leaf agent.p3.test -leaf badcert.p3.test=other.p3.test
// A "name=san" leaf is stored as name but certified for san (wrong-hostname tests).
package main

import (
	"flag"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/testpa"
)

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

func main() {
	dir := flag.String("dir", "", "output directory")
	var leaves multi
	flag.Var(&leaves, "leaf", "leaf name[=san]")
	flag.Parse()
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		log.Fatal(err)
	}
	ca, err := testpa.NewCA("Phase 3 test CA (not for production)")
	if err != nil {
		log.Fatal(err)
	}
	must(os.WriteFile(filepath.Join(*dir, "ca.pem"), ca.CertPEM, 0o644))
	for _, l := range leaves {
		name, san, _ := strings.Cut(l, "=")
		if san == "" {
			san = name
		}
		certPEM, keyPEM, err := ca.Leaf(san)
		if err != nil {
			log.Fatal(err)
		}
		must(os.WriteFile(filepath.Join(*dir, name+".crt"), certPEM, 0o644))
		must(os.WriteFile(filepath.Join(*dir, name+".key"), keyPEM, 0o600))
	}
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
