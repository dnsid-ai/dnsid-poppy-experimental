// Command p3receiver runs the Phase 3 native HTTPS receiver.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"
	"github.com/dnsid-ai/dnsid-go/config"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/ext"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/fetch"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/dnsidstage"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/receiver"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/startup"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/trace"
)

func main() {
	cfgPath := flag.String("config", "", "receiver config (strict JSON)")
	cert := flag.String("cert", "", "TLS certificate (PEM)")
	key := flag.String("key", "", "TLS key (PEM)")
	addr := flag.String("addr", ":443", "listen address")
	traceFile := flag.String("trace", "", "trace JSONL file")
	initDeadline := flag.Duration("dnsid-init-deadline", 60*time.Second, "overall bound on DNSid SDK initialisation (≤ 120s)")
	flag.Parse()
	if *initDeadline <= 0 || *initDeadline > 120*time.Second {
		log.Fatal("dnsid-init-deadline must be in (0, 120s]")
	}
	c, err := receiver.LoadFileConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	var ev ext.Evidence
	if c.ExtensionEnabled {
		// DNSid SDK from the DNSID_* environment. Verification only: no API key is
		// needed. Only the sandbox branch below refuses DNSID_API_KEY; the Local
		// environment does not check it.
		c.RegistryURL = os.Getenv("DNSID_REGISTRY_URL")
		// C4-IR-3: the T2 relay joins this container's network namespace, so
		// it starts after us. Environment parsing is permanent (no retry);
		// construction (which fetches the log policy) is retried within an
		// explicit overall deadline, each attempt bounded. No listener exists
		// until this succeeds; on a permanent error or timeout we exit.
		// Reduced-assurance guard (X29): a permanent configuration error, so it
		// is checked before any waiting; AssembleWith checks it again.
		if len(c.LocalReducedRoutes) > 0 {
			for _, z := range c.SponsorZones {
				if gerr := (dnsidstage.Policy{LocalReducedAssurance: true}).Guard(c.RegistryURL, "x."+z); gerr != nil {
					log.Printf("startup: permanent configuration error: %v", gerr)
					os.Exit(2)
				}
			}
		}
		loaded, err := config.LoadEnvironment(nil)
		if err != nil {
			log.Printf("startup: permanent configuration error: %s", startup.Sanitize(err))
			os.Exit(2)
		}
		if c.DNSidEnvironment == "sandbox" {
			// Phase 3F.1b: hosted Sandbox. Public DNSid infrastructure only:
			// SDK-embedded DNSid-managed log trust, system TLS roots, no Local
			// registry, policy URL, CA bundle or private-host exceptions (the
			// SDK's safe fetcher then refuses private/loopback destinations).
			for _, k := range []string{"DNSID_REGISTRY_URL", "DNSID_LOG_POLICY_URL", "DNSID_LOG_POLICY_FILE", "DNSID_LOG_TRUST_PROFILE_FILE", "DNSID_CA_BUNDLE", "DNSID_PRIVATE_HOSTS", "DNSID_DOMAIN", "DNSID_API_KEY"} {
				if os.Getenv(k) != "" {
					log.Printf("startup: permanent configuration error: %s must not be set in the sandbox environment", k)
					os.Exit(2)
				}
			}
			c.RegistryURL = ""
			loaded.LogTrust.Managed = true
			log.Printf("dnsid environment: sandbox (managed log trust, system roots, DNS %q)", loaded.Dnsid.Transport.DNSServer)
		}
		overlay := config.Loaded{Dnsid: dnsid.Config{Verification: dnsid.VerificationConfig{StatusCheckInterval: 30 * time.Second, DNSSECMode: dnsid.DNSSECModeAuto}}}
		idm, err := startup.Wait(context.Background(), startup.Options{Deadline: *initDeadline, AttemptTimeout: 10 * time.Second, Backoff: time.Second, Logf: log.Printf},
			func(ctx context.Context) (*dnsid.IdentityManager, error) {
				return config.Construct(ctx, config.Merge(loaded, overlay), config.Dependencies{})
			})
		if err != nil {
			log.Printf("startup: %v; exiting without serving (fail closed)", err)
			if errors.Is(err, startup.ErrPermanent) {
				os.Exit(2)
			}
			os.Exit(3)
		}
		ev = &ext.SDKEvidence{IDM: idm, Mode: dnsid.DNSSECModeAuto}
		log.Printf("extension enabled: registry %s; local reduced-assurance routes %v", c.RegistryURL, c.LocalReducedRoutes)
	}
	tf, err := os.OpenFile(*traceFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	parts, err := receiver.AssembleWith(c, nil, fetch.Config{}, trace.NewSink(tf), ev)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr: *addr, Handler: parts.Server,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second,
		MaxHeaderBytes: 64 * 1024,
		TLSConfig:      &tls.Config{MinVersion: tls.VersionTLS12},
	}
	log.Printf("p3receiver listening on %s for %s (restart quarantine %s)", *addr, c.Origin, "91s")
	log.Fatal(srv.ListenAndServeTLS(*cert, *key))
}
