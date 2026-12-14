// Command p3client is the Phase 3 live acceptance client.
//
//	p3client setup -dir D -agent-base URL -badcert-base URL
//	p3client quarantine -dir D -ca FILE -origin URL
//	p3client run -dir D -ca FILE -origin URL -out FILE
//
// setup generates disposable test keys (keys.json, 0600) and the documents to
// serve; run executes the shared native rows and writes JSON results (no keys,
// no tokens). Exit status: 0 all rows pass, 1 a row failed, 2 usage/setup error.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/acceptance"
)

type result struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	dir := fs.String("dir", "", "fixture directory")
	agentBase := fs.String("agent-base", "https://agent.p3.test", "")
	badBase := fs.String("badcert-base", "https://badcert.p3.test", "")
	ca := fs.String("ca", "", "test CA PEM")
	origin := fs.String("origin", "https://shop.p3.test", "")
	out := fs.String("out", "", "results JSON")
	extCfg := fs.String("extension", "any", "receiver extension configuration: enabled | disabled | any (rows written for the other configuration are reported NOT_APPLICABLE)")
	fs.Parse(os.Args[2:])
	if *dir == "" {
		usage()
	}
	switch os.Args[1] {
	case "setup":
		f := acceptance.NewFixtures(*agentBase, *badBase)
		if err := f.Save(*dir); err != nil {
			fail(err)
		}
		fmt.Println("fixtures written")
	case "quarantine", "run":
		f, err := acceptance.Load(*dir)
		if err != nil {
			fail(err)
		}
		caPEM, err := os.ReadFile(*ca)
		if err != nil {
			fail(err)
		}
		e, err := acceptance.NewLive(*origin, caPEM)
		if err != nil {
			fail(err)
		}
		if os.Args[1] == "quarantine" {
			r := acceptance.Quarantine(e, f)
			fmt.Printf("{\"time\":%q,\"status\":%d,\"error\":%q,\"retry_after\":%q}\n", time.Now().UTC().Format(time.RFC3339), r.Status, fmt.Sprint(r.Body["error"]), r.Header.Get("Retry-After"))
			if r.Status != 503 || r.Body["error"] != "temporarily_unavailable" || r.Header.Get("Retry-After") == "" {
				os.Exit(1)
			}
			return
		}
		var res []result
		failed := 0
		na := 0
		for _, row := range acceptance.Rows() {
			if !row.Applies(*extCfg) {
				na++
				res = append(res, result{row.ID, row.Title, "NOT_APPLICABLE", "expectation written for the other extension configuration; not run, not counted as a pass"})
				fmt.Printf("ROW live %s [NOT_APPLICABLE] %s\n", row.ID, row.Title)
				continue
			}
			ok, d := row.Run(e, f)
			s := "PASS"
			if !ok {
				s = "FAIL"
				failed++
			}
			res = append(res, result{row.ID, row.Title, s, d})
			fmt.Printf("ROW live %s [%s] %s: %s\n", row.ID, s, row.Title, d)
		}
		b, _ := json.MarshalIndent(map[string]any{"time": time.Now().UTC().Format(time.RFC3339), "origin": *origin, "rows": res, "total": len(res), "failed": failed, "not_applicable": na, "extension_config": *extCfg}, "", " ")
		if *out != "" {
			if err := os.WriteFile(*out, b, 0o644); err != nil {
				fail(err)
			}
		}
		fmt.Printf("live rows: %d total, %d failed, %d not applicable (extension=%s)\n", len(res), failed, na, *extCfg)
		if failed > 0 {
			os.Exit(1)
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: p3client setup|quarantine|run -dir D [-agent-base URL -badcert-base URL] [-ca FILE -origin URL -out FILE]")
	os.Exit(2)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "p3client:", err)
	os.Exit(2)
}
