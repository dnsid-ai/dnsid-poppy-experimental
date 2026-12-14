// Command p3bindsvc runs the Phase 3C.4 narrow binding service for operational
// key D (SECURITY-CONTRACT §13) on a Unix socket. Linux only (SO_PEERCRED).
//
//	p3bindsvc -config /cfg/bindsvc.json
//	p3bindsvc request -socket PATH -aud A -client C -signer TP   (tool/test)
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	dnsid "github.com/dnsid-ai/dnsid-go"

	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/bindsvc"
	"github.com/dnsid-ai/dnsid-poppy-experimental/internal/p2b/binding"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "request" {
		os.Exit(request(os.Args[2:]))
	}
	cfgPath := flag.String("config", "", "strict JSON config")
	flag.Parse()
	cfg, err := bindsvc.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := checkDir(cfg.SocketDir, cfg.SocketGID); err != nil {
		log.Fatal(err)
	}
	permits, err := bindsvc.Permits(cfg.Clients)
	if err != nil {
		log.Fatal(err)
	}
	kp, err := dnsid.NewLocalKeyProvider(cfg.DKeyFile)
	if err != nil {
		log.Fatal("D key: ", err)
	}
	svc, err := binding.NewService(binding.ServiceConfig{DNSid: cfg.DNSid, Permits: permits, Audiences: cfg.Audiences,
		Lifetime: time.Duration(cfg.LifetimeSeconds) * time.Second}, kp)
	if err != nil {
		log.Fatal(err)
	}
	if svc.Alg() != "EdDSA" {
		log.Fatalf("D must be Ed25519 (EdDSA) in experimental v1; got %s", svc.Alg())
	}
	audit, err := os.OpenFile(cfg.AuditFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		log.Fatal(err)
	}
	sock := filepath.Join(cfg.SocketDir, "bind.sock")
	os.Remove(sock)
	syscall.Umask(0o177)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatal(err)
	}
	mode := os.FileMode(0o600)
	if cfg.SocketGID >= 0 {
		if err := os.Chown(sock, -1, cfg.SocketGID); err != nil {
			log.Fatal(err)
		}
		mode = 0o660
	}
	if err := os.Chmod(sock, mode); err != nil {
		log.Fatal(err)
	}
	srv := bindsvc.NewServer(cfg, svc, audit)
	log.Printf("p3bindsvc: %s mode %o; D kid %s alg %s; dnsid %s; %d permits; peers %v", sock, mode, svc.Kid(), svc.Alg(), cfg.DNSid, len(permits), cfg.AllowedPeerUIDs)
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			// A peer whose credentials cannot be read is refused and closed (B-03).
			srv.HandleConn(c, func() (int, int, error) { return peer(c) })
		}(c)
	}
}

// checkDir: the socket directory must be owned by this EUID, with no access
// for others; group access (r-x only) is permitted only for the configured GID.
func checkDir(d string, gid int) error {
	st, err := os.Stat(d)
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	perm := st.Mode().Perm()
	switch {
	case !st.IsDir() || int(sys.Uid) != os.Geteuid():
		return fmt.Errorf("socket dir %s must be a directory owned by euid %d", d, os.Geteuid())
	case perm&0o007 != 0:
		return fmt.Errorf("socket dir %s is accessible to others (%o)", d, perm)
	case perm&0o070 != 0 && (gid < 0 || int(sys.Gid) != gid || perm&0o020 != 0):
		return fmt.Errorf("socket dir %s group access (%o, gid %d) not permitted", d, perm, sys.Gid)
	}
	return nil
}

func peer(c net.Conn) (int, int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, 0, fmt.Errorf("not a unix conn")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err // U-1: the callback did not run; cred is nil
	}
	if cerr != nil {
		return 0, 0, cerr
	}
	if cred == nil {
		return 0, 0, fmt.Errorf("no peer credentials")
	}
	return int(cred.Uid), int(cred.Pid), nil
}

// request is a test tool: one IssueBinding (or a raw body with -raw).
func request(args []string) int {
	fs := flag.NewFlagSet("request", flag.ExitOnError)
	sock := fs.String("socket", "", "")
	aud := fs.String("aud", "", "")
	client := fs.String("client", "", "")
	signer := fs.String("signer", "", "")
	raw := fs.String("raw", "", "raw request body (adversarial tests)")
	pad := fs.Int("pad", 0, "send a body of this many bytes (oversize test)")
	fs.Parse(args)
	c, err := net.Dial("unix", *sock)
	if err != nil {
		fmt.Println(`{"dial_error":true}`)
		return 2
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	body := []byte(*raw)
	if *raw == "" {
		body, _ = json.Marshal(map[string]string{"op": "IssueBinding", "aud": *aud, "client_id": *client, "signer_thumbprint": *signer})
	}
	if *pad > 0 {
		body = make([]byte, *pad)
	}
	bindsvc.WriteRequest(c, body)
	resp, err := bindsvc.ReadResponse(c)
	if err != nil {
		fmt.Println(`{"closed_without_response":true}`)
		return 1
	}
	if resp.Binding != "" {
		fmt.Println(resp.Binding) // compact binding (public; carried in a request header)
		return 0
	}
	fmt.Println(`{"error":"` + resp.Error + `"}`)
	return 1
}
