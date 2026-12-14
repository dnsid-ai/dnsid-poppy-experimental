//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Linux-only (SO_PEERCRED) tests for peer(). They run in the pinned linux
// golang image via scripts/rungo.sh; they do not run, and claim nothing, on
// macOS.

func TestPeerCredentialsLinux(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := net.Dial("unix", sock)
		if err == nil {
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	sc, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	// peer-4: a real Unix-socket peer yields this process's UID.
	uid, pid, err := peer(sc)
	if err != nil || uid != os.Getuid() || pid <= 0 {
		t.Fatalf("real peer: uid=%d pid=%d err=%v (want uid %d)", uid, pid, err, os.Getuid())
	}
	t.Logf("ROW peer-4 real unix peer [PASS] uid=%d pid=%d", uid, pid)

	// peer-6: raw.Control fails on a closed connection: an error, not a panic.
	sc.Close()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("peer() panicked on a closed connection: %v", r)
			}
		}()
		if _, _, err := peer(sc); err == nil {
			t.Fatal("peer() on a closed connection returned no error")
		} else {
			t.Logf("ROW peer-6 closed unix conn (raw.Control error) [PASS] error %q, no panic", err)
		}
	}()

	// peer-5: a non-Unix connection is an error.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if _, _, err := peer(a); err == nil {
		t.Fatal("non-unix conn: no error")
	}
	t.Logf("ROW peer-5 non-unix conn [PASS] error")
}

// socket-5: with socket_gid -1 (now also the default) the directory may not
// grant group access; with an explicit group it may grant that group r-x.
func TestCheckDirSocketGIDLinux(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0o750)
	if err := checkDir(d, -1); err == nil {
		t.Fatal("group-accessible directory accepted with socket_gid -1")
	}
	st, _ := os.Stat(d)
	gid := int(st.Sys().(*syscall.Stat_t).Gid)
	if err := checkDir(d, gid); err != nil {
		t.Fatalf("explicit socket_gid %d (the directory's group) refused: %v", gid, err)
	}
	t.Logf("ROW socket-5 checkDir [PASS] group r-x refused with -1; permitted for explicit gid %d", gid)
}
