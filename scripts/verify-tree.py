#!/usr/bin/env python3
"""Verify that a directory's exact contents equal a pinned Git tree object.

Usage: python3 -I scripts/verify-tree.py <directory> <expected-tree-sha1>

The Git tree object ID is recomputed directly from the files on disk. No Git repository,
index or configuration is consulted, so index flags, local config, replace refs or ignore
rules can't hide anything. Each regular file is hashed as a blob, with the executable
bit giving mode 100755 or 100644. Each symlink is hashed by its target (mode 120000).
Directories become trees.

Because every entry contributes to the hash, any of the following changes the root tree
ID, and the directory is rejected:
- a modified or missing file;
- an unexpected extra file, tracked-looking or ignored;
- a changed executable bit;
- an added symlink.

These are refused outright: special files (devices, FIFOs, sockets), empty directories
(Git trees can't contain them), and a `.git` entry.

Exit 0 on an exact match and 1 on any mismatch or refusal. The detail goes to stderr;
file contents are never printed.

Integrity here means Git object identity (SHA-1). It is NOT cryptographic signature
verification.
"""
import hashlib, os, stat, sys


class Refused(Exception):
    pass


def blob_id(data: bytes) -> bytes:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).digest()


def tree_id(path: str, rel: str = "") -> bytes:
    entries = []
    with os.scandir(path) as it:
        names = [e.name for e in it]
    if not names:
        raise Refused(f"empty directory: {rel or '.'}")
    for name in names:
        full = os.path.join(path, name)
        r = f"{rel}/{name}" if rel else name
        if name == ".git":
            raise Refused(f".git entry present: {r}")
        st = os.lstat(full)
        m = st.st_mode
        if stat.S_ISLNK(m):
            entries.append((name, b"120000", blob_id(os.readlink(full).encode("utf-8", "surrogateescape")), False))
        elif stat.S_ISDIR(m):
            entries.append((name, b"40000", tree_id(full, r), True))
        elif stat.S_ISREG(m):
            with open(full, "rb") as f:
                data = f.read()
            mode = b"100755" if m & stat.S_IXUSR else b"100644"
            entries.append((name, mode, blob_id(data), False))
        else:
            raise Refused(f"special file: {r}")
    # Git orders tree entries by name, treating directory names as if they ended in "/".
    entries.sort(key=lambda e: e[0].encode("utf-8", "surrogateescape") + (b"/" if e[3] else b""))
    body = b"".join(mode + b" " + name.encode("utf-8", "surrogateescape") + b"\0" + h for name, mode, h, _ in entries)
    return hashlib.sha1(b"tree %d\0" % len(body) + body).digest()


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    d, want = sys.argv[1], sys.argv[2].lower()
    if len(want) != 40 or any(c not in "0123456789abcdef" for c in want):
        print("expected tree id must be 40 lowercase hex characters", file=sys.stderr)
        return 2
    if os.path.islink(d) or not os.path.isdir(d):
        print(f"REFUSED: {d} is not a real directory", file=sys.stderr)
        return 1
    try:
        got = tree_id(d).hex()
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if got != want:
        print(f"MISMATCH: computed tree {got} != pinned {want}", file=sys.stderr)
        return 1
    print(f"OK tree {got}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
