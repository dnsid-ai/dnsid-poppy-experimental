# Upstream Poppy (Personal Agent Protocol)

This repository **does not vendor** upstream source. `scripts/fetch-upstream.sh` fetches two pinned revisions from the canonical public repository, verifies them, and places them in an ignored directory (`./.upstream/` by default, or `$POPPY_UPSTREAM_DIR`). Tests mount them **read-only** at `/up`.

| Role | Commit | Root tree | `kit/company/validate` tree |
|---|---|---|---|
| Specification baseline (Poppy 1.0, published 2026-11-14 and frozen; see below) and validator **control** | [`589743afa56ee02bea71d1509c29b0b4ca5b3e50`](https://github.com/personal-agent-protocol/personal-agent-protocol/commit/589743afa56ee02bea71d1509c29b0b4ca5b3e50) | `515a0fa0b86377d2221a082cdd5005a03a3c65a4` | `340f46ab492ce16112090556ac1f69097577c8d4` |
| Validator **primary** ("Fix four Company kit validator false failures") | [`d607f4e0a62a9ad601642a22680e8e450a5692d8`](https://github.com/personal-agent-protocol/personal-agent-protocol/commit/d607f4e0a62a9ad601642a22680e8e450a5692d8) | `3930871ed226d878afe422622f311ce2c4887d70` | `b4877fdd76b20990bac470e9ae5eebcff5357b0b` |

Canonical repository: `https://github.com/personal-agent-protocol/personal-agent-protocol` (Apache License 2.0).

**"Published 2026-11-14 and frozen":** at the pinned commit, upstream `content/versions/versions.json` records version 1.0 as published on 2026-11-14, together with the SHA-256 of each published page (the recorded `spec` hash equals the SHA-256 of `content/versions/1.0/spec.mdx` in the pinned tree), and upstream `content/AGENTS.md` states that a published version is frozen: the build fails if its files change.

## What verification means here

`scripts/fetch-upstream.sh` does the following for each revision:
1. Clones the canonical repository (bare, hooks disabled, replace objects ignored).
2. Checks that the pinned commit exists and that its root tree and validator subtree equal the IDs above.
3. **Materializes exactly that tree** into a plain directory with no `.git`, no index and no configuration, then deletes the clone.
4. `scripts/verify-tree.py` **recomputes the Git tree ID from the files on disk** and requires it to equal the pinned tree. Any of these changes the ID, and the directory is rejected:
   - a modified, missing or extra file, including an ignored or untracked one;
   - a changed executable bit;
   - a symlink.

   Special files, empty directories and `.git` entries are refused outright.

**Re-verification:**
- `scripts/test-adapter.sh` and `test/interop/run-r2.sh` call the fetch script, which re-verifies an existing tree before every use. An existing directory is never trusted, and it is never deleted automatically.
- The verified trees are read-only and are mounted read-only at `/up`.

**What is verified and what isn't:**
- **Verified:** Git object identity (SHA-1 commit and tree IDs), recorded from the checkouts that produced the historical results.
- **Not verified:** cryptographic signatures. This repository does **not** claim that either revision is signed or that any signature was checked.
- **Residual window:** a file could change between verification and mounting. Read-only permissions and read-only mounts limit that window.

## What is used from upstream

- `kit/company/validate/index.ts`: the Company validator, run unmodified (`check`, `keygen`).
- `kit/company/validate/jose.ts`: imported by `client/adapter.ts`, `client/adversary.ts` and `client/adapter.test.ts`.

## Relationship

This is an experimental reference integration. It is not affiliated with, reviewed by or endorsed by the upstream project. The names "Personal Agent Protocol" and "Poppy" are used only to describe what this work interoperates with. The related open upstream question is [issue #126](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/126).
