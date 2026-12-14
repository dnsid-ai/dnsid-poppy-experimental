# Focused experimental-extension tests (synthetic, in-process)

```
scripts/rungo.sh download && scripts/fetch-upstream.sh     # once, online
scripts/test-experimental.sh                                # offline after that
```

**These tests are SYNTHETIC / IN-PROCESS. They are not live DNSid verification.**
- DNSid evidence is built inside the tests by the existing fake evidence sources, and a generated Ed25519 key stands in for the DNSid operational key.
- All keys are generated at run time.
- The receiver code under test is the production verification path, unchanged, except that the SDK-backed DNSid evidence source is replaced by the fake sources above. The tests drive it over in-process HTTPS (`internal/acceptance`) or call the extension stage directly (`internal/ext`).
- The tests use the pinned Go toolchain (`scripts/rungo.sh`) and the pinned Node image.

## What the tests demonstrate

| Property | Test (case) | Expected |
|---|---|---|
| Matching signer and binding accepted | `TestExtScenariosInproc` (S1) | 200 `extension_pass`, 1 synthetic DNSid evaluation |
| Mismatched signer rejected | `TestExtScenariosInproc` (S2); `TestX19MisleadingKidInproc` | 403 `sponsor_required` / `extension:signer_mismatch`, **0 DNSid calls** |
| Ordinary native Poppy access | `TestExtScenariosInproc` (S3); `TestN22ExtensionEnabledOrdinaryUnchanged` | 200 `native_pass`; the extension is not consulted |
| Native failure can't be rescued by the extension | `TestExtScenariosInproc` (S4) | 400 `invalid_session`; extension stage not entered, 0 DNSid calls |
| Missing declaration, binding or digest | `TestExtScenariosInproc` (S5a, S5b, S5c) | S5a: 403 `extension_required`; S5b, S5c: 403 `sponsor_required` (reasons `binding_missing`, `digest_missing`); 0 DNSid calls |
| Binding substitution and malformed digest | `TestExtScenariosInproc` (S6a, S6b) | 403 `digest_mismatch`; 400 for a malformed digest; 0 DNSid calls |
| DNSSEC UNKNOWN under production policy | `TestExtScenariosInproc` (S8); `internal/ext` `TestProductionPolicyUnknownWithholds` | 503 (withheld). UNKNOWN is never treated as VALID |
| Native PS384 accepted versus restricted-profile refusal | `TestExtScenariosInproc` ("PS384 signer on ordinary", "PS384 signer on restricted"); `internal/jose` `TestPS384AndRSABounds` | Ordinary: 200 `native_pass`. Restricted: 403 `sponsor_required` (reason `signer_alg_not_supported_by_extension_v1`) |
| Sponsor mismatch combined with outage | `TestX39SponsorMismatchOutageInproc` (sub-cases partly synthetic) | Locally decidable mismatch: 0 DNSid calls. Otherwise 503 with `gi_verified=false` |
| Reduced-assurance configuration negatives | `TestX29ReducedAssuranceConfigNegatives`; `TestSandboxAssemblyGuards`; `internal/ext` `TestSandboxConfigGuards` | Refused at startup or assembly; a request can't select a profile |
| Replay and declaration consistency | `TestN31ReplayAtWindowEdge`; `internal/native` `TestReplay*`, `TestDeclarationCAS` | Replays rejected. A declaration changed within a Session gives 400; it is committed only on success |
| Extension advertisement | `TestU1eExtensionEnabledDiscovery` (enabled); `TestNativeRows` row U1 (disabled) | Advertised only when enabled |
| DNSid evidence classification | `internal/dnsidev` (all tests), `internal/ext` `TestTerminalVerdictNotOverridden` | Definitive, unknown and unavailable precedence; terminal verdict not overridden |
| Binding format, signature and claims | `internal/p2b/binding` (all tests) | |
| Binding-signing service | `internal/bindsvc` (all tests): allowlist, refusals, key isolation, rate limit, concurrency | |
| TypeScript adapter | `client/adapter.test.ts` via `scripts/test-adapter.sh`: digest over the exact compact bytes, native claims intact, no caller extras, one binding header; the same declaration on every request of an extension Session; native-only Sessions; malformed binding-service replies rejected without terminating the process. The `FAKE` constant in this file is **synthetic, intentionally fabricated test data, not a real credential** | 11 tests |

## Targeted regression tests run by `go test ./...` (not by `scripts/test-experimental.sh`)

These run in Tier 1 (`scripts/rungo.sh test -count=1 ./...`; see `docs/reproducing.md`), not in the focused script above.

| Property | Test | Expected |
|---|---|---|
| Delegation `iat` range and overflow-safe lifetime check | `internal/native` `TestDelegationLifetimeRange` | A negative `iat` → 400 `delegation_times`; exactly 86400 s accepted; longer lifetimes and `exp ≤ iat` → `delegation_lifetime` |
| Validity judged at commit | `internal/acceptance` `TestCommitTimeValidityInproc` (receiver); `internal/native` `TestRecheckAtCommit` (native level only) | Expiry during verification is refused at commit; a clock-state persistence failure at commit → 503 |
| Session journal recovery and bounds | `internal/native` `TestJournal*` | Reuse of a forgotten Session identifier keeps the journal consistent across restarts; a compaction failure fails closed |
| Restart idle reset (documented limitation, unchanged) | `internal/native` `TestIdleResetAfterRestart` | A restored Session's idle window restarts; its absolute lifetime does not |
| One declaration per extension Session | `internal/acceptance` `TestDeclarationConsistencyInproc` | ordinary → restricted → ordinary all 200; native-only Sessions unchanged |
| Binding-service configuration and caller identification | `internal/bindsvc` `TestLoadConfigPeerAndSocketValidation`, `TestUnidentifiedCallerRefused` | Invalid UIDs and `socket_gid` values refused; an unidentified caller is refused before anything is read or signed |
| Peer credentials and socket directory (**Linux only**) | `cmd/p3bindsvc` `TestPeerCredentialsLinux`, `TestCheckDirSocketGIDLinux` | Real peer UID; a closed connection returns an error, not a panic; group access permitted only for an explicit group |

**How to read the output:**
- Acceptance tests log one `ROW … [PASS]` line per case. Cases marked `[SYNTHETIC]` use constructed evidence.
- Live DNSid behaviour (Local lifecycle, hosted Sandbox) can't be reproduced from this repository; see `docs/evidence/`.
