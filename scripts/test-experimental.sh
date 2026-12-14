#!/bin/bash
# Focused experimental-extension tests: SYNTHETIC / IN-PROCESS only. No live DNSid verification.
# The DNSid evidence is constructed in the tests (existing fake evidence sources), and all keys are
# generated at run time. Uses the pinned Go toolchain (scripts/rungo.sh) and the pinned Node image.
#   scripts/rungo.sh download && scripts/fetch-upstream.sh     # once (online)
#   scripts/test-experimental.sh                                # offline thereafter
# See docs/experimental-tests.md for what each test demonstrates.
set -euo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
R="$REPO/scripts/rungo.sh"
echo "== in-process acceptance scenarios (synthetic DNSid evidence)"
"$R" test -count=1 -v -run '^(TestExtScenariosInproc|TestExtDisabledInproc|TestX19MisleadingKidInproc|TestX39SponsorMismatchOutageInproc|TestX29ReducedAssuranceConfigNegatives|TestSandboxAssemblyGuards|TestN22ExtensionEnabledOrdinaryUnchanged|TestU1eExtensionEnabledDiscovery|TestN31ReplayAtWindowEdge)$' ./internal/acceptance
echo "== extension stage, DNSid evidence classification, binding and binding-signing service (all tests)"
"$R" test -count=1 -v ./internal/ext ./internal/dnsidev ./internal/p2b/... ./internal/bindsvc
echo "== native controls used by the extension: replay, declaration consistency, PS384"
"$R" test -count=1 -v -run '^(TestDeclarationCAS|TestReplay.*|TestPS384AndRSABounds)$' ./internal/native ./internal/jose
echo "== TypeScript adapter (pinned Node, verified upstream mounted read-only)"
"$REPO/scripts/test-adapter.sh" primary
