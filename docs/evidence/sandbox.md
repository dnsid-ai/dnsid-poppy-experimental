# Hosted DNSid Sandbox (previously observed)

**Setup**
- A disposable hosted DNSid Sandbox identity was used. Its identifier and keys are not published.
- The Sandbox ran under the **Sandbox experimental assurance profile** (`SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN`), which is separate from the Local reduced-assurance policy: designated routes only, pinned identity, governance domain, entity key and operational key.
- **DNSSEC: UNKNOWN.** The pinned SDK resolver doesn't validate DNSSEC, and the zone was unsigned. UNKNOWN was never treated as VALID.
- **Production policy fails UNKNOWN closed** (503). Only the designated experimental routes accepted Sandbox evidence.

**What is and isn't included**
- **The executable Sandbox demonstration is not included in this repository.** These results can't be reproduced from this repository.
- **Live Sandbox revocation has not been demonstrated.**

## Scenario assertions: 11/11 passed as expected

**Of the 11 cases, only one is a successful restricted-access request (D4).**
- Two are ordinary native requests (D1, D6).
- The other eight are intentional rejections that behaved as specified.

| Case | Expected and observed |
|---|---|
| D1: ordinary native request | 200 `native_pass` |
| D2a: Sandbox route, no declaration | 403 `extension_required` |
| D2b: declared, no binding | 403 `sponsor_required` (`binding_missing`) |
| D3: valid binding on a **production-policy** route | **503** (`dnsid_indeterminate`, DNSSEC UNKNOWN) |
| D3b: as D3, with a request header asking for the experimental profile | **503**: a request can't select the assurance profile |
| D4: valid binding on the **experimental Sandbox route** | **200** `extension_pass`, labelled *SANDBOX EXPERIMENTAL — DNSSEC UNKNOWN* |
| D5: native signer B with a binding endorsing A | 403 `signer_mismatch` |
| D6: native signer B, ordinary request | 200 `native_pass` |
| D7a: binding substitution | 403 `digest_mismatch` |
| D7b: tampered binding | 403 `digest_mismatch` |
| D8: invalid native Session plus a valid binding | 400 `invalid_session`; the extension is not entered |

**Native validator runs in this topology** (both revisions):
- 40 PASS / 93 SKIP with the extension enabled;
- 39 / 94 with it disabled.

These matched the earlier results; see `native-interop.md`. Configuration refusals, a wrong-pin configuration and the disabled configuration were also exercised.
