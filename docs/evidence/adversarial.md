# Experimental binding and adversarial cases (previously observed)

## Properties exercised

| Property | Observed behaviour | Status |
|---|---|---|
| Binding to the **actual** delegation signer | A binding endorsing signer A, presented with a delegation signed by signer B, is rejected: 403 `signer_mismatch`, 0 DNSid calls | PASS-live, PASS-inproc |
| Misleading `kid` | Native verification passes with B (`kid` hinting at A), then the extension rejects with `signer_mismatch` | PASS-live |
| Digest commitment in the signed Session JWT | Binding substitution and tampering give 403 `digest_mismatch` | PASS-live |
| Missing declaration or binding | 403 `extension_required` / `binding_missing` (restricted routes only) | PASS-live |
| Non-canonical base64url in the binding | Rejected before any DNSid call | PASS-live, PASS-inproc |
| Ordinary native access | Unaffected by the extension; same native result with it enabled or disabled | PASS-live |
| Invalid native Session plus a valid binding | 400 `invalid_session`; the extension stage is never entered | PASS-live |
| **PS384 delegation signers** | Accepted by native verification. **Not accepted** by the experimental DNSid profile on restricted routes: 403 `sponsor_required` | PASS (see `docs/acceptance-matrix.md`) |
| Sponsor not in the receiver's accepted set | 403 `sponsor_not_accepted` | PASS-live |
| Contradictory or untyped DNSid evidence | Classified as definitive, transient or unknown. Unknown fails closed | PASS-inproc, SYNTHETIC (combinations) |

An earlier proof of concept for the separate-key binding model recorded 42/42 live assertions, and 9 unit tests with 42 subtests passed. A binding for a different signer was withheld (`signer_mismatch`).

## Limits

- Replay after recovery (X41): a re-presented Session JWT was not accepted (`native:replay`, or `session_iat` once outside the 60 s window); a fresh JWT was accepted.
- Sponsor mismatch combined with an outage (X39): observed live and in process; some sub-cases are synthetic.
- Classification combinations for DNSid errors are partly **SYNTHETIC** (constructed errors, not live outages).
