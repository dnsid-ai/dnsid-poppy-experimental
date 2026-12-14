# Native interoperability (previously observed)

**Validator:** the unmodified upstream Poppy Company validator (`kit/company/validate`). It ran at two pinned revisions, primary `d607f4e` and control `589743a` (see `UPSTREAM.md`). It ran against the receiver on an isolated internal Docker network with a separate test CA.

| Configuration | Revision | PASS | FAIL | WARN | SKIPPED |
|---|---|---|---|---|---|
| Extension **disabled** | primary `d607f4e` | 39 | 0 | 0 | 94 |
| Extension **disabled** | control `589743a` | 39 | 0 | 0 | 94 |
| Extension **enabled** (DNSid environment required) | primary `d607f4e` | 40 | 0 | — | 93 |
| Extension **enabled** (DNSid environment required) | control `589743a` | 40 | 0 | — | 93 |

**How to read the counts**
- **Skipped checks are not passes.** The 94 skipped checks (85 MUST, 9 SHOULD) apply to features this receiver deliberately doesn't offer, including conversation endpoints, an OAuth issuer and client assertions, access tokens, MCP, tasks, feedback, web, version negotiation and Mediated Sign-In, plus extension checks when the extension is disabled. With the extension enabled, one additional check was counted as applicable (40/93): `discovery.extension-names`, a format check that the extension name starts with a domain. It can't tell whether that domain is controlled, and the provisional name doesn't meet that requirement (see `docs/known-limitations.md`).
- **These results are not comprehensive Poppy conformance.** They show zero reported failures among the checks applicable to a minimal signed-out Company.
- The validator probe targets the ordinary route, because the validator needs a 2xx answer from a native-only Session.

**Native acceptance rows (live):**
- 37/37 PASS with the extension disabled. Rows written only for the enabled configuration (RX3, U1e) are reported NOT_APPLICABLE, which doesn't count as a pass.
- With the extension enabled, the rows were identical except row U1 (extension advertisement), which is written for the disabled configuration and does not apply when the extension is advertised. The enabled-configuration row U1e covers that case and passed live.
- In-process native rows N1–N22 and N24–N44 PASS (N23 is the validator run above).

**Algorithm scope:** native verification accepts both ES256 and PS384 delegations (Poppy 1.0 MUST). The experimental DNSid profile's handling of PS384 is described in `adversarial.md`.

**Reproduced from this repository:** the extension-disabled results above (validator counts at both revisions, and the live native rows) were reproduced from this repository's published contents; see `README.md` in this directory. **Reproducing:** only the extension-disabled configuration can be reproduced from this repository (`test/interop/run-r2.sh`, Tier 2 of `docs/reproducing.md`). The enabled configuration needs a DNSid environment that isn't provided here.
