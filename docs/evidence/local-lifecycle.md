# DNSid Local lifecycle (previously observed)

**Environment:**
- an isolated, disposable **DNSid Local** stack;
- a single run on linux/arm64 containers, on 2026-12-05 (UTC);
- periodic probes during each scenario;
- a disposable identity that is now permanently revoked.

**These observations come from one controlled run. They describe functional outcomes only; they are not guarantees, latency figures or production measurements.** The DNSid Local tooling and the lifecycle harnesses are **not included** in this repository.

| Behaviour | Observation | Status |
|---|---|---|
| **Operational-key rotation (D → D2)** via SDK-managed rotation | The lifecycle log recorded `KEY_ROTATION`; entity key and governance domain unchanged. An unexpired binding signed by the old key: 403 `binding:signature_invalid`. A D2 binding: 200. D2 with signer B: 403 `signer_mismatch`. | PASS-live |
| **Rotation convergence** | Until the SDK's verified-domain cache expired, D2 bindings and bindings signed by the old key were refused (fail-closed, `dnsid_unclassified`). After the cache refreshed, D2 bindings were accepted. The duration of that interval depends on the DNS TTL of the identity records (SEC §20). | Observed |
| **Freshness versus outage** | With the registry unavailable, restricted requests returned 503 `dnsid_evidence_unavailable` with `Retry-After: 5` (20/20). The receiver needs live lifecycle evidence before it allows a restricted request, so it returned **503 even while cached status was still fresh**. Policy would have permitted 200; that is reported behaviour, not a failure. | PASS-live (503 rows) |
| **Sponsor removed by receiver policy** | 403 `sponsor_not_accepted` on the next request, with the binding still unexpired. | PASS-live |
| **Revocation** | After the revocation, requests were denied with 403 `sponsor_required` (`extension:dnsid_rejected`, definitive `TERMINAL_STATE` from the lifecycle log); the status document later showed `REVOKED`. Every subsequent probe with the still-unexpired binding was denied. | PASS-live |
| **Terminal verdict versus later outage** | After a definitive terminal denial, a later transient outage still produced 403 rather than 503 (10/10). | PASS-live |
| Replay after outage, fresh binding | Re-presenting the same JWT after recovery gave 400 `native:replay`. Fresh JWTs gave 200 (×15). | PASS-live |

**No latency figures are claimed.** Detection and convergence depend on the DNSid log, the SDK caches, the DNS TTL and the environment (SEC §6.1, §20).
