# Tool contract promotions — Sherlock/Karczma v0

Approved by Osa 2026-12-22. EXECUTABLE is invalid without the full proof set:
`wrapper_ref`, `fixture_test_ref`, `approved_by`, `version_pin`, timeout.
Results stay CLAIMED with provenance (claim/source_url/retrieved_at/sha256).

## Promoted PUBLIC_SOURCE batch (2026-12-22)

| Adapter | Risk | Fixture target | Fixture test |
|---|---|---|---|
| `dns.google.domain` | PUBLIC_SOURCE | osatechgpt.dev, sherlock-osa.vercel.app | tests/test_public_source_promotions.py |
| `crtsh.domain` | PUBLIC_SOURCE | osatechgpt.dev | tests/test_public_source_promotions.py |
| `wayback.url` | PUBLIC_SOURCE | https://osatechgpt.dev/ | tests/test_public_source_promotions.py |
| `wayback.domain` | PUBLIC_SOURCE | osatechgpt.dev | tests/test_public_source_promotions.py |
| `commoncrawl.url` | PUBLIC_SOURCE | https://osatechgpt.dev/ | tests/test_public_source_promotions.py |
| `commoncrawl.domain` | PUBLIC_SOURCE | osatechgpt.dev | tests/test_public_source_promotions.py |

Wrapper: `src/sherlock_osa/source_worker.py`. Version pin: `builtin-registry-v3`.
Live provenance from the 2026-12-22 read-only orchestration (DNS answers for
both fixture domains, sha256 recorded in the Karczma report) backs the DNS
adapter; the remaining adapters are pinned by the fixture test above.

## Not promoted

- `rdap.domain` — `_rdap_lookup` returns raw `entities`, which may carry
  registrant personal data. Promotion requires redaction first.
- All PERSONAL_DATA adapters (email/username/phone/person trails) — gate per
  case: case_id + purpose + scope + human_approval.
- INTRUSIVE (`holehe.email`, restricted catalog entries, lab/external
  probe-scan) — never automatic.
- `emailosint.email` and `phone.metadata` are now in the registry as gated
  PERSONAL_DATA descriptors (previously missing from the capability surface).

## Search auth

`POST /api/v1/search` and `/api/v1/search/stream` require the operator Bearer
token (`SHERLOCK_API_KEY`). The former public override in `api/index.py` is
removed; personal-data trails are never reachable without auth. An empty
configured key fails closed.
