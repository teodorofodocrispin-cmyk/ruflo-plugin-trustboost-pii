# @claude-flow/plugin-trustboost-pii

Contextual PII sanitization for Ruflo agent pipelines, backed by a [TrustBoost](https://api.trustboost.dev) service.
Alpha. Cites [ruvnet/ruflo#2033](https://github.com/ruvnet/ruflo/issues/2033).

## Read this first

- **Your text leaves the process.** It is sent to the configured endpoint (default `https://api.trustboost.dev`). In the service's default mode it is then processed by OpenAI (GPT-4o-mini). Set `TRUSTBOOST_MODE=local` to use the service's rules-only mode, which does not send the text to OpenAI but detects less (names and street addresses are only partly covered). To keep text on your own infrastructure, self-host the service and set `TRUSTBOOST_API_URL`.
- **The service stores the sanitized output and metadata.** If the detector misses something, it stays in that stored output. There is no automatic deletion yet.
- **Detection is probabilistic.** This is a technical aid, not a certification or legal advice, and it does not make a system compliant with GDPR, the EU AI Act or any other law.
- **Score direction.** `safetyScore` is a *risk* score: `0.0` = nothing found, `1.0` = critical. Higher means riskier.
- **Quality numbers come from one small synthetic run** and do not meet every target. See [Evaluation](#evaluation).

## Tools

### `trustboost_sanitize`
Input: `text` (required), `context` (`general` | `legal` | `code` | `financial` | `medical`), `wallet_address` (optional), `failOpen` (optional).

Output: `sanitizedText`, `safetyScore`, `riskCategory` (`CLEAN` | `SENSITIVE` | `PRIVATE` | `CRITICAL`), `detections[]` (`type`, `category`), `contextApplied`, `blocked`, `reason?`.

`detections[]` does **not** include the original values unless `TRUSTBOOST_INCLUDE_VALUES=true`, so detections can be logged or forwarded without leaking what was removed.

### `trustboost_scan`
Same call, but returns only `detections`, `safetyScore`, `riskCategory`, `blocked`, `reason`. It still sends the text to the service and counts against the quota.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `TRUSTBOOST_API_URL` | `https://api.trustboost.dev` | Service endpoint (self-hosting) |
| `TRUSTBOOST_API_KEY` | `TRIAL` | Sent as `tx_hash`: `TRIAL` (free trial) or a paid transaction hash. Not a secret API key |
| `TRUSTBOOST_WALLET_ID` | derived from this machine | Id for the per-wallet free-trial quota |
| `TRUSTBOOST_FAIL_OPEN` | `false` | `true` passes text through unsanitized when the service fails |
| `TRUSTBOOST_MODE` | unset | `local` = rules-only mode, no OpenAI |
| `TRUSTBOOST_INCLUDE_VALUES` | `false` | `true` adds the original detected values to `detections[]` |
| `TRUSTBOOST_TIMEOUT_MS` | `30000` | Request timeout |

**Quota.** The free trial is 50 calls per wallet id. The plugin derives a stable id per machine so that installs do not share one quota. When the trial is used up the service answers with an error and the plugin blocks the text (fail closed). Beyond the trial the service charges per call; the plugin does **not** make payments and does **not** anchor anything on a blockchain.

## Fail-closed behavior

If the service is unreachable, answers with an HTTP error (including quota or payment errors), or returns a body that is not the expected shape, the plugin returns `blocked: true` with `reason` set to `trustboost-unreachable`, `trustboost-error` or `trustboost-bad-response`, `riskCategory: 'CRITICAL'`, and `sanitizedText: '[BLOCKED: <reason>]'`. The original text is not returned. Set `failOpen: true` (per call) or `TRUSTBOOST_FAIL_OPEN=true` to pass the text through instead; `blocked` is then `false` and `reason` still says what went wrong.

## Evaluation

`npm run build && npm run eval` runs a paired corpus (`eval/corpus.mjs`: 60 positive and 60 negative synthetic texts, 10 of each per locale for EN-US, ES-MX, ES-AR, PT-BR, JA, DE) against the live service and against the regex baseline of `@claude-flow/aidefence` (its six `PII_PATTERNS`), and prints recall and false-positive rates with 95% Wilson intervals. `TRUSTBOOST_MODE=local npm run eval` does the same for the rules-only mode. `-- --gate` exits non-zero if a locale misses recall >= 0.95 or false-positive <= 0.05.

Definitions: a positive is *detected* only if none of its secret strings remains in the sanitized output; a negative is a *false positive* if the output differs from the input at all. The baseline counts a text as detected if any regex flags it, which is more lenient.

### Results (three default-mode runs and one local-mode run, 2026-12-01 Bogotá / 2026-12-02 UTC, live service, corpus v1)

Pasted as printed by the script. Corpus is synthetic and written by the plugin author (not blind), 10 items per cell: treat intervals, not point estimates, as the result.

**The default mode is not deterministic.** The same corpus, run twice a few minutes apart, gave different results (see "Second run" below). Report and compare ranges over several runs, not a single number.

**Default mode, run 1** (text processed by OpenAI in the service)

| Locale | Recall: aidefence regex | Recall: TrustBoost | False positives: regex | False positives: TrustBoost |
|---|---|---|---|---|
| EN-US | 5/10 | 10/10 | 0/10 | 0/10 |
| ES-MX | 2/10 | 10/10 | 0/10 | 0/10 |
| ES-AR | 2/10 | 10/10 | 0/10 | **2/10** |
| PT-BR | 2/10 | 10/10 | 0/10 | **1/10** |
| JA | 2/10 | 10/10 | 0/10 | 0/10 |
| DE | 4/10 | **9/10** | 0/10 | 0/10 |
| **All** | 17/60 = 28% (95% CI 19–41%) | **59/60 = 98% (91–100%)** | 0/60 (0–6%) | **3/60 = 5% (2–14%)** |

**Default mode, run 2** (same corpus, same service, about 24 minutes later; the script did not yet list false positives, so which texts were flagged is not recorded)

| Locale | Recall: TrustBoost | False positives: TrustBoost |
|---|---|---|
| EN-US | 10/10 | 0/10 |
| ES-MX | 10/10 | 0/10 |
| ES-AR | 10/10 | 1/10 |
| PT-BR | 10/10 | 1/10 |
| JA | 10/10 | 0/10 |
| DE | 10/10 | 0/10 |
| **All** | **60/60 = 100% (94–100%)** | **2/60 = 3% (1–11%)** |

Between run 1 and run 2: DE recall went from 9/10 to 10/10, and false positives from 3 to 2 (ES-AR 2 to 1). The regex baseline is deterministic and did not change.

**Default mode, run 3** (same corpus, the script now itemizes failures): recall 59/60 = 98% (91–100%), false positives 2/60 = 3% (1–11%), ES-AR 1/10 and PT-BR 1/10. Same per-locale cells as run 2 except DE recall, which is 9/10.
- The one positive that kept a secret: `[DE] Geburtsdatum 14.03.1985, Name Markus Fischer.` (it was also the miss in run 1; the output does not say whether the date or the name remained).
- The two negatives that were changed (both deliberately identifier-shaped lookalikes):
  - `[ES-AR] La factura A 0001-00012345 está vencida.` → `La factura A [REDACTED] está vencida.`
  - `[PT-BR] Código de rastreio BR123456789 em trânsito.` → `Código de rastreio [REDACTED] em trânsito.`

Across the three runs: recall 59, 60, 59 of 60; false positives 3, 2, 2 of 60.

**Local mode** (`TRUSTBOOST_MODE=local`, no OpenAI)

| Locale | Recall: TrustBoost | False positives: TrustBoost |
|---|---|---|
| EN-US | 5/10 | 1/10 |
| ES-MX | 4/10 | 1/10 |
| ES-AR | 5/10 | 1/10 |
| PT-BR | 6/10 | 1/10 |
| JA | 1/10 | 0/10 |
| DE | 4/10 | 4/10 |
| **All** | **25/60 = 42% (30–54%)** | **8/60 = 13% (7–24%)** |

How this compares with the Ruflo targets (recall >= 0.95 and false-positive <= 0.05 on the LATAM/JP corpora):
- Default mode: overall recall meets the target in all three runs (98%, 100%, 98%) and the overall false-positive rate is at or below 5% (5%, 3%, 3%), but the 95% intervals are wide (false positives up to 14% in run 1). **Per-locale, the false-positive target is not met in any run**: with 10 negatives per locale a single false positive is already 10%, and ES-AR and PT-BR each had at least one every time. Where itemized (run 3), the false positives are identifier-shaped codes (an invoice number and a parcel tracking code) that the service redacts: the "lookalike" class the Ruflo maintainer asked to test. The service does not reliably tell such codes from personal identifiers, and this plugin does not change that.
- Whether a redacted invoice number or tracking code is harmful depends on the pipeline: the text loses that value, but nothing private leaks. If your agent needs such codes, check the output before relying on it.
- With 10 items per locale the 5% false-positive target cannot be tested meaningfully (it would need at least 40 negatives per locale to tolerate 2 errors). A larger corpus is the next step before any claim.
- Local mode does **not** meet the targets and is not a substitute for the default mode. It is rules-based: it misses names outside Spanish, most addresses and many phone numbers by design, does not cover Mexican RFC, and rejects identifiers whose check digit is invalid. Five identifiers in this corpus have an invalid check digit (checked with `python-stdnum`: CPF 321.654.987-00, CUIT 20-12345678-9, CUIL 27-28901234-5, Japanese My Number 123456789012, CURP GARJ900215HDFRLN09), so part of its misses is an artifact of the synthetic data and real identifiers would score higher. That has not been re-measured.
- Neither run says anything about real traffic, longer texts or other locales.

## Tests

```bash
npm install
npm run build
npm test        # offline unit tests (fetch is stubbed; no quota used)
npm run smoke   # live: 3 calls of the free trial. exit 2 if the service is unreachable
```

## License

MIT
