# @claude-flow/plugin-trustboost-pii

Contextual PII sanitization for Ruflo agent pipelines, backed by a [TrustBoost](https://api.trustboost.dev) service.
Alpha. Cites [ruvnet/ruflo#2033](https://github.com/ruvnet/ruflo/issues/2033).

## Read this first

- **Your text leaves the process.** It is sent to the configured endpoint (default `https://api.trustboost.dev`). In the service's default mode it is then processed by OpenAI (GPT-4o-mini). Set `TRUSTBOOST_MODE=local` to use the service's rules-only mode, which does not send the text to OpenAI but detects less (names and street addresses are only partly covered). To keep text on your own infrastructure, self-host the service and set `TRUSTBOOST_API_URL`.
- **The service stores the sanitized output and metadata.** If the detector misses something, it stays in that stored output. There is no automatic deletion yet.
- **Detection is probabilistic.** This is a technical aid, not a certification or legal advice, and it does not make a system compliant with GDPR, the EU AI Act or any other law.
- **Score direction.** `safetyScore` is a *risk* score: `0.0` = nothing found, `1.0` = critical. Higher means riskier.
- **Quality numbers: none published yet.** See [Evaluation](#evaluation).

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

**Results are not published yet**: they must come from a run against the live service, and the corpus is synthetic and written by the plugin author (not blind). With 10 items per cell the intervals are wide. Results will be added here exactly as the script prints them, whatever they are.

Measured offline for the baseline side only (no network): the six aidefence patterns flag **17 of the 60** positives (28%, 95% CI 19-41%) and **0 of the 60** negatives of this corpus.

## Tests

```bash
npm install
npm run build
npm test        # offline unit tests (fetch is stubbed; no quota used)
npm run smoke   # live: 3 calls of the free trial. exit 2 if the service is unreachable
```

## License

MIT
