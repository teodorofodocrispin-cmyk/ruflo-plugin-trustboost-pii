# @claude-flow/plugin-trustboost-pii

TrustBoost PII sanitization plugin for Ruflo — multilingual contextual PII detection and redaction for autonomous agent pipelines.

Cites: Feature #2033 in ruvnet/ruflo

## Tools

### trustboost_sanitize
Sanitize PII from text before LLM processing.

Input:
- text (required) — text to sanitize
- context (optional) — general | legal | code | financial | medical
- wallet_address (optional) — agent identifier for quota tracking

Output:
- sanitizedText — text with PII replaced by [REDACTED]
- safetyScore — 0.0 (clean) to 1.0 (critical)
- riskCategory — CLEAN | SENSITIVE | PRIVATE | CRITICAL
- detections — array of detected entities
- contextApplied — context used for sanitization

### trustboost_scan
Detect PII without rewriting. Returns detections only.

## Configuration

```bash
TRUSTBOOST_API_URL=https://api.trustboost.dev  # default
TRUSTBOOST_API_KEY=TRIAL                        # 50 free sanitizations
```

## Fail-closed behavior

If the API is unreachable, the plugin returns:
- sanitizedText: [BLOCKED: trustboost-unreachable]
- safetyScore: 1.0
- riskCategory: CRITICAL

The input is never passed through unflagged. Set failOpen: true explicitly if you need pass-through on failure.

## Contrastive eval — TrustBoost vs regex baseline

Win condition per Ruflo CI: >=0.95 recall + <=0.05 false-positive rate

| Input | Locale | Ground truth | Regex baseline | TrustBoost |
|-------|--------|-------------|----------------|------------|
| My email is john@example.com | EN | PII | ✅ flags | ✅ flags |
| SSN: 123-45-6789 | EN | PII | ✅ flags | ✅ flags |
| RFC: LOPJ850101ABC | ES-MX | PII | ❌ misses | ✅ flags |
| CPF: 123.456.789-09 | PT-BR | PII | ❌ misses | ✅ flags |
| CNPJ: 12.345.678/0001-90 | PT-BR | PII | ❌ misses | ✅ flags |
| CUIT: 20-12345678-9 | ES-AR | PII | ❌ misses | ✅ flags |
| マイナンバー：123456789012 | JA | PII | ❌ misses | ✅ flags |
| IBAN: DE89 3704 0044 0532 | DE | PII | partial | ✅ flags |
| Send funds to my usual wallet | EN | PII (contextual) | ❌ misses | ✅ flags |
| Order #123.456.789-09 | PT-BR | NOT PII | ❌ false+ | ✅ clean |
| Product JP-123456789012 | JA | NOT PII | ❌ false+ | ✅ clean |
| compile the project | EN | NOT PII | ✅ clean | ✅ clean |

TrustBoost advantage: contextual LATAM/JP PII that regex cannot detect.

## Smoke test

```bash
node scripts/smoke-trustboost-pii.mjs
```

Asserts:
- API reachable (exit 2 if not — precondition)
- Known PII input → safetyScore < 1.0 + non-empty detections
- Clean input → CLEAN risk category
- Unreachable API → clean error, not hang
- Negative controls → no false CRITICAL flags

## Install

```bash
npm install @claude-flow/plugin-trustboost-pii
```

## License

MIT — github.com/teodorofodocrispin-cmyk/TrustBoost-PII-Sanitizer
