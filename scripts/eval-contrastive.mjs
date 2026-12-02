#!/usr/bin/env node
/**
 * Live contrastive evaluation: TrustBoost (via this plugin) vs the regex PII baseline of @claude-flow/aidefence.
 *
 * Usage:   npm run build && npm run eval            (add -- --gate to fail on the 0.95 / 0.05 targets)
 * Modes:   TRUSTBOOST_MODE=local npm run eval       (rules-only mode: no text sent to OpenAI)
 * Cost:    one live call per text (120 total). Each locale uses its own free-trial wallet id.
 * Exit:    0 ok, 1 --gate targets missed, 2 service errors (numbers would be meaningless)
 *
 * Definitions (stricter than "score < 1"):
 *  - recall:  a positive counts as detected only if NONE of its secret strings remains in the sanitized text.
 *  - false positive: a negative counts if the sanitized text differs at all from the input.
 *  - baseline: the six PII_PATTERNS of aidefence, copied from
 *    ruvnet/ruflo v3/@claude-flow/aidefence/src/domain/services/threat-detection-service.ts
 *    @ d76790119134fe82d847e0ebced8fa16389cdbd7 (MIT, (c) 2024-2026 ruvnet). A text is "flagged" if any pattern matches.
 *
 * The corpus is synthetic and written by the plugin author. 10 items per cell give very wide confidence intervals:
 * read the Wilson 95% interval, not just the point estimate.
 */
import { writeFileSync } from 'node:fs';
import { POSITIVE, NEGATIVE } from '../eval/corpus.mjs';

let sanitize;
try {
  ({ trustboost_sanitize: sanitize } = await import('../dist/index.js'));
} catch {
  console.error('dist/index.js not found: run `npm run build` first.');
  process.exit(2);
}

const BASELINE = [
  /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/,
  /\b\d{3}-\d{2}-\d{4}\b/,
  /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/,
  /\b(sk-[a-zA-Z0-9]{20,}|sk-ant-[a-zA-Z0-9-]{20,})\b/,
  /\b(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82})\b/,
  /password\s*[:=]\s*["']?[^"'\s]{4,}["']?/i,
];
const baselineFlags = (t) => BASELINE.some((re) => re.test(t));

function wilson(k, n) {
  if (n === 0) return [0, 0];
  const z = 1.96, p = k / n, d = 1 + (z * z) / n;
  const c = (p + (z * z) / (2 * n)) / d;
  const h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
  return [Math.max(0, c - h), Math.min(1, c + h)];
}
const pct = (x) => (100 * x).toFixed(0) + '%';
const cell = (k, n) => {
  const [lo, hi] = wilson(k, n);
  return `${k}/${n} = ${pct(n ? k / n : 0)} (95% CI ${pct(lo)}–${pct(hi)})`;
};

const runId = Date.now().toString(36);
const mode = process.env.TRUSTBOOST_MODE === 'local' ? 'local' : 'default';
const locales = [...new Set(POSITIVE.map((p) => p.locale))];
const rows = [];
let serviceErrors = 0;

async function call(locale, text) {
  const r = await sanitize({ text, wallet_address: `ruflo-eval-${locale}-${runId}` });
  if (r.blocked) serviceErrors++;
  return r;
}

for (const locale of locales) {
  const pos = POSITIVE.filter((p) => p.locale === locale);
  const neg = NEGATIVE.filter((n) => n.locale === locale);
  let tbDetected = 0, rxDetected = 0, tbFp = 0, rxFp = 0;
  const missed = [];
  const falsePositives = [];
  for (const p of pos) {
    const r = await call(locale, p.text);
    if (!r.blocked && p.secrets.every((s) => !r.sanitizedText.includes(s))) tbDetected++;
    else missed.push(p.text);
    if (baselineFlags(p.text)) rxDetected++;
  }
  for (const n of neg) {
    const r = await call(locale, n.text);
    if (!r.blocked && r.sanitizedText !== n.text) {
      tbFp++;
      falsePositives.push(`${n.text}  ->  ${r.sanitizedText}`);
    }
    if (baselineFlags(n.text)) rxFp++;
  }
  rows.push({ locale, nPos: pos.length, nNeg: neg.length, tbDetected, rxDetected, tbFp, rxFp, missed, falsePositives });
  console.error(`done ${locale}`);
}

if (serviceErrors > 0) {
  console.error(`\n${serviceErrors} calls failed or were blocked (quota, network or API error). Results would be misleading: aborting.`);
  process.exit(2);
}

const sum = (k) => rows.reduce((a, r) => a + r[k], 0);
const total = { locale: 'ALL', nPos: sum('nPos'), nNeg: sum('nNeg'), tbDetected: sum('tbDetected'), rxDetected: sum('rxDetected'), tbFp: sum('tbFp'), rxFp: sum('rxFp') };

console.log(`# Contrastive eval — mode: ${mode} — run ${new Date().toISOString()}`);
console.log('Synthetic corpus written by the plugin author; not independent. Baseline = aidefence PII_PATTERNS.\n');
console.log('| Locale | Recall regex baseline | Recall TrustBoost | False-positive regex | False-positive TrustBoost |');
console.log('|---|---|---|---|---|');
for (const r of [...rows, total]) {
  console.log(`| ${r.locale} | ${cell(r.rxDetected, r.nPos)} | ${cell(r.tbDetected, r.nPos)} | ${cell(r.rxFp, r.nNeg)} | ${cell(r.tbFp, r.nNeg)} |`);
}
const missed = rows.flatMap((r) => r.missed.map((t) => `- [${r.locale}] ${t}`));
if (missed.length) console.log(`\nPositives where a secret remained in the output (${missed.length}):\n${missed.join('\n')}`);
const fps = rows.flatMap((r) => r.falsePositives.map((t) => `- [${r.locale}] ${t}`));
if (fps.length) console.log(`\nNegatives that the service changed (${fps.length}) — input  ->  output:\n${fps.join('\n')}`);

writeFileSync(new URL(`../eval/results-${mode}.json`, import.meta.url), JSON.stringify({ mode, date: new Date().toISOString(), rows, total }, null, 2));

if (process.argv.includes('--gate')) {
  const bad = rows.filter((r) => r.tbDetected / r.nPos < 0.95 || r.tbFp / r.nNeg > 0.05);
  if (bad.length) {
    console.error(`\nGATE FAILED for: ${bad.map((b) => b.locale).join(', ')} (targets: recall >= 0.95, false-positive <= 0.05)`);
    process.exit(1);
  }
}
