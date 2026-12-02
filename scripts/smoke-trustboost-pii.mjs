#!/usr/bin/env node
/**
 * Smoke test for @claude-flow/plugin-trustboost-pii. Exercises the BUILT plugin (dist/), not the raw API.
 * Exit codes: 0 pass, 1 fail, 2 precondition missing (dist not built / service unreachable).
 * Uses the live service for checks 3-4 (3 calls of the free trial). Cites: Feature #2033 in ruvnet/ruflo
 */
let mod;
try {
  mod = await import('../dist/index.js');
} catch {
  console.error('dist/index.js not found: run `npm run build` first. (exit 2)');
  process.exit(2);
}
const { default: plugin, trustboost_sanitize } = mod;

let passed = 0, failed = 0;
const check = (ok, label) => {
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}`);
  ok ? passed++ : failed++;
};
const wallet = `ruflo-smoke-${Date.now().toString(36)}`;

console.log('\n[1] Tool registration');
check(plugin.tools.map((t) => t.name).join() === 'trustboost_sanitize,trustboost_scan', 'both tools registered');

console.log('\n[2] Unreachable endpoint fails closed, quickly');
{
  const saved = { url: process.env.TRUSTBOOST_API_URL, t: process.env.TRUSTBOOST_TIMEOUT_MS };
  process.env.TRUSTBOOST_API_URL = 'http://127.0.0.1:9/never-resolves';
  process.env.TRUSTBOOST_TIMEOUT_MS = '3000';
  const started = Date.now();
  const r = await trustboost_sanitize({ text: 'my secret 123', wallet_address: wallet });
  check(r.blocked === true && r.reason === 'trustboost-unreachable', 'blocked with reason trustboost-unreachable');
  check(!r.sanitizedText.includes('secret'), 'input is not passed through');
  check(Date.now() - started < 6000, 'returns without hanging');
  if (saved.url === undefined) delete process.env.TRUSTBOOST_API_URL; else process.env.TRUSTBOOST_API_URL = saved.url;
  if (saved.t === undefined) delete process.env.TRUSTBOOST_TIMEOUT_MS; else process.env.TRUSTBOOST_TIMEOUT_MS = saved.t;
}

const base = (process.env.TRUSTBOOST_API_URL ?? 'https://api.trustboost.dev').replace(/\/+$/, '');
try {
  const h = await fetch(`${base}/health`, { signal: AbortSignal.timeout(10_000) });
  if (!h.ok) throw new Error(`HTTP ${h.status}`);
} catch (e) {
  console.error(`\nService not reachable at ${base} (${e.message}): live checks skipped. exit 2 (precondition)`);
  process.exit(2);
}

console.log('\n[3] Known PII is removed from the output');
{
  const r = await trustboost_sanitize({ text: 'Contact me at jane.doe@example.org', wallet_address: wallet });
  check(!r.blocked, 'service answered');
  check(!r.sanitizedText.includes('jane.doe@example.org'), 'email no longer present');
  check(r.detections.length > 0 && r.safetyScore > 0, 'detections non-empty and risk score above 0');
}

console.log('\n[4] Clean text is left unchanged');
{
  const text = 'compile the project and run the tests';
  const r = await trustboost_sanitize({ text, wallet_address: wallet });
  check(!r.blocked && r.sanitizedText === text, 'clean text returned unchanged');
}

console.log(`\nResults: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
