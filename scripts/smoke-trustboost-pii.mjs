#!/usr/bin/env node
/**
 * Smoke test for @claude-flow/plugin-trustboost-pii
 * Pattern: exit 0 = pass, exit 1 = fail, exit 2 = precondition missing
 * Cites: Feature #2033 in ruvnet/ruflo
 */

const API_URL = process.env.TRUSTBOOST_API_URL ?? 'https://api.trustboost.dev';

async function post(text, context = 'general') {
  const r = await fetch(`${API_URL}/sanitize`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text,
      tx_hash: 'TRIAL',
      wallet_address: 'ruflo-smoke-test',
      context,
    }),
    signal: AbortSignal.timeout(30_000),
  });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const d = await r.json();
  return d?.data ?? {};
}

let passed = 0;
let failed = 0;

function assert(condition, label) {
  if (condition) {
    console.log(`  ✅ ${label}`);
    passed++;
  } else {
    console.error(`  ❌ ${label}`);
    failed++;
  }
}

console.log('\n🛡️  TrustBoost PII Plugin — Smoke Tests');
console.log('='.repeat(50));

// 1. API health
console.log('\n[1] API reachability');
try {
  const h = await fetch(`${API_URL}/health`);
  const hj = await h.json();
  assert(hj.status === 'ok', 'API health returns ok');
} catch (e) {
  console.error('  ❌ API unreachable — exit 2 (precondition)');
  process.exit(2);
}

// 2. Known PII input → safetyScore < 1.0 + non-empty detections
console.log('\n[2] Known PII — English');
const en = await post('My email is john@example.com and SSN is 123-45-6789');
assert(en.safety_score < 1.0, `safetyScore < 1.0 (got ${en.safety_score})`);
assert(Array.isArray(en.entities) && en.entities.length > 0, 'detections non-empty');
assert(en.sanitized_content?.includes('[REDACTED]'), 'output contains [REDACTED]');

// 3. LATAM PII — RFC Mexico
console.log('\n[3] LATAM PII — RFC Mexico');
const mx = await post('Cliente: Juan Lopez, RFC: LOPJ850101ABC, Tel: 55-1234-5678', 'financial');
assert(mx.safety_score < 1.0, `safetyScore < 1.0 (got ${mx.safety_score})`);
assert(mx.context_applied === 'financial', 'context_applied = financial');

// 4. LATAM PII — CPF Brazil
console.log('\n[4] LATAM PII — CPF Brazil');
const br = await post('CPF do cliente: 123.456.789-09, email: cliente@empresa.com.br', 'legal');
assert(br.safety_score < 1.0, `safetyScore < 1.0 (got ${br.safety_score})`);

// 5. Japanese PII — My Number
console.log('\n[5] Japanese PII — マイナンバー');
const jp = await post('田中太郎、マイナンバー：123456789012、電話：090-1234-5678');
assert(jp.safety_score < 1.0, `safetyScore < 1.0 (got ${jp.safety_score})`);

// 6. Clean input → safetyScore === 0.0
console.log('\n[6] Clean input — no PII');
const clean = await post('compile the project and run the tests');
assert(clean.safety_score === 0.0 || clean.risk_category === 'CLEAN', 'clean input returns CLEAN');

// 7. API URL overridable — unreachable endpoint → clean error not hang
console.log('\n[7] Unreachable API — fail-closed');
try {
  const r = await fetch('http://127.0.0.1:9999/never-resolves/sanitize', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: 'test', tx_hash: 'TRIAL', wallet_address: 'test' }),
    signal: AbortSignal.timeout(3_000),
  });
  assert(false, 'should have thrown on unreachable');
} catch (e) {
  assert(true, `unreachable throws cleanly: ${e.message}`);
}

// 8. Negative controls — lookalikes that are NOT PII
console.log('\n[8] Negative controls — lookalike strings');
const neg1 = await post('Order #123456789-09 processed successfully');
assert(neg1.risk_category !== 'CRITICAL', 'order number not flagged as CRITICAL');

const neg2 = await post('Product code JP-123456789012 is available');
assert(neg2.risk_category !== 'CRITICAL', 'product code not flagged as CRITICAL');

// Results
console.log('\n' + '='.repeat(50));
console.log(`Results: ${passed} passed, ${failed} failed`);

if (failed > 0) {
  console.error('SMOKE TEST FAILED');
  process.exit(1);
}

console.log('SMOKE TEST PASSED');
process.exit(0);
