/**
 * Offline unit tests: fetch is stubbed, no network and no free-trial quota is used.
 * Live detection quality is measured by `npm run eval` (scripts/eval-contrastive.mjs), not here.
 * Cites: Feature #2033 in ruvnet/ruflo
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import plugin, { defaultWalletId, trustboost_scan, trustboost_sanitize } from '../index.js';

const ENV_KEYS = [
  'TRUSTBOOST_API_URL',
  'TRUSTBOOST_API_KEY',
  'TRUSTBOOST_FAIL_OPEN',
  'TRUSTBOOST_WALLET_ID',
  'TRUSTBOOST_MODE',
  'TRUSTBOOST_TIMEOUT_MS',
  'TRUSTBOOST_INCLUDE_VALUES',
];
const saved: Record<string, string | undefined> = {};

beforeEach(() => {
  for (const k of ENV_KEYS) {
    saved[k] = process.env[k];
    delete process.env[k];
  }
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const k of ENV_KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

const okBody = {
  status: 'success',
  data: {
    sanitized_content: 'Mail [REDACTED]',
    safety_score: 0.2,
    risk_category: 'PRIVATE',
    entities: [{ type: 'email', category: 'PRIVATE', redacted_text: 'a@b.com' }],
    context_applied: 'general',
  },
};

function stubFetch(impl: (url: string, init: RequestInit) => Promise<Response>) {
  const f = vi.fn(impl as any);
  vi.stubGlobal('fetch', f);
  return f;
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });

describe('trustboost_sanitize', () => {
  it('maps the API response and does not expose raw values by default', async () => {
    stubFetch(async () => json(okBody));
    const r = await trustboost_sanitize({ text: 'Mail a@b.com' });
    expect(r).toMatchObject({
      sanitizedText: 'Mail [REDACTED]',
      safetyScore: 0.2,
      riskCategory: 'PRIVATE',
      blocked: false,
    });
    expect(r.detections).toEqual([{ type: 'email', category: 'PRIVATE' }]);
    expect(JSON.stringify(r)).not.toContain('a@b.com');
  });

  it('returns raw detected values only when TRUSTBOOST_INCLUDE_VALUES=true', async () => {
    process.env.TRUSTBOOST_INCLUDE_VALUES = 'true';
    stubFetch(async () => json(okBody));
    const r = await trustboost_sanitize({ text: 'Mail a@b.com' });
    expect(r.detections[0].redacted_text).toBe('a@b.com');
  });

  it('uses TRIAL by default, reads config at call time, and trims the URL', async () => {
    const f = stubFetch(async () => json(okBody));
    process.env.TRUSTBOOST_API_URL = 'http://localhost:9/';
    await trustboost_sanitize({ text: 'x' });
    const [url, init] = f.mock.calls[0] as [string, RequestInit];
    expect(url).toBe('http://localhost:9/sanitize');
    expect(JSON.parse(init.body as string).tx_hash).toBe('TRIAL');
  });

  it('sends the configured credential and the local-mode header', async () => {
    const f = stubFetch(async () => json(okBody));
    process.env.TRUSTBOOST_API_KEY = 'abc123';
    process.env.TRUSTBOOST_MODE = 'local';
    await trustboost_sanitize({ text: 'x' });
    const [, init] = f.mock.calls[0] as [string, RequestInit];
    expect(JSON.parse(init.body as string).tx_hash).toBe('abc123');
    expect((init.headers as Record<string, string>)['X-TB-Mode']).toBe('local');
  });

  it('does not share one free-trial wallet between all installs', async () => {
    const f = stubFetch(async () => json(okBody));
    await trustboost_sanitize({ text: 'x' });
    const wallet = JSON.parse((f.mock.calls[0][1] as RequestInit).body as string).wallet_address;
    expect(wallet).not.toBe('ruflo-agent');
    expect(wallet).toBe(defaultWalletId());
    expect(defaultWalletId()).toBe(defaultWalletId());
    process.env.TRUSTBOOST_WALLET_ID = 'mine';
    await trustboost_sanitize({ text: 'x' });
    expect(JSON.parse((f.mock.calls[1][1] as RequestInit).body as string).wallet_address).toBe('mine');
    await trustboost_sanitize({ text: 'x', wallet_address: 'explicit' });
    expect(JSON.parse((f.mock.calls[2][1] as RequestInit).body as string).wallet_address).toBe('explicit');
  });

  it('fails closed when the service is unreachable', async () => {
    stubFetch(async () => {
      throw new TypeError('fetch failed');
    });
    const r = await trustboost_sanitize({ text: 'secret 123' });
    expect(r).toMatchObject({ blocked: true, reason: 'trustboost-unreachable', riskCategory: 'CRITICAL', safetyScore: 1 });
    expect(r.sanitizedText).not.toContain('secret');
  });

  it.each([402, 429, 500])('fails closed on HTTP %i', async (status) => {
    stubFetch(async () => json({ error: 'x' }, status));
    const r = await trustboost_sanitize({ text: 'secret 123' });
    expect(r).toMatchObject({ blocked: true, reason: 'trustboost-error' });
    expect(r.sanitizedText).not.toContain('secret');
  });

  it('fails closed on a malformed or incomplete response', async () => {
    stubFetch(async () => new Response('not json', { status: 200 }));
    expect(await trustboost_sanitize({ text: 'secret' })).toMatchObject({ blocked: true, reason: 'trustboost-bad-response' });
    stubFetch(async () => json({ status: 'success', data: {} }));
    expect(await trustboost_sanitize({ text: 'secret' })).toMatchObject({ blocked: true, reason: 'trustboost-bad-response' });
  });

  it('passes the text through only when failOpen is set explicitly', async () => {
    stubFetch(async () => {
      throw new TypeError('fetch failed');
    });
    const viaInput = await trustboost_sanitize({ text: 'raw text', failOpen: true });
    expect(viaInput).toMatchObject({ sanitizedText: 'raw text', blocked: false, reason: 'trustboost-unreachable' });
    process.env.TRUSTBOOST_FAIL_OPEN = 'true';
    const viaEnv = await trustboost_sanitize({ text: 'raw text' });
    expect(viaEnv.blocked).toBe(false);
    expect(await trustboost_sanitize({ text: 'raw text', failOpen: false })).toMatchObject({ blocked: true });
  });

  it('returns a clean failure, not a hang, for a really unreachable endpoint', async () => {
    process.env.TRUSTBOOST_API_URL = 'http://127.0.0.1:9';
    process.env.TRUSTBOOST_TIMEOUT_MS = '2000';
    const started = Date.now();
    const r = await trustboost_sanitize({ text: 'x' });
    expect(r).toMatchObject({ blocked: true, reason: 'trustboost-unreachable' });
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it('rejects empty text and unknown contexts', async () => {
    await expect(trustboost_sanitize({ text: '' })).rejects.toThrow();
    await expect(trustboost_sanitize({ text: 'x', context: 'bogus' as any })).rejects.toThrow();
  });
});

describe('trustboost_scan', () => {
  it('returns detections without the rewritten text', async () => {
    stubFetch(async () => json(okBody));
    const r = await trustboost_scan({ text: 'Mail a@b.com' });
    expect(r).toEqual({
      detections: [{ type: 'email', category: 'PRIVATE' }],
      safetyScore: 0.2,
      riskCategory: 'PRIVATE',
      blocked: false,
    });
    expect('sanitizedText' in r).toBe(false);
  });
});

describe('plugin manifest', () => {
  it('registers both tools', () => {
    expect(plugin.tools.map((t) => t.name)).toEqual(['trustboost_sanitize', 'trustboost_scan']);
  });
});
