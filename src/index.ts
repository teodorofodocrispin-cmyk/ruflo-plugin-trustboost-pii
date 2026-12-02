/**
 * @claude-flow/plugin-trustboost-pii
 * TrustBoost PII sanitization plugin for Ruflo.
 * Cites: Feature #2033 in ruvnet/ruflo
 *
 * Score semantics (important): `safetyScore` is the TrustBoost *risk* score.
 * 0.0 = nothing found, 1.0 = critical. Higher means riskier.
 */

import { createHash } from 'node:crypto';
import { hostname, userInfo } from 'node:os';
import { z } from 'zod';

export const DEFAULT_API_URL = 'https://api.trustboost.dev';
const CONTEXTS = ['general', 'legal', 'code', 'financial', 'medical'] as const;

const SanitizeInputSchema = z.object({
  text: z.string().min(1, 'text is required'),
  context: z.enum(CONTEXTS).optional().default('general'),
  /** Identifier used by TrustBoost for the per-wallet free-trial quota. */
  wallet_address: z.string().min(1).optional(),
  /** Pass the text through unsanitized when the service fails. Default: false (fail closed). */
  failOpen: z.boolean().optional(),
});

export type SanitizeInput = z.input<typeof SanitizeInputSchema>;

export interface Detection {
  type: string;
  category: string;
  /** The original value the service removed. Only present when TRUSTBOOST_INCLUDE_VALUES=true. */
  redacted_text?: string;
}

export interface SanitizeResult {
  sanitizedText: string;
  /** Risk score: 0.0 clean .. 1.0 critical. Higher = riskier. */
  safetyScore: number;
  riskCategory: 'CRITICAL' | 'PRIVATE' | 'SENSITIVE' | 'CLEAN';
  detections: Detection[];
  contextApplied: string;
  /** true when the text was withheld because the service failed (fail-closed). */
  blocked: boolean;
  /** Set when the service failed: trustboost-unreachable | trustboost-error | trustboost-bad-response. */
  reason?: string;
}

// Configuration is read at call time so it can be changed (and tested) without reloading the module.
const apiUrl = (): string => (process.env.TRUSTBOOST_API_URL ?? DEFAULT_API_URL).replace(/\/+$/, '');
const credential = (): string => (process.env.TRUSTBOOST_API_KEY ?? '').trim() || 'TRIAL';
const timeoutMs = (): number => Number(process.env.TRUSTBOOST_TIMEOUT_MS) || 30_000;

/**
 * Default trial identity: stable per machine, so installs do not share one free quota.
 * Override with TRUSTBOOST_WALLET_ID or the wallet_address input.
 */
export function defaultWalletId(): string {
  let user = 'user';
  try {
    user = userInfo().username;
  } catch {
    /* some containers have no passwd entry */
  }
  const digest = createHash('sha256').update(`${hostname()}|${user}`).digest('hex').slice(0, 16);
  return `ruflo-${digest}`;
}

export async function trustboost_sanitize(input: SanitizeInput): Promise<SanitizeResult> {
  const parsed = SanitizeInputSchema.parse(input);
  const failOpen = parsed.failOpen ?? process.env.TRUSTBOOST_FAIL_OPEN === 'true';

  const fail = (reason: string): SanitizeResult => ({
    sanitizedText: failOpen ? parsed.text : `[BLOCKED: ${reason}]`,
    safetyScore: 1.0,
    riskCategory: 'CRITICAL',
    detections: [],
    contextApplied: parsed.context,
    blocked: !failOpen,
    reason,
  });

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (process.env.TRUSTBOOST_MODE === 'local') headers['X-TB-Mode'] = 'local';

  let response: Response;
  try {
    response = await fetch(`${apiUrl()}/sanitize`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        text: parsed.text,
        tx_hash: credential(),
        wallet_address: parsed.wallet_address ?? process.env.TRUSTBOOST_WALLET_ID ?? defaultWalletId(),
        context: parsed.context,
      }),
      signal: AbortSignal.timeout(timeoutMs()),
    });
  } catch {
    return fail('trustboost-unreachable');
  }

  if (!response.ok) return fail('trustboost-error');

  let body: any;
  try {
    body = await response.json();
  } catch {
    return fail('trustboost-bad-response');
  }

  const r = body?.data;
  if (
    !r ||
    typeof r.sanitized_content !== 'string' ||
    typeof r.safety_score !== 'number' ||
    typeof r.risk_category !== 'string'
  ) {
    return fail('trustboost-bad-response');
  }

  const includeValues = process.env.TRUSTBOOST_INCLUDE_VALUES === 'true';
  const detections: Detection[] = (Array.isArray(r.entities) ? r.entities : []).map((e: any) => ({
    type: String(e?.type ?? 'unknown'),
    category: String(e?.category ?? 'unknown'),
    ...(includeValues && typeof e?.redacted_text === 'string' ? { redacted_text: e.redacted_text } : {}),
  }));

  return {
    sanitizedText: r.sanitized_content,
    safetyScore: r.safety_score,
    riskCategory: r.risk_category as SanitizeResult['riskCategory'],
    detections,
    contextApplied: typeof r.context_applied === 'string' ? r.context_applied : parsed.context,
    blocked: false,
  };
}

/** Detect only: same service call, but the rewritten text is not returned. */
export async function trustboost_scan(input: SanitizeInput): Promise<{
  detections: Detection[];
  safetyScore: number;
  riskCategory: SanitizeResult['riskCategory'];
  blocked: boolean;
  reason?: string;
}> {
  const r = await trustboost_sanitize(input);
  return {
    detections: r.detections,
    safetyScore: r.safetyScore,
    riskCategory: r.riskCategory,
    blocked: r.blocked,
    ...(r.reason ? { reason: r.reason } : {}),
  };
}

export const plugin = {
  name: '@claude-flow/plugin-trustboost-pii',
  version: '1.0.0-alpha.3',
  description: 'Contextual PII sanitization for Ruflo agent pipelines (calls a TrustBoost service)',
  tools: [
    {
      name: 'trustboost_sanitize',
      description:
        'Sanitize PII from text before LLM processing. Returns sanitized text, risk score (higher = riskier) and detections. Fails closed if the service is unavailable.',
      inputSchema: SanitizeInputSchema,
      handler: trustboost_sanitize,
    },
    {
      name: 'trustboost_scan',
      description: 'Scan text for PII without returning rewritten text. Returns detections and risk score only.',
      inputSchema: SanitizeInputSchema,
      handler: trustboost_scan,
    },
  ],
};

export default plugin;
