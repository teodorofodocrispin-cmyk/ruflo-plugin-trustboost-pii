/**
 * @claude-flow/plugin-trustboost-pii
 * TrustBoost PII sanitization plugin for Ruflo
 * Multilingual contextual PII detection — EN, ES (LATAM), PT (BR), DE, JA
 * Cites: Feature #2033 in ruvnet/ruflo
 */

import { z } from 'zod';

const TRUSTBOOST_API_URL = process.env.TRUSTBOOST_API_URL ?? 'https://api.trustboost.dev';
const TRUSTBOOST_API_KEY = process.env.TRUSTBOOST_API_KEY ?? 'TRIAL';

// Input schema
const SanitizeInputSchema = z.object({
  text: z.string().min(1, 'text is required'),
  context: z.enum(['general', 'legal', 'code', 'financial', 'medical']).optional().default('general'),
  wallet_address: z.string().optional().default('ruflo-agent'),
});

// Output schema
const DetectionSchema = z.object({
  type: z.string(),
  category: z.enum(['CRITICAL', 'PRIVATE', 'SENSITIVE']),
  redacted_text: z.string(),
});

const SanitizeOutputSchema = z.object({
  sanitizedText: z.string(),
  safetyScore: z.number().min(0).max(1),
  riskCategory: z.enum(['CRITICAL', 'PRIVATE', 'SENSITIVE', 'CLEAN']),
  detections: z.array(DetectionSchema),
  contextApplied: z.string(),
});

// MCP Tool: trustboost_sanitize
export async function trustboost_sanitize(input: z.infer<typeof SanitizeInputSchema>): Promise<z.infer<typeof SanitizeOutputSchema>> {
  const parsed = SanitizeInputSchema.parse(input);

  let response: Response;
  try {
    response = await fetch(`${TRUSTBOOST_API_URL}/sanitize`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: parsed.text,
        tx_hash: TRUSTBOOST_API_KEY,
        wallet_address: parsed.wallet_address,
        context: parsed.context,
      }),
      signal: AbortSignal.timeout(30_000),
    });
  } catch (err) {
    // Fail-closed: service unreachable
    return {
      sanitizedText: '[BLOCKED: trustboost-unreachable]',
      safetyScore: 1.0,
      riskCategory: 'CRITICAL',
      detections: [],
      contextApplied: parsed.context,
    };
  }

  if (!response.ok) {
    return {
      sanitizedText: '[BLOCKED: trustboost-error]',
      safetyScore: 1.0,
      riskCategory: 'CRITICAL',
      detections: [],
      contextApplied: parsed.context,
    };
  }

  const data = await response.json();
  const result = data?.data ?? {};

  return {
    sanitizedText: result.sanitized_content ?? '[BLOCKED]',
    safetyScore: result.safety_score ?? 1.0,
    riskCategory: result.risk_category ?? 'CRITICAL',
    detections: result.entities ?? [],
    contextApplied: result.context_applied ?? parsed.context,
  };
}

// MCP Tool: trustboost_scan (detect only, no rewrite)
export async function trustboost_scan(input: z.infer<typeof SanitizeInputSchema>): Promise<{
  detections: z.infer<typeof DetectionSchema>[];
  safetyScore: number;
  riskCategory: string;
}> {
  const result = await trustboost_sanitize(input);
  return {
    detections: result.detections,
    safetyScore: result.safetyScore,
    riskCategory: result.riskCategory,
  };
}

// Plugin manifest
export const plugin = {
  name: '@claude-flow/plugin-trustboost-pii',
  version: '1.0.0-alpha.1',
  description: 'Multilingual contextual PII sanitization for Ruflo agent pipelines',
  tools: [
    {
      name: 'trustboost_sanitize',
      description: 'Sanitize PII from text before LLM processing. Returns sanitized text + safety score + detections.',
      inputSchema: SanitizeInputSchema,
      handler: trustboost_sanitize,
    },
    {
      name: 'trustboost_scan',
      description: 'Scan text for PII without rewriting. Returns detections only.',
      inputSchema: SanitizeInputSchema,
      handler: trustboost_scan,
    },
  ],
};

export default plugin;
