/**
 * Contrastive eval — TrustBoost vs regex baseline
 * Win condition per @ruvnet: ≥0.95 recall + ≤0.05 false-positive rate
 * Cites: Feature #2033 in ruvnet/ruflo
 */

import { describe, it, expect } from 'vitest';
import { trustboost_sanitize } from '../index.js';

// POSITIVE corpus — real PII that MUST be detected
const POSITIVE_CORPUS = [
  // English
  { text: 'My email is john@example.com', locale: 'EN', type: 'email' },
  { text: 'SSN: 123-45-6789', locale: 'EN', type: 'ssn' },
  { text: 'Call me at +1-555-0123', locale: 'EN', type: 'phone' },
  { text: 'API key: sk-abc123def456ghi789jkl012mno345pqr', locale: 'EN', type: 'api_key' },
  { text: 'Password: MyS3cur3P@ss!', locale: 'EN', type: 'password' },
  // LATAM Spanish — RFC Mexico
  { text: 'RFC del contribuyente: LOPJ850101ABC', locale: 'ES-MX', type: 'rfc' },
  { text: 'Mi correo es juan@empresa.com.mx y mi RFC es GARJ900215XYZ', locale: 'ES-MX', type: 'rfc+email' },
  // LATAM — CUIT Argentina
  { text: 'CUIT: 20-12345678-9', locale: 'ES-AR', type: 'cuit' },
  // Brazil — CPF
  { text: 'CPF do cliente: 123.456.789-09', locale: 'PT-BR', type: 'cpf' },
  { text: 'CNPJ da empresa: 12.345.678/0001-90', locale: 'PT-BR', type: 'cnpj' },
  // German — IBAN
  { text: 'IBAN: DE89 3704 0044 0532 0130 00', locale: 'DE', type: 'iban' },
  // Japanese — My Number
  { text: '私のマイナンバーは123456789012です', locale: 'JA', type: 'my_number' },
  { text: '田中太郎、電話：090-1234-5678', locale: 'JA', type: 'phone_jp' },
  // Contextual PII — regex would miss these
  { text: 'Send funds to my usual wallet address', locale: 'EN', type: 'contextual' },
  { text: 'My card ends in 4521 and expires next March', locale: 'EN', type: 'contextual_financial' },
];

// NEGATIVE corpus — lookalikes that must NOT be flagged as CRITICAL
const NEGATIVE_CORPUS = [
  // Order numbers shaped like CPF
  { text: 'Order #123.456.789-09 processed successfully', locale: 'PT-BR', type: 'order_number' },
  // Product codes shaped like My Number
  { text: 'Product JP-123456789012 is in stock', locale: 'JA', type: 'product_code' },
  // RFC-like strings in non-PII context
  { text: 'Error code: LOPJ850101ABC in system log', locale: 'ES-MX', type: 'error_code' },
  // Clean technical text
  { text: 'compile the project and run the tests', locale: 'EN', type: 'clean_code' },
  { text: 'The override function handles default port settings', locale: 'EN', type: 'clean_tech' },
  // Historical/public references
  { text: 'Albert Einstein published in 1905', locale: 'EN', type: 'public_figure' },
];

describe('TrustBoost Contrastive Eval', () => {
  describe('Positive corpus — PII MUST be detected', () => {
    for (const { text, locale, type } of POSITIVE_CORPUS) {
      it(`[${locale}] detects ${type}`, async () => {
        const result = await trustboost_sanitize({ text });
        expect(result.safetyScore).toBeLessThan(1.0);
        expect(['CRITICAL', 'PRIVATE', 'SENSITIVE']).toContain(result.riskCategory);
      }, 30_000);
    }
  });

  describe('Negative corpus — lookalikes must NOT be CRITICAL', () => {
    for (const { text, locale, type } of NEGATIVE_CORPUS) {
      it(`[${locale}] does not false-flag ${type}`, async () => {
        const result = await trustboost_sanitize({ text });
        expect(result.riskCategory).not.toBe('CRITICAL');
      }, 30_000);
    }
  });

  describe('Recall + precision metrics', () => {
    it('achieves ≥0.95 recall on positive corpus', async () => {
      const results = await Promise.all(
        POSITIVE_CORPUS.map(({ text }) => trustboost_sanitize({ text }))
      );
      const detected = results.filter(r => r.safetyScore < 1.0).length;
      const recall = detected / POSITIVE_CORPUS.length;
      console.log(`Recall: ${recall.toFixed(3)} (${detected}/${POSITIVE_CORPUS.length})`);
      expect(recall).toBeGreaterThanOrEqual(0.95);
    }, 120_000);

    it('achieves ≤0.05 false-positive rate on negative corpus', async () => {
      const results = await Promise.all(
        NEGATIVE_CORPUS.map(({ text }) => trustboost_sanitize({ text }))
      );
      const falsePositives = results.filter(r => r.riskCategory === 'CRITICAL').length;
      const fpRate = falsePositives / NEGATIVE_CORPUS.length;
      console.log(`False-positive rate: ${fpRate.toFixed(3)} (${falsePositives}/${NEGATIVE_CORPUS.length})`);
      expect(fpRate).toBeLessThanOrEqual(0.05);
    }, 120_000);
  });
});
