import { afterEach, describe, expect, it, vi } from 'vitest';
import { generateSecurityAiNarrative } from '../src/ai/provider-adapter.js';
import type { SecurityAuditResult } from '../src/types/audit.js';

const MOCK_SEC_RESULT: SecurityAuditResult = {
  runId: '550e8400-e29b-41d4-a716-446655440000',
  targetUrl: 'https://staging.example.com',
  startedAt: '2026-12-27T00:00:00.000Z',
  finishedAt: '2026-12-27T00:00:02.000Z',
  durationMs: 2000,
  score: 90,
  counts: { pass: 9, warn: 1, fail: 0, manual: 18 },
  sastEnabled: false,
  scaExecuted: false,
  runtimeMetadata: {
    initialUrl: 'https://staging.example.com',
    finalUrl: 'https://staging.example.com/',
    statusCode: 200,
    usesHttps: true,
    redirectedFromHttpToHttps: true,
    responseHeaders: {},
    contentType: 'text/html',
  },
  findings: [],
};

const VALID_NARRATIVE_JSON = JSON.stringify({
  generatedBy: 'test',
  executiveSummary: 'Kondisi keamanan baik.',
  whatIsGood: ['HTTPS aktif'],
  whatIsLackingOrRisky: [],
  manualVerificationNotes: ['Cek backup database'],
  prioritizedActionPlan: ['Lengkapi CSP'],
});

describe('Multi-Provider AI Adapter', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('falls back deterministically when API key is missing', async () => {
    const out = await generateSecurityAiNarrative(MOCK_SEC_RESULT, {
      provider: 'gemini',
      env: {},
    });
    expect(out.narrative.generatedBy).toBe('deterministic-fallback');
    expect(out.fallbackReason).toContain('GEMINI_API_KEY');
  });

  it('calls Gemini API with x-goog-api-key header (never in URL) and parses JSON', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: VALID_NARRATIVE_JSON }] } }],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    );

    const out = await generateSecurityAiNarrative(MOCK_SEC_RESULT, {
      provider: 'gemini',
      model: 'gemini-2.5-flash',
      env: { GEMINI_API_KEY: 'test-gemini-key' },
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [calledUrl, init] = fetchSpy.mock.calls[0]!;
    expect(String(calledUrl)).not.toContain('test-gemini-key');
    expect((init?.headers as Record<string, string>)['x-goog-api-key']).toBe('test-gemini-key');
    expect(out.narrative.generatedBy).toBe('gemini:gemini-2.5-flash');
    expect(out.fallbackReason).toBeUndefined();
  });

  it('calls OpenAI API cleanly and falls back on HTTP 500', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('Internal Error', { status: 500 }),
    );

    const out = await generateSecurityAiNarrative(MOCK_SEC_RESULT, {
      provider: 'openai',
      env: { OPENAI_API_KEY: 'test-openai-key' },
    });

    expect(out.narrative.generatedBy).toBe('deterministic-fallback');
    expect(out.fallbackReason).toContain('HTTP 500');
  });
});
