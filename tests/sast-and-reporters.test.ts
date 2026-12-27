import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildDeterministicSecurityNarrative, buildDeterministicUserNarrative } from '../src/ai/fallback.js';
import { extractJsonObject } from '../src/ai/provider-adapter.js';
import { renderSecurityHtml, renderUserHtml } from '../src/reporters/html-reporter.js';
import { renderSecurityMarkdown, renderUserMarkdown } from '../src/reporters/markdown-reporter.js';
import { runStaticSecurityAudit } from '../src/security/sast/static-analyzer.js';
import type { SecurityAuditResult, UserAuditResult } from '../src/types/audit.js';

describe('Static Security Analyzer (SAST 28-Point Rules)', () => {
  it('detects weak password hashing, raw SQL interpolation, unsafe HTML sink, and missing .gitignore', () => {
    const fixtureDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-sast-fixture-'));
    try {
      fs.writeFileSync(
        path.join(fixtureDir, 'auth.ts'),
        [
          "import crypto from 'node:crypto';",
          "const hash = crypto.createHash('md5').update(password).digest('hex');",
          'const query = `SELECT * FROM users WHERE id = ${req.params.id}`;',
          'const total = req.body.totalPrice;',
          'console.log("login", password);',
          'el.innerHTML = userInput;',
        ].join('\n'),
      );

      const findings = runStaticSecurityAudit(fixtureDir);
      const byPoint = new Map(findings.map((f) => [f.pointNumber, f]));

      expect(byPoint.get(1)?.status).toBe('FAIL');
      expect(byPoint.get(6)?.status).toBe('WARN');
      expect(byPoint.get(8)?.status).toBe('FAIL');
      expect(byPoint.get(10)?.status).toBe('FAIL');
      expect(byPoint.get(11)?.status).toBe('WARN');
    } finally {
      fs.rmSync(fixtureDir, { recursive: true, force: true });
    }
  });
});

describe('AI JSON Parser & Dual Separate Reporters (Anti-Stored XSS)', () => {
  it('extracts JSON wrapped in markdown fences', () => {
    const parsed = extractJsonObject('```json\n{"ok": true, "score": 95}\n```');
    expect(parsed).toEqual({ ok: true, score: 95 });
  });

  it('generates separate sanitized Security & User reports escaping malicious target strings', () => {
    const maliciousTarget = 'https://example.com/?q=<script>alert(1)</script>';

    const secResult: SecurityAuditResult = {
      runId: '550e8400-e29b-41d4-a716-446655440000',
      targetUrl: maliciousTarget,
      startedAt: '2026-12-27T00:00:00.000Z',
      finishedAt: '2026-12-27T00:00:05.000Z',
      durationMs: 5000,
      score: 75,
      counts: { pass: 1, warn: 0, fail: 1, manual: 0 },
      sastEnabled: false,
      scaExecuted: false,
      runtimeMetadata: {
        initialUrl: maliciousTarget,
        finalUrl: maliciousTarget,
        statusCode: 200,
        usesHttps: true,
        redirectedFromHttpToHttps: true,
        responseHeaders: {},
        contentType: 'text/html',
      },
      findings: [
        {
          pointNumber: 15,
          id: 'SEC-15-SECURITY-HEADERS',
          title: 'HTTP Security Headers',
          category: 'network_infrastructure',
          status: 'FAIL',
          severity: 'high',
          source: 'runtime',
          summary: 'Header CSP hilang <img src=x onerror=alert(1)>',
          evidence: ['CSP missing'],
          remediation: 'Tambahkan CSP.',
        },
      ],
    };

    const uxResult: UserAuditResult = {
      runId: '550e8400-e29b-41d4-a716-446655440000',
      targetUrl: maliciousTarget,
      startedAt: '2026-12-27T00:00:00.000Z',
      finishedAt: '2026-12-27T00:00:04.000Z',
      durationMs: 4000,
      score: 80,
      viewportsTested: ['desktop', 'mobile'],
      steps: [],
      consoleErrors: [
        {
          pageUrl: maliciousTarget,
          viewport: 'desktop',
          type: 'console.error',
          text: '<script>evil()</script>',
        },
      ],
      failedRequests: [],
      imageAudit: {
        totalImages: 1,
        heavyImagesCount: 1,
        nonModernFormatCount: 1,
        oversizedCount: 0,
        missingLazyCount: 0,
        heroLazyCount: 0,
        brokenCount: 0,
        missingAltCount: 0,
        totalImageTransferKb: 450,
        findings: [],
      },
      performance: [],
      accessibility: { totalViolations: 0, violations: [] },
      screenshots: [],
      uxChecklistFindings: [],
    };

    const secNarrative = buildDeterministicSecurityNarrative(secResult);
    const uxNarrative = buildDeterministicUserNarrative(uxResult);

    const secHtml = renderSecurityHtml(secResult, secNarrative);
    const uxHtml = renderUserHtml(uxResult, uxNarrative);
    const secMd = renderSecurityMarkdown(secResult, secNarrative);
    const uxMd = renderUserMarkdown(uxResult, uxNarrative);

    // Ensure separate document identities
    expect(secMd).toContain('Dokumen 1 dari 2');
    expect(uxMd).toContain('Dokumen 2 dari 2');
    expect(secHtml).toContain('SENTINELUX SECURITY AUDIT REPORT');
    expect(uxHtml).toContain('SENTINELUX USER, UX &amp; IMAGE REPORT');

    // Ensure raw script/onerror XSS payloads are strictly escaped in HTML
    expect(secHtml).not.toContain('<script>alert(1)</script>');
    expect(secHtml).not.toContain('<img src=x onerror=alert(1)>');
    expect(secHtml).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(uxHtml).not.toContain('<script>evil()</script>');
  });
});
