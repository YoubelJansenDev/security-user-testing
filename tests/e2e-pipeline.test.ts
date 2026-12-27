import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { executeAuditPipeline, renderExistingRun } from '../src/orchestrator/index.js';
import { resolveAuditConfig } from '../src/utils/config-schema.js';

// Generate a valid large (>220 KB) uncompressed PNG-like buffer? Even better:
// Build a valid minimal 1x1 PNG padded with a harmless PNG tEXt/iTXt chunk or raw PNG header?
// Wait: browsers validate PNG CRC/chunks! So let's generate a 100% valid large PNG (e.g. 800x600 solid PNG or 1x1 PNG with valid CRC tEXt chunk) using Node's built-in zlib!
import zlib from 'node:zlib';

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i]!;
    for (let k = 0; k < 8; k += 1) {
      c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type: string, data: Buffer): Buffer {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function createValidPng(width: number, height: number, extraPaddingKb = 0): Buffer {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 2; // RGB
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const rowLen = 1 + width * 3;
  const raw = Buffer.alloc(rowLen * height, 180);
  for (let y = 0; y < height; y += 1) {
    raw[y * rowLen] = 0; // filter type None
  }
  const idat = zlib.deflateSync(raw);

  const chunks: Buffer[] = [sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat)];
  if (extraPaddingKb > 0) {
    const padText = Buffer.concat([
      Buffer.from('Comment\0', 'ascii'),
      Buffer.alloc(extraPaddingKb * 1024, 65),
    ]);
    chunks.push(pngChunk('tEXt', padText));
  }
  chunks.push(pngChunk('IEND', Buffer.alloc(0)));
  return Buffer.concat(chunks);
}

describe('End-to-End Audit Pipeline (Mock Local App)', () => {
  let server: http.Server;
  let baseUrl = '';
  let tempReportsDir = '';
  let tempSourceDir = '';

  const heavyOversizedPng = createValidPng(900, 600, 240); // > 240 KB PNG, 900x600 natural
  const smallHeroPng = createValidPng(400, 200, 10);

  beforeAll(async () => {
    tempReportsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-e2e-reports-'));
    tempSourceDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-e2e-src-'));

    fs.writeFileSync(path.join(tempSourceDir, '.gitignore'), '.env\n*.pem\n*.key\n');
    fs.writeFileSync(
      path.join(tempSourceDir, 'server.ts'),
      "import bcrypt from 'bcryptjs';\nimport rateLimit from 'express-rate-limit';\nimport { z } from 'zod';\nexport const ok = Boolean(bcrypt && rateLimit && z);\n",
    );

    server = http.createServer((req, res) => {
      const reqPath = (req.url ?? '/').split('?')[0];

      if (reqPath === '/hero.png') {
        res.writeHead(200, { 'Content-Type': 'image/png', 'Content-Length': String(smallHeroPng.length) });
        res.end(smallHeroPng);
        return;
      }

      if (reqPath === '/heavy-below.png') {
        res.writeHead(200, {
          'Content-Type': 'image/png',
          'Content-Length': String(heavyOversizedPng.length),
        });
        res.end(heavyOversizedPng);
        return;
      }

      if (reqPath === '/api/me') {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }

      if (reqPath === '/api/auth/login' && req.method === 'POST') {
        res.writeHead(400, {
          'Content-Type': 'application/json',
          'X-RateLimit-Limit': '5',
        });
        res.end(JSON.stringify({ error: 'Email tidak valid' }));
        return;
      }

      if (reqPath === '/about') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end('<!doctype html><html lang="id"><head><title>Tentang</title></head><body><main><h1>Tentang Aplikasi</h1><p>Halaman informasi.</p></main></body></html>');
        return;
      }

      if (reqPath === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
        });
        res.end(`<!doctype html>
<html lang="id">
<head><title>Demo Target App</title></head>
<body style="margin:0;font-family:sans-serif;">
  <main>
    <h1>Demo Target App</h1>
    <a href="/about">Tentang</a>
    <img src="/hero.png" alt="Hero" loading="lazy" style="width:400px;height:200px;display:block;" />
    <div style="height:1400px;">Spacer konten panjang</div>
    <img src="/heavy-below.png" style="width:300px;height:200px;display:block;" />
  </main>
</body>
</html>`);
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not Found');
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind local mock server');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    fs.rmSync(tempReportsDir, { recursive: true, force: true });
    fs.rmSync(tempSourceDir, { recursive: true, force: true });
  });

  it('executes full Security 28-point + Playwright User/Image audit and exports separate MD/HTML/PDF reports', async () => {
    const config = resolveAuditConfig(undefined, {
      targetUrl: baseUrl,
      sourceDir: tempSourceDir,
      mode: 'all',
      aiMode: 'agent',
      allowLocalTargets: true,
      viewports: ['desktop'],
      reportsDir: tempReportsDir,
      apiEndpoints: [
        { name: 'Profile', path: '/api/me', method: 'GET', requiresAuth: true },
        {
          name: 'Login',
          path: '/api/auth/login',
          method: 'POST',
          requiresAuth: false,
          isAuthEndpoint: true,
          testInvalidPayload: { email: 'bad', password: '' },
        },
      ],
    });

    const outcome = await executeAuditPipeline(config);

    // Track 1: Security 28-point matrix assertions
    expect(outcome.securityResult).toBeDefined();
    expect(outcome.securityResult!.findings).toHaveLength(28);
    const byPoint = new Map(outcome.securityResult!.findings.map((f) => [f.pointNumber, f]));
    expect(byPoint.get(2)?.status).toBe('PASS'); // X-RateLimit-Limit header detected
    expect(byPoint.get(5)?.status).toBe('PASS'); // /api/me returned 401
    expect(byPoint.get(7)?.status).toBe('PASS'); // /api/auth/login returned 400
    expect(byPoint.get(15)?.status).toBe('FAIL'); // Missing CSP & X-Frame-Options
    expect(byPoint.get(21)?.status).toBe('FAIL'); // Heavy PNG image detected
    expect(byPoint.get(22)?.status).toBe('FAIL'); // Hero image wrongly using loading="lazy"

    // Track 2: User & Image audit assertions
    expect(outcome.userResult).toBeDefined();
    const img = outcome.userResult!.imageAudit;
    expect(img.totalImages).toBeGreaterThanOrEqual(2);
    expect(img.heavyImagesCount).toBeGreaterThanOrEqual(1);
    expect(img.nonModernFormatCount).toBeGreaterThanOrEqual(1);
    expect(img.oversizedCount).toBeGreaterThanOrEqual(1);
    expect(img.heroLazyCount).toBeGreaterThanOrEqual(1);
    expect(img.missingLazyCount).toBeGreaterThanOrEqual(1);
    expect(img.missingAltCount).toBeGreaterThanOrEqual(1);
    expect(outcome.userResult!.screenshots.length).toBeGreaterThanOrEqual(1);
    expect(outcome.userResult!.screenshots[0]!.mimeType).toBe('image/webp');

    // Separate dual report files (.md, .html, .pdf)
    const secPaths = outcome.artifacts.securityReportPaths!;
    const uxPaths = outcome.artifacts.userReportPaths!;
    expect(fs.existsSync(secPaths.md)).toBe(true);
    expect(fs.existsSync(secPaths.html)).toBe(true);
    expect(fs.existsSync(secPaths.pdf!)).toBe(true);
    expect(fs.statSync(secPaths.pdf!).size).toBeGreaterThan(1000);

    expect(fs.existsSync(uxPaths.md)).toBe(true);
    expect(fs.existsSync(uxPaths.html)).toBe(true);
    expect(fs.existsSync(uxPaths.pdf!)).toBe(true);
    expect(fs.statSync(uxPaths.pdf!).size).toBeGreaterThan(1000);

    // Agent mode prompts generated & re-render flow works with custom agent analysis JSON
    expect(fs.existsSync(outcome.artifacts.agentPromptPaths!.securityPrompt!)).toBe(true);
    expect(fs.existsSync(outcome.artifacts.agentPromptPaths!.userPrompt!)).toBe(true);

    fs.writeFileSync(
      path.join(outcome.artifacts.rawDir, 'security-ai-analysis.json'),
      JSON.stringify({
        generatedBy: 'agent',
        executiveSummary: 'Analisis khusus dari AI Agent untuk Dokumen Keamanan.',
        whatIsGood: ['Endpoint privat mengembalikan 401'],
        whatIsLackingOrRisky: [
          {
            title: 'Security Headers Kurang',
            severity: 'high',
            detail: 'CSP belum terpasang.',
            recommendation: 'Tambahkan CSP.',
          },
        ],
        manualVerificationNotes: ['Cek jadwal backup DB produksi.'],
        prioritizedActionPlan: ['Pasang Helmet security headers.'],
      }),
    );

    const rerendered = await renderExistingRun({
      runId: outcome.runId,
      reportsDir: tempReportsDir,
    });
    const updatedSecMd = fs.readFileSync(rerendered.securityReportPaths!.md, 'utf-8');
    expect(updatedSecMd).toContain('Analisis khusus dari AI Agent untuk Dokumen Keamanan.');
  }, 60_000);
});
