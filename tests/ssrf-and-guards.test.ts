import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { escapeHtml, safeHref } from '../src/utils/html-sanitize.js';
import { assertValidRunId, resolveSafeRunDir, resolveSafeSourceDir } from '../src/utils/path-guard.js';
import { redactHeaders, redactText } from '../src/utils/redact.js';
import { validateTargetUrl } from '../src/utils/ssrf-guard.js';

describe('SSRF Guard (validateTargetUrl)', () => {
  it('blocks non-http(s) protocols', async () => {
    const res = await validateTargetUrl('file:///etc/passwd', {
      allowLocalTargets: true,
      resolveDns: false,
    });
    expect(res.valid).toBe(false);
  });

  it('always blocks cloud metadata IP even when allowLocalTargets is true', async () => {
    const awsMeta = await validateTargetUrl('http://169.254.169.254/latest/meta-data/', {
      allowLocalTargets: true,
      resolveDns: false,
    });
    expect(awsMeta.valid).toBe(false);

    const gcpMeta = await validateTargetUrl('http://metadata.google.internal/computeMetadata/v1/', {
      allowLocalTargets: true,
      resolveDns: false,
    });
    expect(gcpMeta.valid).toBe(false);
  });

  it('blocks localhost & private IPs when allowLocalTargets is false', async () => {
    const local = await validateTargetUrl('http://localhost:3000', {
      allowLocalTargets: false,
      resolveDns: false,
    });
    const priv = await validateTargetUrl('http://192.168.1.10/api', {
      allowLocalTargets: false,
      resolveDns: false,
    });
    expect(local.valid).toBe(false);
    expect(priv.valid).toBe(false);
  });

  it('allows localhost when allowLocalTargets is true', async () => {
    const local = await validateTargetUrl('http://127.0.0.1:4000/app', {
      allowLocalTargets: true,
      resolveDns: false,
    });
    expect(local.valid).toBe(true);
  });

  it('blocks URLs containing embedded credentials', async () => {
    const res = await validateTargetUrl('https://user:secret@example.com', {
      allowLocalTargets: false,
      resolveDns: false,
    });
    expect(res.valid).toBe(false);
  });
});

describe('Path Guard', () => {
  it('validates UUID v4 runIds and rejects traversal attempts', () => {
    const validId = '550e8400-e29b-41d4-a716-446655440000';
    expect(assertValidRunId(validId)).toBe(validId);
    expect(() => assertValidRunId('../etc/passwd')).toThrow();
    expect(() => resolveSafeRunDir('./reports', '../../outside')).toThrow();
  });

  it('enforces ALLOWED_SAST_ROOT boundary', () => {
    const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-sast-root-'));
    const childDir = path.join(rootDir, 'app');
    fs.mkdirSync(childDir);
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-sast-outside-'));

    try {
      expect(resolveSafeSourceDir(childDir, rootDir)).toBe(fs.realpathSync(childDir));
      expect(() => resolveSafeSourceDir(outsideDir, rootDir)).toThrow();
    } finally {
      fs.rmSync(rootDir, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });
});

describe('Log Redaction & HTML Sanitizer', () => {
  it('redacts API keys, JWTs, Bearer tokens, and custom secrets', () => {
    const sample =
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF1234567890 key=AIzaSyDummyKey1234567890123456789012345 myPass=SuperSecret99';
    const clean = redactText(sample, ['SuperSecret99']);
    expect(clean).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(clean).not.toContain('AIzaSyDummyKey');
    expect(clean).not.toContain('SuperSecret99');
  });

  it('redacts sensitive cookie value while preserving security flags', () => {
    const redacted = redactHeaders({
      'set-cookie': 'session_id=topsecretvalue123; HttpOnly; Secure; SameSite=Strict',
      authorization: 'Bearer secret-token',
    });
    expect(redacted['set-cookie']).toContain('HttpOnly');
    expect(redacted['set-cookie']).not.toContain('topsecretvalue123');
    expect(redacted.authorization).toBe('[REDACTED_HEADER]');
  });

  it('escapes XSS payloads and rejects javascript: URLs', () => {
    const escaped = escapeHtml('<script>alert("xss")</script>');
    expect(escaped).toBe('&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;');
    expect(safeHref('javascript:alert(1)')).toBe('#');
    expect(safeHref('https://example.com/path')).toBe('https://example.com/path');
  });
});
