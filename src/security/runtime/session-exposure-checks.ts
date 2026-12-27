import type { ChecklistFinding } from '../../types/audit.js';
import { safeFetch, type SafeFetchResponse } from '../../utils/http-client.js';
import { redactText } from '../../utils/redact.js';
import { CHECKLIST_28_CATALOG } from '../checklist-28.js';

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

const FRONTEND_SECRET_REGEXES: Array<{ label: string; regex: RegExp }> = [
  { label: 'Google/Gemini API Key (AIza...)', regex: /AIza[0-9A-Za-z\-_]{35}/ },
  { label: 'OpenAI/Anthropic Secret Key (sk-...)', regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{24,}/ },
  { label: 'AWS Access Key ID (AKIA...)', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Stripe Secret Key (sk_live/test)', regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { label: 'GitHub Personal Token (ghp_...)', regex: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { label: 'Private Key Block', regex: /-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/ },
];

const STACK_TRACE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Node.js/JS Stack Trace', regex: /\bat\s+[\w.$<>]+\s+\((?:\/|[A-Za-z]:\\)[^)]+:\d+:\d+\)/ },
  { label: 'Python Traceback', regex: /Traceback \(most recent call last\):/ },
  { label: 'PHP Fatal/Stack Trace', regex: /Fatal error:.*on line \d+|Stack trace:\s*#0 /i },
  { label: 'Java/Spring Exception Trace', regex: /\b(?:java|org\.springframework)\.[A-Za-z0-9_.]+Exception\b/ },
  { label: 'Debug Mode Exposure', regex: /APP_DEBUG\s*=\s*true|Werkzeug Debugger|Laravel Ignition|Whoops! There was an error/i },
];

export async function runSessionAndExposureChecks(
  baseResponse: SafeFetchResponse,
  allowLocalTargets: boolean,
): Promise<ChecklistFinding[]> {
  const origin = new URL(baseResponse.url).origin;
  const usesHttps = new URL(baseResponse.url).protocol === 'https:';
  const findings: ChecklistFinding[] = [];

  // Point #3: Cookie Security Flags & CSRF Signals
  const def3 = getDef(3);
  if (baseResponse.setCookies.length === 0) {
    findings.push({
      pointNumber: 3,
      id: def3.id,
      title: def3.title,
      category: def3.category,
      source: 'runtime',
      status: 'MANUAL_CHECK',
      severity: 'info',
      summary:
        'Halaman awal tidak mengirim header Set-Cookie. Cookie sesi dan proteksi CSRF perlu diverifikasi saat alur login/aksi POST aktif.',
      evidence: ['Tidak ada header Set-Cookie pada respons awal.'],
      remediation: def3.defaultRemediation,
    });
  } else {
    const cookieIssues: string[] = [];
    const cookieEvidence: string[] = [];

    for (const rawCookie of baseResponse.setCookies) {
      const namePart = rawCookie.split('=')[0]?.trim() ?? 'unknown';
      const lower = rawCookie.toLowerCase();
      const hasHttpOnly = lower.includes('httponly');
      const hasSecure = lower.includes('secure');
      const hasSameSite = /samesite\s*=\s*(strict|lax)/i.test(rawCookie);

      cookieEvidence.push(
        `Cookie "${namePart}": HttpOnly=${hasHttpOnly}, Secure=${hasSecure}, SameSite(Lax/Strict)=${hasSameSite}`,
      );

      if (!hasHttpOnly) cookieIssues.push(`Cookie "${namePart}" tidak memiliki flag HttpOnly.`);
      if (usesHttps && !hasSecure) cookieIssues.push(`Cookie "${namePart}" tidak memiliki flag Secure.`);
      if (!hasSameSite) cookieIssues.push(`Cookie "${namePart}" belum memakai SameSite=Lax/Strict.`);
    }

    findings.push({
      pointNumber: 3,
      id: def3.id,
      title: def3.title,
      category: def3.category,
      source: 'runtime',
      status: cookieIssues.length === 0 ? 'PASS' : 'FAIL',
      severity: cookieIssues.length > 0 ? 'high' : 'info',
      summary:
        cookieIssues.length === 0
          ? 'Seluruh cookie yang dikirim telah menerapkan atribut HttpOnly, Secure, dan SameSite dengan baik.'
          : `Ditemukan ${cookieIssues.length} kekurangan atribut keamanan pada Set-Cookie.`,
      evidence: [...cookieEvidence, ...cookieIssues],
      remediation: def3.defaultRemediation,
    });
  }

  // Point #9: Frontend HTML & same-origin JS bundle secret scan
  const def9 = getDef(9);
  const leakedSecrets: string[] = [];
  const scannedSources: string[] = [`HTML (${baseResponse.url})`];

  const scanContentForSecrets = (sourceLabel: string, text: string) => {
    for (const pattern of FRONTEND_SECRET_REGEXES) {
      const match = text.match(pattern.regex);
      if (match) {
        leakedSecrets.push(
          `Potensi ${pattern.label} terdeteksi di ${sourceLabel} (cuplikan ter-redact: ${redactText(match[0])})`,
        );
      }
    }
  };

  scanContentForSecrets(baseResponse.url, baseResponse.bodyText);

  // Inspect up to 6 same-origin <script src="..."> bundles
  const scriptSrcMatches = [...baseResponse.bodyText.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)]
    .map((m) => m[1])
    .filter((s): s is string => Boolean(s))
    .slice(0, 6);

  for (const src of scriptSrcMatches) {
    try {
      const scriptUrl = new URL(src, baseResponse.url);
      if (scriptUrl.origin !== origin) continue;
      const scriptRes = await safeFetch(scriptUrl.toString(), {
        allowLocalTargets,
        timeoutMs: 6000,
        maxBodyBytes: 500_000,
      });
      if (scriptRes.status === 200) {
        scannedSources.push(scriptUrl.pathname);
        scanContentForSecrets(scriptUrl.pathname, scriptRes.bodyText);
      }
    } catch {
      // Ignore inaccessible scripts
    }
  }

  findings.push({
    pointNumber: 9,
    id: def9.id,
    title: def9.title,
    category: def9.category,
    source: 'runtime',
    status: leakedSecrets.length > 0 ? 'FAIL' : 'PASS',
    severity: leakedSecrets.length > 0 ? 'critical' : 'info',
    summary:
      leakedSecrets.length > 0
        ? `Terdeteksi ${leakedSecrets.length} potensi kebocoran API key/secret pada aset frontend!`
        : `Tidak ditemukan pola API key/secret bocor pada HTML dan ${Math.max(0, scannedSources.length - 1)} bundel JS yang dipindai.`,
    evidence: leakedSecrets.length > 0 ? leakedSecrets : [`Sumber dipindai: ${scannedSources.join(', ')}`],
    remediation: def9.defaultRemediation,
  });

  // Point #10: Public exposure check for sensitive files (.env, .git/HEAD, etc.)
  const def10 = getDef(10);
  const sensitiveProbes: Array<{
    path: string;
    validator: (body: string, contentType: string) => boolean;
  }> = [
    {
      path: '/.env',
      validator: (body, ct) =>
        !ct.includes('text/html') && /^[A-Z][A-Z0-9_]{2,}\s*=.+/m.test(body),
    },
    {
      path: '/.git/HEAD',
      validator: (body) => /^ref:\s*refs\/heads\//m.test(body.trim()),
    },
    {
      path: '/.env.production',
      validator: (body, ct) =>
        !ct.includes('text/html') && /^[A-Z][A-Z0-9_]{2,}\s*=.+/m.test(body),
    },
  ];

  const exposedFiles: string[] = [];
  const checkedSensitivePaths: string[] = [];

  for (const probe of sensitiveProbes) {
    const url = new URL(probe.path, origin).toString();
    try {
      const res = await safeFetch(url, {
        allowLocalTargets,
        timeoutMs: 5000,
        maxBodyBytes: 32_000,
      });
      const ct = res.headers['content-type'] ?? '';
      checkedSensitivePaths.push(`${probe.path} -> HTTP ${res.status}`);
      if (res.status === 200 && probe.validator(res.bodyText, ct)) {
        exposedFiles.push(`${url} dapat diunduh publik (HTTP 200)!`);
      }
    } catch {
      // Blocked/unreachable is safe
    }
  }

  findings.push({
    pointNumber: 10,
    id: def10.id,
    title: def10.title,
    category: def10.category,
    source: 'runtime',
    status: exposedFiles.length > 0 ? 'FAIL' : 'PASS',
    severity: exposedFiles.length > 0 ? 'critical' : 'info',
    summary:
      exposedFiles.length > 0
        ? `File rahasia terdeteksi dapat diakses langsung melalui URL publik!`
        : 'File rahasia umum (/.env, /.env.production, /.git/HEAD) tidak dapat diakses secara publik.',
    evidence: exposedFiles.length > 0 ? exposedFiles : checkedSensitivePaths,
    remediation: def10.defaultRemediation,
  });

  // Point #16 & #17: Error page stack trace & debug mode probe (non-destructive 404 probe)
  const errorProbeUrl = new URL('/__sentinel_nonexistent_route_check_404__', origin).toString();
  const stackTraceHits: string[] = [];
  const debugModeHits: string[] = [];
  const errorEvidence: string[] = [];

  try {
    const errRes = await safeFetch(errorProbeUrl, {
      allowLocalTargets,
      timeoutMs: 6000,
      maxBodyBytes: 64_000,
    });
    errorEvidence.push(`Probe 404 (${errorProbeUrl}) -> HTTP ${errRes.status}`);

    const xPoweredBy = errRes.headers['x-powered-by'] ?? baseResponse.headers['x-powered-by'];
    if (xPoweredBy) {
      errorEvidence.push(`Header X-Powered-By terekspos: ${xPoweredBy}`);
    }

    for (const pattern of STACK_TRACE_PATTERNS) {
      if (pattern.regex.test(errRes.bodyText) || pattern.regex.test(baseResponse.bodyText)) {
        if (pattern.label === 'Debug Mode Exposure') {
          debugModeHits.push(`${pattern.label} terdeteksi pada respons error/halaman.`);
        } else {
          stackTraceHits.push(`${pattern.label} terdeteksi pada respons error.`);
        }
      }
    }
  } catch (err) {
    errorEvidence.push(`Probe error gagal: ${err instanceof Error ? err.message : String(err)}`);
  }

  const def16 = getDef(16);
  findings.push({
    pointNumber: 16,
    id: def16.id,
    title: def16.title,
    category: def16.category,
    source: 'runtime',
    status: debugModeHits.length > 0 ? 'FAIL' : 'PASS',
    severity: debugModeHits.length > 0 ? 'high' : 'info',
    summary:
      debugModeHits.length > 0
        ? 'Indikasi mode debug produksi (debugger/APP_DEBUG) terdeteksi pada respons server.'
        : 'Tidak ditemukan indikasi halaman debug produksi pada pemeriksaan runtime.',
    evidence: debugModeHits.length > 0 ? debugModeHits : errorEvidence,
    remediation: def16.defaultRemediation,
  });

  const def17 = getDef(17);
  findings.push({
    pointNumber: 17,
    id: def17.id,
    title: def17.title,
    category: def17.category,
    source: 'runtime',
    status: stackTraceHits.length > 0 ? 'FAIL' : 'PASS',
    severity: stackTraceHits.length > 0 ? 'high' : 'info',
    summary:
      stackTraceHits.length > 0
        ? 'Stack trace internal server terdeteksi bocor ke respons browser.'
        : 'Tidak ditemukan kebocoran stack trace pada respons error yang diperiksa.',
    evidence: stackTraceHits.length > 0 ? stackTraceHits : errorEvidence,
    remediation: def17.defaultRemediation,
  });

  // Point #4: Non-destructive check for exposed common debug routes
  const debugRoutes = ['/debug', '/phpinfo.php', '/api/debug'];
  const exposedDebugRoutes: string[] = [];
  for (const route of debugRoutes) {
    const url = new URL(route, origin).toString();
    try {
      const res = await safeFetch(url, {
        allowLocalTargets,
        timeoutMs: 4000,
        maxBodyBytes: 16_000,
      });
      const ct = res.headers['content-type'] ?? '';
      if (
        res.status === 200 &&
        (ct.includes('application/json') || /phpinfo\(\)|debug info|environment variables/i.test(res.bodyText))
      ) {
        exposedDebugRoutes.push(`${route} merespons HTTP 200 (${ct})`);
      }
    } catch {
      // ignore
    }
  }

  const def4 = getDef(4);
  findings.push({
    pointNumber: 4,
    id: def4.id,
    title: def4.title,
    category: def4.category,
    source: 'runtime',
    status: exposedDebugRoutes.length > 0 ? 'FAIL' : 'MANUAL_CHECK',
    severity: exposedDebugRoutes.length > 0 ? 'high' : 'info',
    summary:
      exposedDebugRoutes.length > 0
        ? `Rute debug/pengujian terdeteksi aktif di publik: ${exposedDebugRoutes.join(', ')}.`
        : 'Rute debug umum tidak terbuka, namun penghapusan akun uji coba (dummy account) perlu verifikasi SAST/database.',
    evidence:
      exposedDebugRoutes.length > 0
        ? exposedDebugRoutes
        : ['Rute /debug, /phpinfo.php, /api/debug tidak mengembalikan konten debug.'],
    remediation: def4.defaultRemediation,
  });

  return findings;
}
