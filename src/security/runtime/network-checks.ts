import type { ChecklistFinding, RuntimeMetadata } from '../../types/audit.js';
import { safeFetch, type SafeFetchResponse } from '../../utils/http-client.js';
import { redactHeaders } from '../../utils/redact.js';
import { CHECKLIST_28_CATALOG } from '../checklist-28.js';

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

export interface NetworkCheckOutput {
  baseResponse: SafeFetchResponse;
  runtimeMetadata: RuntimeMetadata;
  findings: ChecklistFinding[];
}

export async function runNetworkAndHeaderChecks(
  targetUrl: string,
  allowLocalTargets: boolean,
): Promise<NetworkCheckOutput> {
  const baseResponse = await safeFetch(targetUrl, {
    allowLocalTargets,
    timeoutMs: 10000,
  });

  const finalParsed = new URL(baseResponse.url);
  const usesHttps = finalParsed.protocol === 'https:';

  // Point #13: HTTPS & Automatic HTTP->HTTPS redirect
  let redirectedFromHttpToHttps: boolean | null = null;
  const httpsEvidence: string[] = [
    `URL akhir: ${baseResponse.url} (HTTP ${baseResponse.status})`,
  ];

  if (usesHttps) {
    const httpProbeUrl = `http://${finalParsed.host}${finalParsed.pathname}`;
    try {
      const httpProbe = await safeFetch(httpProbeUrl, {
        allowLocalTargets,
        timeoutMs: 6000,
        maxRedirects: 5,
      });
      redirectedFromHttpToHttps = new URL(httpProbe.url).protocol === 'https:';
      httpsEvidence.push(
        redirectedFromHttpToHttps
          ? `Probe HTTP (${httpProbeUrl}) otomatis dialihkan ke HTTPS (${httpProbe.url}).`
          : `Probe HTTP (${httpProbeUrl}) tidak mengalihkan ke HTTPS (tetap di ${httpProbe.url}).`,
      );
    } catch {
      httpsEvidence.push(
        'Port HTTP (80) tidak merespons atau diblokir — redirect HTTP->HTTPS perlu diverifikasi pada konfigurasi proxy/CDN.',
      );
    }
  }

  const def13 = getDef(13);
  const point13: ChecklistFinding = {
    pointNumber: 13,
    id: def13.id,
    title: def13.title,
    category: def13.category,
    source: 'runtime',
    status: !usesHttps
      ? allowLocalTargets && (finalParsed.hostname === 'localhost' || finalParsed.hostname === '127.0.0.1')
        ? 'WARN'
        : 'FAIL'
      : redirectedFromHttpToHttps === false
        ? 'WARN'
        : 'PASS',
    severity: !usesHttps ? (allowLocalTargets ? 'medium' : 'high') : redirectedFromHttpToHttps === false ? 'medium' : 'info',
    summary: !usesHttps
      ? 'Aplikasi tidak menggunakan HTTPS pada URL target.'
      : redirectedFromHttpToHttps === false
        ? 'HTTPS aktif, tetapi permintaan HTTP belum otomatis dialihkan ke HTTPS.'
        : 'HTTPS aktif dengan baik pada URL target.',
    evidence: httpsEvidence,
    remediation: def13.defaultRemediation,
  };

  // Point #15: HTTP Security Headers
  const headers = baseResponse.headers;
  const csp = headers['content-security-policy'];
  const hsts = headers['strict-transport-security'];
  const xfo = headers['x-frame-options'];
  const xcto = headers['x-content-type-options'];
  const referrerPolicy = headers['referrer-policy'];

  const missingHeaders: string[] = [];
  const presentHeaders: string[] = [];

  if (csp) {
    presentHeaders.push(`Content-Security-Policy: ${csp.slice(0, 140)}`);
  } else {
    missingHeaders.push('Content-Security-Policy (CSP)');
  }

  if (hsts) {
    presentHeaders.push(`Strict-Transport-Security: ${hsts}`);
  } else if (usesHttps) {
    missingHeaders.push('Strict-Transport-Security (HSTS)');
  }

  const hasFrameProtection = Boolean(xfo) || Boolean(csp && /frame-ancestors/i.test(csp));
  if (xfo) {
    presentHeaders.push(`X-Frame-Options: ${xfo}`);
  } else if (hasFrameProtection) {
    presentHeaders.push('Proteksi clickjacking via CSP frame-ancestors');
  } else {
    missingHeaders.push('X-Frame-Options (atau CSP frame-ancestors)');
  }

  if (xcto && xcto.toLowerCase().includes('nosniff')) {
    presentHeaders.push(`X-Content-Type-Options: ${xcto}`);
  } else {
    missingHeaders.push('X-Content-Type-Options: nosniff');
  }

  if (referrerPolicy) {
    presentHeaders.push(`Referrer-Policy: ${referrerPolicy}`);
  }

  const def15 = getDef(15);
  const point15: ChecklistFinding = {
    pointNumber: 15,
    id: def15.id,
    title: def15.title,
    category: def15.category,
    source: 'runtime',
    status:
      missingHeaders.length === 0
        ? 'PASS'
        : missingHeaders.length >= 3
          ? 'FAIL'
          : 'WARN',
    severity: missingHeaders.length >= 3 ? 'high' : missingHeaders.length > 0 ? 'medium' : 'info',
    summary:
      missingHeaders.length === 0
        ? 'Seluruh HTTP Security Headers utama (CSP, HSTS, X-Frame-Options/frame-ancestors, X-Content-Type-Options) sudah terpasang.'
        : `Ditemukan ${missingHeaders.length} HTTP Security Header utama yang belum terpasang: ${missingHeaders.join(', ')}.`,
    evidence: [
      ...presentHeaders.map((h) => `Terpasang -> ${h}`),
      ...missingHeaders.map((h) => `Tidak ditemukan -> ${h}`),
    ],
    remediation: def15.defaultRemediation,
  };

  // Point #14: CORS Policy Check (passive probe with untrusted origin header)
  const untrustedOrigin = 'https://untrusted-audit-check.invalid';
  let corsStatus: ChecklistFinding['status'] = 'PASS';
  let corsSeverity: ChecklistFinding['severity'] = 'info';
  let corsSummary = 'Tidak ditemukan kebijakan CORS permisif berisiko pada endpoint utama.';
  const corsEvidence: string[] = [];

  try {
    const corsProbe = await safeFetch(baseResponse.url, {
      allowLocalTargets,
      timeoutMs: 6000,
      headers: { Origin: untrustedOrigin },
    });
    const acao = corsProbe.headers['access-control-allow-origin'];
    const acac = corsProbe.headers['access-control-allow-credentials'];

    if (acao) {
      corsEvidence.push(`Access-Control-Allow-Origin: ${acao}`);
    } else {
      corsEvidence.push('Header Access-Control-Allow-Origin tidak dipantulkan untuk origin tak dikenal.');
    }
    if (acac) {
      corsEvidence.push(`Access-Control-Allow-Credentials: ${acac}`);
    }

    if (acao === untrustedOrigin && acac?.toLowerCase() === 'true') {
      corsStatus = 'FAIL';
      corsSeverity = 'critical';
      corsSummary =
        'Server memantulkan Origin sembarangan bersama Access-Control-Allow-Credentials: true (risiko kebocoran data lintas-origin).';
    } else if (acao === untrustedOrigin) {
      corsStatus = 'WARN';
      corsSeverity = 'medium';
      corsSummary = 'Server memantulkan header Origin tak dikenal pada Access-Control-Allow-Origin.';
    } else if (acao === '*' && acac?.toLowerCase() === 'true') {
      corsStatus = 'FAIL';
      corsSeverity = 'high';
      corsSummary = 'Konfigurasi CORS menggunakan wildcard "*" bersama Allow-Credentials: true.';
    } else if (acao === '*') {
      corsStatus = 'WARN';
      corsSeverity = 'low';
      corsSummary =
        'CORS menggunakan wildcard "*". Pastikan hanya dipakai pada aset/API publik tanpa autentikasi dan tetap validasi token di server.';
    }
  } catch (err) {
    corsStatus = 'MANUAL_CHECK';
    corsSeverity = 'info';
    corsSummary = `Probe CORS tidak dapat diselesaikan: ${err instanceof Error ? err.message : String(err)}`;
  }

  const def14 = getDef(14);
  const point14: ChecklistFinding = {
    pointNumber: 14,
    id: def14.id,
    title: def14.title,
    category: def14.category,
    source: 'runtime',
    status: corsStatus,
    severity: corsSeverity,
    summary: corsSummary,
    evidence: corsEvidence,
    remediation: def14.defaultRemediation,
  };

  // Point #18: Directory Listing check on common static prefixes
  const dirPaths = ['/assets/', '/static/', '/uploads/', '/images/'];
  const exposedDirs: string[] = [];
  const checkedDirs: string[] = [];

  for (const dirPath of dirPaths) {
    const probeUrl = new URL(dirPath, finalParsed.origin).toString();
    try {
      const res = await safeFetch(probeUrl, {
        allowLocalTargets,
        timeoutMs: 5000,
        maxBodyBytes: 64_000,
      });
      checkedDirs.push(`${dirPath} -> HTTP ${res.status}`);
      if (
        res.status === 200 &&
        (/<title>\s*Index of\s+/i.test(res.bodyText) ||
          /Directory listing for\s+/i.test(res.bodyText) ||
          /Parent Directory/i.test(res.bodyText))
      ) {
        exposedDirs.push(probeUrl);
      }
    } catch {
      // Ignore timeouts on optional static paths
    }
  }

  const def18 = getDef(18);
  const point18: ChecklistFinding = {
    pointNumber: 18,
    id: def18.id,
    title: def18.title,
    category: def18.category,
    source: 'runtime',
    status: exposedDirs.length > 0 ? 'FAIL' : 'PASS',
    severity: exposedDirs.length > 0 ? 'high' : 'info',
    summary:
      exposedDirs.length > 0
        ? `Directory listing terdeteksi aktif pada: ${exposedDirs.join(', ')}.`
        : 'Tidak terdeteksi directory listing aktif pada folder statis umum (/assets/, /static/, /uploads/, /images/).',
    evidence: exposedDirs.length > 0 ? exposedDirs : checkedDirs,
    remediation: def18.defaultRemediation,
  };

  const runtimeMetadata: RuntimeMetadata = {
    initialUrl: targetUrl,
    finalUrl: baseResponse.url,
    statusCode: baseResponse.status,
    usesHttps,
    redirectedFromHttpToHttps,
    responseHeaders: redactHeaders(baseResponse.headers),
    contentType: baseResponse.headers['content-type'] ?? 'unknown',
  };

  return {
    baseResponse,
    runtimeMetadata,
    findings: [point13, point14, point15, point18],
  };
}
