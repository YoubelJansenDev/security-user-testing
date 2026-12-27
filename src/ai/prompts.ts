import type { SecurityAuditResult, UserAuditResult } from '../types/audit.js';

const NARRATIVE_JSON_CONTRACT = `{
  "generatedBy": "string (nama model atau 'agent')",
  "executiveSummary": "string (ringkasan eksekutif 2-4 kalimat dalam Bahasa Indonesia yang jelas dan objektif)",
  "whatIsGood": ["string (poin hal yang sudah baik/aman/nyaman)"],
  "whatIsLackingOrRisky": [
    {
      "title": "string (judul masalah/celah singkat)",
      "severity": "critical | high | medium | low | info",
      "detail": "string (penjelasan teknis/dampak nyata)",
      "recommendation": "string (langkah perbaikan konkret)"
    }
  ],
  "manualVerificationNotes": ["string (item yang perlu dicek manual sebelum rilis)"],
  "prioritizedActionPlan": ["string (urutan aksi perbaikan paling prioritas)"]
}`;

export function buildSecurityAiPrompt(result: SecurityAuditResult): string {
  const compactFindings = result.findings.map((f) => ({
    pointNumber: f.pointNumber,
    id: f.id,
    title: f.title,
    status: f.status,
    severity: f.severity,
    source: f.source,
    summary: f.summary,
    evidence: f.evidence.slice(0, 5),
  }));

  return [
    'Anda adalah Senior Application Security Auditor (DevSecOps).',
    'Tugas Anda: Analisis hasil audit keamanan defensif 28 Poin Checklist Pra-Peluncuran di bawah ini.',
    'Fokus HANYA pada dokumen Laporan Keamanan (Security Report). Jangan mencampur opini estetika UI.',
    'Tulis dalam Bahasa Indonesia yang profesional, jujur, akurat berdasarkan bukti, dan hindari spekulasi yang tidak didukung data.',
    'Kembalikan HANYA JSON valid (tanpa teks tambahan di luar JSON) mengikuti skema berikut:',
    NARRATIVE_JSON_CONTRACT,
    '',
    'DATA AUDIT KEAMANAN (TER-REDACT):',
    JSON.stringify(
      {
        targetUrl: result.targetUrl,
        sastEnabled: result.sastEnabled,
        scaExecuted: result.scaExecuted,
        score: result.score,
        counts: result.counts,
        runtimeMetadata: {
          finalUrl: result.runtimeMetadata.finalUrl,
          statusCode: result.runtimeMetadata.statusCode,
          usesHttps: result.runtimeMetadata.usesHttps,
          redirectedFromHttpToHttps: result.runtimeMetadata.redirectedFromHttpToHttps,
        },
        findings: compactFindings,
      },
      null,
      2,
    ),
  ].join('\n');
}

export function buildUserUxAiPrompt(result: UserAuditResult): string {
  const compactPayload = {
    targetUrl: result.targetUrl,
    score: result.score,
    viewportsTested: result.viewportsTested,
    stepsSummary: result.steps.map((s) => ({
      scenario: s.scenarioName,
      viewport: s.viewport,
      step: s.stepIndex,
      action: s.action,
      description: s.description,
      status: s.status,
      durationMs: s.durationMs,
      error: s.error,
    })),
    consoleErrorsCount: result.consoleErrors.length,
    consoleErrorsSample: result.consoleErrors.slice(0, 10),
    failedRequestsCount: result.failedRequests.length,
    failedRequestsSample: result.failedRequests.slice(0, 10),
    imageAuditSummary: {
      totalImages: result.imageAudit.totalImages,
      heavyImagesCount: result.imageAudit.heavyImagesCount,
      nonModernFormatCount: result.imageAudit.nonModernFormatCount,
      oversizedCount: result.imageAudit.oversizedCount,
      missingLazyCount: result.imageAudit.missingLazyCount,
      heroLazyCount: result.imageAudit.heroLazyCount,
      brokenCount: result.imageAudit.brokenCount,
      missingAltCount: result.imageAudit.missingAltCount,
      totalImageTransferKb: result.imageAudit.totalImageTransferKb,
      problematicImages: result.imageAudit.findings
        .filter((img) => img.issues.length > 0)
        .slice(0, 15)
        .map((img) => ({
          src: img.src,
          viewport: img.viewport,
          format: img.format,
          fileSizeKb: img.fileSizeKb,
          natural: `${img.naturalWidth}x${img.naturalHeight}`,
          rendered: `${img.renderedWidth}x${img.renderedHeight}`,
          oversizeRatio: img.oversizeRatio,
          isAboveTheFold: img.isAboveTheFold,
          loadingAttr: img.loadingAttr,
          issues: img.issues,
        })),
    },
    performance: result.performance.map((p) => ({
      pageUrl: p.pageUrl,
      viewport: p.viewport,
      ttfbMs: p.ttfbMs,
      loadMs: p.loadMs,
      lcpMs: p.lcpMs,
      cls: p.cls,
      hasSkeletonIndicator: p.hasSkeletonIndicator,
      totalTransferKb: p.totalTransferKb,
      slowRequestsCount: p.slowRequests.length,
      unpaginatedLargeResponsesCount: p.unpaginatedLargeResponses.length,
    })),
    accessibility: {
      totalViolations: result.accessibility.totalViolations,
      violationsSample: result.accessibility.violations.slice(0, 12),
    },
  };

  return [
    'Anda adalah Senior UX Researcher & Web Performance Auditor.',
    'Tugas Anda: Evaluasi pengalaman pengguna nyata (Desktop & Mobile), kemudahan alur, error yang mengganggu, aksesibilitas, performa, serta bobot gambar/media berdasarkan data Playwright (dan screenshot terlampir jika ada).',
    'Fokus HANYA pada dokumen Laporan Pengalaman Pengguna & Performa (User Report).',
    'Jelaskan secara jujur apa yang sudah nyaman bagi pengguna, apa yang kurang/membingungkan, gambar apa saja yang berpotensi memberatkan website, dan saran perbaikan konkret dalam Bahasa Indonesia.',
    'Kembalikan HANYA JSON valid (tanpa teks tambahan di luar JSON) mengikuti skema berikut:',
    NARRATIVE_JSON_CONTRACT,
    '',
    'DATA SIMULASI USER, PERFORMA & AUDIT GAMBAR:',
    JSON.stringify(compactPayload, null, 2),
  ].join('\n');
}

export function buildAgentModeInstructions(options: {
  runId: string;
  docType: 'security' | 'user';
  rawJsonRelativePath: string;
  outputJsonRelativePath: string;
  promptBody: string;
  screenshotRelativePaths?: string[];
}): string {
  const screenshotSection =
    options.screenshotRelativePaths && options.screenshotRelativePaths.length > 0
      ? [
          '## Screenshot Bukti UX (Tinjau secara visual jika model Anda mendukung gambar):',
          ...options.screenshotRelativePaths.map((p) => `- \`${p}\``),
          '',
        ].join('\n')
      : '';

  return [
    `# Agent Analysis Brief — ${options.docType === 'security' ? 'Security Report' : 'User & UX Report'}`,
    '',
    `- **Run ID:** \`${options.runId}\``,
    `- **Data Sumber:** \`${options.rawJsonRelativePath}\``,
    `- **Simpan Hasil JSON Analisis Anda ke:** \`${options.outputJsonRelativePath}\``,
    `- **Setelah kedua file JSON analisis tersimpan, jalankan:** \`npm run render -- --run-id ${options.runId}\``,
    '',
    screenshotSection,
    '## Instruksi Analisis',
    options.promptBody,
  ].join('\n');
}
