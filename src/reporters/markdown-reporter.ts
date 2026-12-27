import type { AiNarrative, SecurityAuditResult, UserAuditResult } from '../types/audit.js';

function escapeMdCell(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

export function renderSecurityMarkdown(
  result: SecurityAuditResult,
  narrative: AiNarrative,
): string {
  const lines: string[] = [
    '# Security Audit Report (28 Poin Checklist Pra-Peluncuran)',
    '',
    '> **Dokumen 1 dari 2 (Terpisah dari Laporan UX/User)** — Dihasilkan oleh **SentinelUX** secara defensif & non-destruktif.',
    '',
    '## Ringkasan Audit',
    `- **Target URL:** \`${result.targetUrl}\``,
    `- **Final URL:** \`${result.runtimeMetadata.finalUrl}\` (HTTP \`${result.runtimeMetadata.statusCode}\`)`,
    `- **Run ID:** \`${result.runId}\``,
    `- **Waktu Audit:** ${result.startedAt} (durasi ${(result.durationMs / 1000).toFixed(2)} detik)`,
    `- **SAST Source Code:** ${result.sastEnabled ? 'Aktif' : 'Tidak diaktifkan (runtime only)'}`,
    `- **SCA (npm audit):** ${result.scaExecuted ? 'Dieksekusi' : 'Tidak dieksekusi'}`,
    `- **Analisis Disusun Oleh:** \`${narrative.generatedBy}\``,
    `- **Skor Kesiapan Keamanan:** **${result.score} / 100**`,
    `- **Distribusi 28 Poin:** PASS: **${result.counts.pass}** | WARN: **${result.counts.warn}** | FAIL: **${result.counts.fail}** | MANUAL_CHECK: **${result.counts.manual}**`,
    '',
    '---',
    '',
    '## 1. Ringkasan Eksekutif',
    narrative.executiveSummary,
    '',
    '## 2. Apa yang Sudah Bagus',
    ...narrative.whatIsGood.map((item) => `- ${item}`),
    '',
    '## 3. Apa yang Kurang / Berisiko',
  ];

  if (narrative.whatIsLackingOrRisky.length === 0) {
    lines.push('- Tidak ditemukan celah kritis atau peringatan pada pemeriksaan otomatis.');
  } else {
    for (const issue of narrative.whatIsLackingOrRisky) {
      lines.push(`### [${issue.severity.toUpperCase()}] ${issue.title}`);
      lines.push(`- **Detail Temuan:** ${issue.detail}`);
      lines.push(`- **Rekomendasi Perbaikan:** ${issue.recommendation}`);
      lines.push('');
    }
  }

  lines.push(
    '---',
    '',
    '## 4. Matriks Lengkap 28 Poin Checklist Keamanan & Performa',
    '',
    '| # | Kode | Poin Audit | Status | Severity | Sumber | Ringkasan |',
    '| :---: | :--- | :--- | :---: | :---: | :---: | :--- |',
  );

  for (const f of result.findings) {
    lines.push(
      `| ${f.pointNumber} | \`${f.id}\` | ${escapeMdCell(f.title)} | **${f.status}** | ${f.severity} | ${f.source} | ${escapeMdCell(f.summary)} |`,
    );
  }

  const actionable = result.findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN');
  if (actionable.length > 0) {
    lines.push('', '## 5. Rincian Bukti Teknis (FAIL & WARN)');
    for (const f of actionable) {
      lines.push(`### #${f.pointNumber} ${f.title} (\`${f.status}\` / ${f.severity})`);
      lines.push(`- **Ringkasan:** ${f.summary}`);
      if (f.evidence.length > 0) {
        lines.push('- **Bukti:**');
        for (const ev of f.evidence.slice(0, 8)) {
          lines.push(`  - \`${ev.replace(/`/g, "'")}\``);
        }
      }
      lines.push(`- **Langkah Perbaikan:** ${f.remediation}`);
      lines.push('');
    }
  }

  lines.push(
    '## 6. Item yang Memerlukan Verifikasi Manual (`MANUAL_CHECK`)',
    ...narrative.manualVerificationNotes.map((n) => `- ${n}`),
    '',
    '## 7. Rencana Aksi Prioritas',
    ...narrative.prioritizedActionPlan.map((a, i) => `${i + 1}. ${a}`),
    '',
  );

  return lines.join('\n');
}

export function renderUserMarkdown(
  result: UserAuditResult,
  narrative: AiNarrative,
): string {
  const img = result.imageAudit;
  const lines: string[] = [
    '# User Experience, Performance & Image Audit Report',
    '',
    '> **Dokumen 2 dari 2 (Terpisah dari Laporan Keamanan)** — Dihasilkan oleh **SentinelUX** melalui simulasi pengguna Playwright (Desktop & Mobile).',
    '',
    '## Ringkasan Pengujian Pengguna',
    `- **Target URL:** \`${result.targetUrl}\``,
    `- **Run ID:** \`${result.runId}\``,
    `- **Waktu Pengujian:** ${result.startedAt} (durasi ${(result.durationMs / 1000).toFixed(2)} detik)`,
    `- **Viewport Diuji:** ${result.viewportsTested.join(', ')}`,
    `- **Analisis Disusun Oleh:** \`${narrative.generatedBy}\``,
    `- **Skor Pengalaman Pengguna & Performa:** **${result.score} / 100**`,
    `- **Langkah Skenario:** ${result.steps.filter((s) => s.status === 'passed').length}/${result.steps.length} lulus`,
    `- **Console/Page Errors:** ${result.consoleErrors.length} | **Failed Network Requests:** ${result.failedRequests.length} | **Isu Aksesibilitas:** ${result.accessibility.totalViolations}`,
    '',
    '---',
    '',
    '## 1. Ringkasan Eksekutif (Perspektif Pengguna)',
    narrative.executiveSummary,
    '',
    '## 2. Pengalaman yang Sudah Bagus & Mulus',
    ...narrative.whatIsGood.map((item) => `- ${item}`),
    '',
    '## 3. Bagian yang Kurang, Membingungkan, atau Memberatkan User',
  ];

  if (narrative.whatIsLackingOrRisky.length === 0) {
    lines.push('- Tidak ditemukan hambatan besar atau isu gambar berat selama simulasi.');
  } else {
    for (const issue of narrative.whatIsLackingOrRisky) {
      lines.push(`### [${issue.severity.toUpperCase()}] ${issue.title}`);
      lines.push(`- **Dampak bagi Pengguna:** ${issue.detail}`);
      lines.push(`- **Rekomendasi Perbaikan:** ${issue.recommendation}`);
      lines.push('');
    }
  }

  lines.push(
    '---',
    '',
    '## 4. Audit Gambar & Media Berat (Poin #21 & #22)',
    `- **Total Gambar Diperiksa:** ${img.totalImages}`,
    `- **Total Transfer Gambar Terdeteksi:** ${img.totalImageTransferKb} KB`,
    `- **Gambar Berat (> batas KB):** ${img.heavyImagesCount}`,
    `- **Format Non-Modern (PNG/JPEG/BMP/GIF besar):** ${img.nonModernFormatCount}`,
    `- **Resolusi Oversized (Natural >> Tampil):** ${img.oversizedCount}`,
    `- **Hero Image Salah Pakai \`loading="lazy"\`:** ${img.heroLazyCount}`,
    `- **Below-the-Fold Tanpa \`loading="lazy"\`:** ${img.missingLazyCount}`,
    `- **Broken Images:** ${img.brokenCount} | **Tanpa Atribut \`alt\`:** ${img.missingAltCount}`,
    '',
  );

  const problematicImages = img.findings.filter((i) => i.issues.length > 0);
  if (problematicImages.length > 0) {
    lines.push(
      '| Viewport | URL Gambar | Format | Ukuran (KB) | Natural vs Tampil | Posisi | Loading | Temuan |',
      '| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |',
    );
    for (const item of problematicImages.slice(0, 30)) {
      lines.push(
        `| ${item.viewport} | \`${escapeMdCell(item.src.slice(0, 70))}\` | ${item.format} | ${item.fileSizeKb ?? '-'} | ${item.naturalWidth}x${item.naturalHeight} -> ${item.renderedWidth}x${item.renderedHeight} (${item.oversizeRatio}x) | ${item.isAboveTheFold ? 'Hero/Top' : 'Below'} | ${item.loadingAttr ?? 'eager'} | ${escapeMdCell(item.issues.join(' '))} |`,
      );
    }
    lines.push('');
  } else {
    lines.push('Tidak ditemukan gambar bermasalah pada halaman yang diaudit.', '');
  }

  lines.push(
    '## 5. Log Simulasi Perjalanan Pengguna',
    '',
    '| Viewport | Skenario | Langkah | Aksi | Deskripsi | Status | Durasi |',
    '| :---: | :--- | :---: | :---: | :--- | :---: | :---: |',
  );
  for (const s of result.steps) {
    lines.push(
      `| ${s.viewport} | ${escapeMdCell(s.scenarioName)} | ${s.stepIndex} | \`${s.action}\` | ${escapeMdCell(s.description)}${s.error ? ` (Error: ${escapeMdCell(s.error)})` : ''} | **${s.status.toUpperCase()}** | ${s.durationMs}ms |`,
    );
  }

  lines.push(
    '',
    '## 6. Metrik Performa & Core Web Vitals (Poin #20, #23, #24)',
    '',
    '| Viewport | Halaman | TTFB | Load | LCP | CLS | Skeleton | Transfer | Slow API | Huge JSON |',
    '| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |',
  );
  for (const p of result.performance) {
    lines.push(
      `| ${p.viewport} | \`${escapeMdCell(p.pageUrl)}\` | ${p.ttfbMs ?? '-'}ms | ${p.loadMs ?? '-'}ms | ${p.lcpMs ?? '-'}ms | ${p.cls ?? '-'} | ${p.hasSkeletonIndicator ? 'Ya' : 'Tidak'} | ${p.totalTransferKb} KB | ${p.slowRequests.length} | ${p.unpaginatedLargeResponses.length} |`,
    );
  }

  if (result.accessibility.violations.length > 0) {
    lines.push(
      '',
      '## 7. Temuan Aksesibilitas (axe-core)',
      '',
      '| Viewport | Impact | Rule ID | Elemen | Penjelasan |',
      '| :---: | :---: | :--- | :---: | :--- |',
    );
    for (const v of result.accessibility.violations.slice(0, 20)) {
      lines.push(
        `| ${v.viewport} | **${v.impact}** | \`${v.id}\` | ${v.nodesCount} | ${escapeMdCell(v.help)} |`,
      );
    }
  }

  if (result.consoleErrors.length > 0 || result.failedRequests.length > 0) {
    lines.push('', '## 8. Console Errors & Failed Network Requests');
    for (const ce of result.consoleErrors.slice(0, 15)) {
      lines.push(`- **[${ce.viewport} / ${ce.type}]** \`${ce.text.replace(/`/g, "'")}\` (${ce.pageUrl})`);
    }
    for (const fr of result.failedRequests.slice(0, 15)) {
      lines.push(`- **[${fr.viewport} / HTTP ${fr.status}]** ${fr.method} \`${fr.url}\``);
    }
  }

  if (result.screenshots.length > 0) {
    lines.push('', '## 9. Lampiran Tangkapan Layar Simulasi');
    for (const shot of result.screenshots.slice(0, 10)) {
      lines.push(`### ${shot.viewport.toUpperCase()} — ${shot.label}`);
      lines.push(`![${escapeMdCell(shot.label)}](${shot.relativePath})`);
      lines.push('');
    }
  }

  lines.push(
    '## 10. Catatan Verifikasi UX Manual',
    ...narrative.manualVerificationNotes.map((n) => `- ${n}`),
    '',
    '## 11. Rencana Aksi Prioritas UX & Performa',
    ...narrative.prioritizedActionPlan.map((a, i) => `${i + 1}. ${a}`),
    '',
  );

  return lines.join('\n');
}
