import type { AiNarrative, NarrativeIssue, SecurityAuditResult, UserAuditResult } from '../types/audit.js';

export function buildDeterministicSecurityNarrative(result: SecurityAuditResult): AiNarrative {
  const passed = result.findings.filter((f) => f.status === 'PASS');
  const failed = result.findings.filter((f) => f.status === 'FAIL');
  const warned = result.findings.filter((f) => f.status === 'WARN');
  const manual = result.findings.filter((f) => f.status === 'MANUAL_CHECK');

  const executiveSummary =
    `Audit keamanan defensif terhadap ${result.targetUrl} selesai dengan skor kesiapan ${result.score}/100 ` +
    `(${result.counts.pass} PASS, ${result.counts.warn} WARN, ${result.counts.fail} FAIL, dan ${result.counts.manual} MANUAL_CHECK dari 28 poin checklist). ` +
    (failed.length > 0
      ? `Terdapat ${failed.length} temuan berstatus FAIL yang perlu diprioritaskan sebelum rilis produksi.`
      : 'Tidak ditemukan temuan berstatus FAIL pada pemeriksaan otomatis, namun poin peringatan dan verifikasi manual tetap perlu ditinjau.');

  const whatIsGood =
    passed.length > 0
      ? passed.slice(0, 10).map((f) => `[Poin #${f.pointNumber}] ${f.title}: ${f.summary}`)
      : ['Belum ada poin otomatis yang berstatus PASS penuh; lengkapi konfigurasi keamanan dasar terlebih dahulu.'];

  const whatIsLackingOrRisky: NarrativeIssue[] = [...failed, ...warned].map((f) => ({
    title: `[Poin #${f.pointNumber}] ${f.title}`,
    severity: f.severity,
    detail: f.summary,
    recommendation: f.remediation,
  }));

  const manualVerificationNotes =
    manual.length > 0
      ? manual.map((f) => `[Poin #${f.pointNumber}] ${f.title} — ${f.summary}`)
      : ['Seluruh poin checklist telah memiliki sinyal evaluasi otomatis.'];

  const prioritizedActionPlan: string[] = [];
  for (const item of failed) {
    prioritizedActionPlan.push(`[Prioritas Tinggi - #${item.pointNumber}] ${item.title}: ${item.remediation}`);
  }
  for (const item of warned.slice(0, 5)) {
    prioritizedActionPlan.push(`[Optimasi Keamanan - #${item.pointNumber}] ${item.title}: ${item.remediation}`);
  }
  if (prioritizedActionPlan.length === 0) {
    prioritizedActionPlan.push(
      'Lakukan verifikasi manual pada daftar MANUAL_CHECK dan jalankan ulang audit dengan opsi --source untuk cakupan SAST penuh.',
    );
  }

  return {
    generatedBy: 'deterministic-fallback',
    executiveSummary,
    whatIsGood,
    whatIsLackingOrRisky,
    manualVerificationNotes,
    prioritizedActionPlan,
  };
}

export function buildDeterministicUserNarrative(result: UserAuditResult): AiNarrative {
  const passedSteps = result.steps.filter((s) => s.status === 'passed');
  const failedSteps = result.steps.filter((s) => s.status === 'failed');
  const img = result.imageAudit;

  const executiveSummary =
    `Pengujian pengalaman pengguna dan performa pada ${result.targetUrl} (${result.viewportsTested.join(' & ')}) ` +
    `memperoleh skor ${result.score}/100. Sebanyak ${passedSteps.length}/${result.steps.length} langkah skenario berhasil dijalankan, ` +
    `ditemukan ${result.consoleErrors.length} console/page error, ${result.failedRequests.length} permintaan jaringan gagal, ` +
    `${result.accessibility.totalViolations} isu aksesibilitas, serta ${img.heavyImagesCount + img.nonModernFormatCount + img.oversizedCount + img.brokenCount} isu optimasi dari total ${img.totalImages} gambar.`;

  const whatIsGood: string[] = [];
  if (failedSteps.length === 0 && passedSteps.length > 0) {
    whatIsGood.push(`Seluruh ${passedSteps.length} langkah perjalanan pengguna berjalan lancar tanpa kegagalan navigasi.`);
  }
  if (result.consoleErrors.length === 0) {
    whatIsGood.push('Tidak ditemukan JavaScript console error atau uncaught exception selama simulasi pengguna.');
  }
  if (result.failedRequests.length === 0) {
    whatIsGood.push('Seluruh aset dan permintaan jaringan dimuat tanpa respons error 4xx/5xx.');
  }
  if (img.totalImages > 0 && img.brokenCount === 0 && img.heavyImagesCount === 0) {
    whatIsGood.push(`Seluruh ${img.totalImages} gambar berhasil dimuat tanpa gambar rusak atau file berukuran berlebihan.`);
  }
  if (result.accessibility.totalViolations === 0) {
    whatIsGood.push('Audit aksesibilitas dasar (axe-core WCAG A/AA) tidak menemukan pelanggaran.');
  }
  if (whatIsGood.length === 0) {
    whatIsGood.push('Halaman utama berhasil dirender pada browser Desktop & Mobile untuk dianalisis.');
  }

  const whatIsLackingOrRisky: NarrativeIssue[] = [];

  for (const step of failedSteps) {
    whatIsLackingOrRisky.push({
      title: `Alur Pengguna Gagal (${step.viewport}): ${step.description}`,
      severity: 'high',
      detail: `Langkah "${step.action}" pada ${step.url} gagal: ${step.error ?? 'error tidak diketahui'}.`,
      recommendation:
        'Perbaiki elemen interaktif, kejelasan tombol/form, atau respons halaman agar pengguna dapat menyelesaikan alur tanpa hambatan.',
    });
  }

  if (img.brokenCount > 0) {
    whatIsLackingOrRisky.push({
      title: `${img.brokenCount} Gambar Rusak (Broken Image)`,
      severity: 'high',
      detail: 'Terdapat gambar yang gagal dimuat sehingga merusak tampilan dan kepercayaan pengguna.',
      recommendation: 'Periksa URL aset gambar, izin file, dan pastikan fallback gambar tersedia.',
    });
  }

  if (img.heavyImagesCount > 0 || img.nonModernFormatCount > 0 || img.oversizedCount > 0) {
    whatIsLackingOrRisky.push({
      title: 'Gambar Berpotensi Memberatkan Website',
      severity: img.heavyImagesCount > 0 ? 'high' : 'medium',
      detail: `Terdeteksi ${img.heavyImagesCount} gambar berat, ${img.nonModernFormatCount} gambar format non-WebP/AVIF, dan ${img.oversizedCount} gambar dengan resolusi jauh lebih besar dari ukuran tampilannya (total transfer gambar ${img.totalImageTransferKb} KB).`,
      recommendation:
        'Konversi gambar ke WebP/AVIF, kompres ukuran di bawah 200 KB, dan gunakan dimensi/srcset sesuai ukuran tampilan layar.',
    });
  }

  if (img.heroLazyCount > 0 || img.missingLazyCount > 0) {
    whatIsLackingOrRisky.push({
      title: 'Konfigurasi Lazy Loading Gambar Belum Tepat',
      severity: img.heroLazyCount > 0 ? 'medium' : 'low',
      detail: `${img.heroLazyCount} gambar utama (hero/above-the-fold) memakai loading="lazy" (memperlambat LCP) dan ${img.missingLazyCount} gambar di bawah layar belum memakai loading="lazy".`,
      recommendation:
        'Hapus loading="lazy" dari hero image di atas layar, dan tambahkan loading="lazy" khusus pada gambar di bawah lipatan layar.',
    });
  }

  if (result.consoleErrors.length > 0 || result.failedRequests.length > 0) {
    whatIsLackingOrRisky.push({
      title: 'Console Error & Failed Network Requests',
      severity: 'medium',
      detail: `Ditemukan ${result.consoleErrors.length} error konsol browser dan ${result.failedRequests.length} permintaan jaringan gagal saat pengguna berinteraksi.`,
      recommendation: 'Perbaiki skrip client-side dan endpoint yang mengembalikan error 4xx/5xx agar tidak mengganggu pengalaman user.',
    });
  }

  if (result.accessibility.totalViolations > 0) {
    whatIsLackingOrRisky.push({
      title: `${result.accessibility.totalViolations} Temuan Aksesibilitas (axe-core)`,
      severity: 'medium',
      detail: 'Terdapat elemen dengan kontras rendah, label input kurang jelas, atau struktur ARIA/alt yang belum memenuhi standar WCAG AA.',
      recommendation: 'Lengkapi label formulir, atribut alt gambar, dan perbaiki rasio kontras teks >= 4.5:1.',
    });
  }

  const manualVerificationNotes = [
    'Tinjau tangkapan layar Desktop & Mobile pada bagian lampiran untuk menilai kejelasan copywriting, hirarki visual, dan pesan error formulir.',
    'Uji skenario bisnis end-to-end dengan akun uji khusus (register, login, checkout/aksi utama) melalui konfigurasi userScenarios di audit.config.json.',
  ];

  const prioritizedActionPlan = whatIsLackingOrRisky
    .slice(0, 6)
    .map((issue, idx) => `${idx + 1}. [${issue.severity.toUpperCase()}] ${issue.title} — ${issue.recommendation}`);

  if (prioritizedActionPlan.length === 0) {
    prioritizedActionPlan.push(
      'Tambahkan skenario interaksi lengkap (register, login, isi form) di audit.config.json untuk cakupan pengujian UX yang lebih mendalam.',
    );
  }

  return {
    generatedBy: 'deterministic-fallback',
    executiveSummary,
    whatIsGood,
    whatIsLackingOrRisky,
    manualVerificationNotes,
    prioritizedActionPlan,
  };
}
