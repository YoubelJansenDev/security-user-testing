import fs from 'node:fs';
import type {
  AiNarrative,
  CheckStatus,
  ScreenshotEvidence,
  SecurityAuditResult,
  Severity,
  UserAuditResult,
} from '../types/audit.js';
import { escapeHtml } from '../utils/html-sanitize.js';

const BASE_CSS = `
  :root {
    --primary: #0F172A;
    --accent: #2563EB;
    --secondary: #475569;
    --bg: #FAFAFA;
    --surface: #FFFFFF;
    --border: #E2E8F0;
    --success: #22C55E;
    --warning: #F59E0B;
    --error: #EF4444;
    --info: #0284C7;
    --muted: #6B7280;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px;
    background: var(--bg);
    color: var(--primary);
    font-family: 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif;
    font-size: 14px;
    line-height: 1.6;
  }
  .doc {
    max-width: 1024px;
    margin: 0 auto;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 32px;
  }
  .header {
    border-bottom: 2px solid var(--border);
    padding-bottom: 20px;
    margin-bottom: 24px;
  }
  .doc-tag {
    display: inline-block;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--accent);
    margin-bottom: 8px;
  }
  h1 { margin: 0 0 8px 0; font-size: 28px; line-height: 1.2; color: var(--primary); }
  h2 { margin: 28px 0 12px 0; font-size: 20px; color: var(--primary); border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  h3 { margin: 16px 0 8px 0; font-size: 15px; color: var(--primary); }
  p { margin: 0 0 12px 0; color: var(--secondary); }
  code {
    font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 1px 5px;
    border-radius: 4px;
    word-break: break-all;
  }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 12px;
    margin-top: 16px;
  }
  .meta-card {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .meta-label { font-size: 12px; color: var(--muted); display: block; }
  .meta-value { font-size: 15px; font-weight: 600; color: var(--primary); word-break: break-word; }
  .score-box {
    display: inline-flex;
    align-items: baseline;
    gap: 6px;
    font-size: 24px;
    font-weight: 700;
    color: var(--accent);
  }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 6px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    white-space: nowrap;
  }
  .badge-pass { background: rgba(34, 197, 94, 0.14); color: #15803D; border: 1px solid rgba(34, 197, 94, 0.35); }
  .badge-warn { background: rgba(245, 158, 11, 0.14); color: #B45309; border: 1px solid rgba(245, 158, 11, 0.35); }
  .badge-fail { background: rgba(239, 68, 68, 0.14); color: #B91C1C; border: 1px solid rgba(239, 68, 68, 0.35); }
  .badge-manual { background: rgba(2, 132, 199, 0.14); color: #0369A1; border: 1px solid rgba(2, 132, 199, 0.35); }
  .card {
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    margin-bottom: 12px;
    break-inside: avoid;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 12px 0 20px 0;
    font-size: 12.5px;
  }
  th, td {
    border: 1px solid var(--border);
    padding: 8px 10px;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: var(--bg);
    color: var(--secondary);
    font-weight: 600;
  }
  ul, ol { margin: 8px 0 14px 0; padding-left: 20px; }
  li { margin-bottom: 6px; color: var(--secondary); }
  .shot-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 16px;
    margin-top: 12px;
  }
  .shot-card {
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px;
    background: var(--bg);
    break-inside: avoid;
  }
  .shot-card img {
    width: 100%;
    height: auto;
    border-radius: 6px;
    border: 1px solid var(--border);
    display: block;
    margin-top: 8px;
  }
  .footer {
    margin-top: 32px;
    padding-top: 12px;
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
  }
  @media print {
    body { background: #FFFFFF; padding: 0; }
    .doc { border: none; padding: 0; max-width: 100%; }
  }
`;

function statusBadge(status: CheckStatus | 'PASSED' | 'FAILED'): string {
  const s = status.toUpperCase();
  const cls =
    s === 'PASS' || s === 'PASSED'
      ? 'badge-pass'
      : s === 'WARN'
        ? 'badge-warn'
        : s === 'FAIL' || s === 'FAILED'
          ? 'badge-fail'
          : 'badge-manual';
  return `<span class="badge ${cls}">${escapeHtml(s)}</span>`;
}

function severityBadge(severity: Severity): string {
  const cls =
    severity === 'critical' || severity === 'high'
      ? 'badge-fail'
      : severity === 'medium'
        ? 'badge-warn'
        : severity === 'low'
          ? 'badge-manual'
          : 'badge-pass';
  return `<span class="badge ${cls}">${escapeHtml(severity)}</span>`;
}

function embedScreenshotDataUri(shot: ScreenshotEvidence): string | null {
  try {
    const allowedMime = ['image/webp', 'image/jpeg', 'image/png'];
    if (!allowedMime.includes(shot.mimeType)) return null;
    const buf = fs.readFileSync(shot.absolutePath);
    return `data:${shot.mimeType};base64,${buf.toString('base64')}`;
  } catch {
    return null;
  }
}

export function renderSecurityHtml(
  result: SecurityAuditResult,
  narrative: AiNarrative,
): string {
  const checklistRows = result.findings
    .map(
      (f) => `
      <tr>
        <td>${f.pointNumber}</td>
        <td><code>${escapeHtml(f.id)}</code></td>
        <td><strong>${escapeHtml(f.title)}</strong></td>
        <td>${statusBadge(f.status)}</td>
        <td>${severityBadge(f.severity)}</td>
        <td>${escapeHtml(f.summary)}</td>
      </tr>`,
    )
    .join('\n');

  const issueCards =
    narrative.whatIsLackingOrRisky.length === 0
      ? '<p>Tidak ditemukan celah kritis atau peringatan pada pemeriksaan otomatis.</p>'
      : narrative.whatIsLackingOrRisky
          .map(
            (issue) => `
        <div class="card">
          <h3>${severityBadge(issue.severity)} ${escapeHtml(issue.title)}</h3>
          <p><strong>Detail:</strong> ${escapeHtml(issue.detail)}</p>
          <p><strong>Rekomendasi:</strong> ${escapeHtml(issue.recommendation)}</p>
        </div>`,
          )
          .join('\n');

  const evidenceCards = result.findings
    .filter((f) => f.status === 'FAIL' || f.status === 'WARN')
    .map(
      (f) => `
      <div class="card">
        <h3>#${f.pointNumber} ${escapeHtml(f.title)} ${statusBadge(f.status)}</h3>
        <p>${escapeHtml(f.summary)}</p>
        ${
          f.evidence.length > 0
            ? `<ul>${f.evidence
                .slice(0, 8)
                .map((ev) => `<li><code>${escapeHtml(ev)}</code></li>`)
                .join('')}</ul>`
            : ''
        }
        <p><strong>Perbaikan:</strong> ${escapeHtml(f.remediation)}</p>
      </div>`,
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;" />
  <title>Security Audit Report — ${escapeHtml(result.targetUrl)}</title>
  <style>${BASE_CSS}</style>
</head>
<body>
  <main class="doc">
    <header class="header">
      <div class="doc-tag">DOKUMEN 1 / 2 &bull; SENTINELUX SECURITY AUDIT REPORT</div>
      <h1>Laporan Audit Keamanan Aplikasi (28 Poin)</h1>
      <p>Audit defensif non-destruktif terhadap <code>${escapeHtml(result.targetUrl)}</code></p>
      <div class="meta-grid">
        <div class="meta-card">
          <span class="meta-label">Skor Kesiapan Keamanan</span>
          <span class="score-box">${result.score}<span style="font-size:14px;color:#6B7280">/ 100</span></span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Distribusi 28 Poin</span>
          <span class="meta-value">PASS ${result.counts.pass} &bull; WARN ${result.counts.warn} &bull; FAIL ${result.counts.fail} &bull; MANUAL ${result.counts.manual}</span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Cakupan Audit</span>
          <span class="meta-value">Runtime${result.sastEnabled ? ' + SAST' : ''}${result.scaExecuted ? ' + SCA' : ''}</span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Analisis AI / Run ID</span>
          <span class="meta-value">${escapeHtml(narrative.generatedBy)}<br/><code>${escapeHtml(result.runId)}</code></span>
        </div>
      </div>
    </header>

    <section>
      <h2>1. Ringkasan Eksekutif</h2>
      <p>${escapeHtml(narrative.executiveSummary)}</p>
    </section>

    <section>
      <h2>2. Apa yang Sudah Bagus</h2>
      <ul>${narrative.whatIsGood.map((g) => `<li>${escapeHtml(g)}</li>`).join('\n')}</ul>
    </section>

    <section>
      <h2>3. Apa yang Kurang / Berisiko</h2>
      ${issueCards}
    </section>

    <section>
      <h2>4. Matriks 28 Poin Checklist Pra-Peluncuran</h2>
      <table>
        <thead>
          <tr>
            <th>#</th>
            <th>Kode</th>
            <th>Poin Audit</th>
            <th>Status</th>
            <th>Severity</th>
            <th>Ringkasan</th>
          </tr>
        </thead>
        <tbody>${checklistRows}</tbody>
      </table>
    </section>

    ${
      evidenceCards
        ? `<section><h2>5. Bukti Teknis (FAIL &amp; WARN)</h2>${evidenceCards}</section>`
        : ''
    }

    <section>
      <h2>6. Item Verifikasi Manual (MANUAL_CHECK)</h2>
      <ul>${narrative.manualVerificationNotes.map((n) => `<li>${escapeHtml(n)}</li>`).join('\n')}</ul>
    </section>

    <section>
      <h2>7. Rencana Aksi Prioritas</h2>
      <ol>${narrative.prioritizedActionPlan.map((a) => `<li>${escapeHtml(a)}</li>`).join('\n')}</ol>
    </section>

    <footer class="footer">
      <span>SentinelUX Defensive Security Audit Report</span>
      <span>Dibuat: ${escapeHtml(result.finishedAt)}</span>
    </footer>
  </main>
</body>
</html>`;
}

export function renderUserHtml(
  result: UserAuditResult,
  narrative: AiNarrative,
): string {
  const img = result.imageAudit;

  const issueCards =
    narrative.whatIsLackingOrRisky.length === 0
      ? '<p>Tidak ditemukan hambatan besar atau isu gambar berat selama simulasi.</p>'
      : narrative.whatIsLackingOrRisky
          .map(
            (issue) => `
        <div class="card">
          <h3>${severityBadge(issue.severity)} ${escapeHtml(issue.title)}</h3>
          <p><strong>Dampak Pengguna:</strong> ${escapeHtml(issue.detail)}</p>
          <p><strong>Rekomendasi:</strong> ${escapeHtml(issue.recommendation)}</p>
        </div>`,
          )
          .join('\n');

  const problematicImages = img.findings.filter((i) => i.issues.length > 0);
  const imageRows = problematicImages
    .slice(0, 30)
    .map(
      (item) => `
      <tr>
        <td>${escapeHtml(item.viewport)}</td>
        <td><code>${escapeHtml(item.src.slice(0, 75))}</code></td>
        <td>${escapeHtml(item.format)}</td>
        <td>${item.fileSizeKb ?? '-'}</td>
        <td>${item.naturalWidth}x${item.naturalHeight} &rarr; ${item.renderedWidth}x${item.renderedHeight} (${item.oversizeRatio}x)</td>
        <td>${item.isAboveTheFold ? 'Hero/Top' : 'Below'} / ${escapeHtml(item.loadingAttr ?? 'eager')}</td>
        <td>${escapeHtml(item.issues.join(' '))}</td>
      </tr>`,
    )
    .join('\n');

  const stepRows = result.steps
    .map(
      (s) => `
      <tr>
        <td>${escapeHtml(s.viewport)}</td>
        <td>${escapeHtml(s.scenarioName)}</td>
        <td>${s.stepIndex}</td>
        <td><code>${escapeHtml(s.action)}</code></td>
        <td>${escapeHtml(s.description)}${s.error ? `<br/><span style="color:#B91C1C">${escapeHtml(s.error)}</span>` : ''}</td>
        <td>${statusBadge(s.status === 'passed' ? 'PASSED' : 'FAILED')}</td>
        <td>${s.durationMs}ms</td>
      </tr>`,
    )
    .join('\n');

  const perfRows = result.performance
    .map(
      (p) => `
      <tr>
        <td>${escapeHtml(p.viewport)}</td>
        <td><code>${escapeHtml(p.pageUrl)}</code></td>
        <td>${p.ttfbMs ?? '-'}ms</td>
        <td>${p.loadMs ?? '-'}ms</td>
        <td>${p.lcpMs ?? '-'}ms</td>
        <td>${p.cls ?? '-'}</td>
        <td>${p.hasSkeletonIndicator ? 'Ya' : 'Tidak'}</td>
        <td>${p.totalTransferKb} KB</td>
        <td>${p.slowRequests.length} / ${p.unpaginatedLargeResponses.length}</td>
      </tr>`,
    )
    .join('\n');

  const shotCards = result.screenshots
    .slice(0, 8)
    .map((shot) => {
      const dataUri = embedScreenshotDataUri(shot);
      if (!dataUri) return '';
      return `
      <div class="shot-card">
        <strong>${escapeHtml(shot.viewport.toUpperCase())} &mdash; ${escapeHtml(shot.label)}</strong>
        <div style="font-size:11px;color:#6B7280">${escapeHtml(shot.pageUrl)}</div>
        <img src="${dataUri}" alt="${escapeHtml(shot.label)}" />
      </div>`;
    })
    .filter(Boolean)
    .join('\n');

  return `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;" />
  <title>User Experience &amp; Image Report — ${escapeHtml(result.targetUrl)}</title>
  <style>${BASE_CSS}</style>
</head>
<body>
  <main class="doc">
    <header class="header">
      <div class="doc-tag">DOKUMEN 2 / 2 &bull; SENTINELUX USER, UX &amp; IMAGE REPORT</div>
      <h1>Laporan Pengalaman Pengguna, Performa &amp; Audit Gambar</h1>
      <p>Simulasi pengguna otomatis (Desktop &amp; Mobile) terhadap <code>${escapeHtml(result.targetUrl)}</code></p>
      <div class="meta-grid">
        <div class="meta-card">
          <span class="meta-label">Skor UX &amp; Performa</span>
          <span class="score-box">${result.score}<span style="font-size:14px;color:#6B7280">/ 100</span></span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Audit Gambar (${img.totalImages} total)</span>
          <span class="meta-value">Berat: ${img.heavyImagesCount} &bull; Non-WebP: ${img.nonModernFormatCount} &bull; Oversized: ${img.oversizedCount} &bull; Broken: ${img.brokenCount}</span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Sinyal Error &amp; A11y</span>
          <span class="meta-value">Console: ${result.consoleErrors.length} &bull; Net Fail: ${result.failedRequests.length} &bull; A11y: ${result.accessibility.totalViolations}</span>
        </div>
        <div class="meta-card">
          <span class="meta-label">Analisis AI / Run ID</span>
          <span class="meta-value">${escapeHtml(narrative.generatedBy)}<br/><code>${escapeHtml(result.runId)}</code></span>
        </div>
      </div>
    </header>

    <section>
      <h2>1. Ringkasan Eksekutif (Perspektif Pengguna)</h2>
      <p>${escapeHtml(narrative.executiveSummary)}</p>
    </section>

    <section>
      <h2>2. Pengalaman yang Sudah Bagus &amp; Mulus</h2>
      <ul>${narrative.whatIsGood.map((g) => `<li>${escapeHtml(g)}</li>`).join('\n')}</ul>
    </section>

    <section>
      <h2>3. Bagian yang Kurang, Membingungkan, atau Memberatkan User</h2>
      ${issueCards}
    </section>

    <section>
      <h2>4. Audit Gambar &amp; Media Berat (Poin #21 &amp; #22)</h2>
      <p>Total transfer gambar terdeteksi: <strong>${img.totalImageTransferKb} KB</strong> &bull; Hero pakai lazy (salah): <strong>${img.heroLazyCount}</strong> &bull; Below-the-fold tanpa lazy: <strong>${img.missingLazyCount}</strong> &bull; Tanpa <code>alt</code>: <strong>${img.missingAltCount}</strong>.</p>
      ${
        problematicImages.length > 0
          ? `<table>
              <thead>
                <tr>
                  <th>Viewport</th>
                  <th>URL Gambar</th>
                  <th>Format</th>
                  <th>KB</th>
                  <th>Natural &rarr; Tampil</th>
                  <th>Posisi / Loading</th>
                  <th>Temuan</th>
                </tr>
              </thead>
              <tbody>${imageRows}</tbody>
            </table>`
          : '<p>Tidak ditemukan gambar bermasalah pada halaman yang diaudit.</p>'
      }
    </section>

    <section>
      <h2>5. Log Simulasi Perjalanan Pengguna</h2>
      <table>
        <thead>
          <tr>
            <th>Viewport</th>
            <th>Skenario</th>
            <th>#</th>
            <th>Aksi</th>
            <th>Deskripsi</th>
            <th>Status</th>
            <th>Durasi</th>
          </tr>
        </thead>
        <tbody>${stepRows}</tbody>
      </table>
    </section>

    <section>
      <h2>6. Metrik Performa &amp; Core Web Vitals (Poin #20, #23, #24)</h2>
      <table>
        <thead>
          <tr>
            <th>Viewport</th>
            <th>Halaman</th>
            <th>TTFB</th>
            <th>Load</th>
            <th>LCP</th>
            <th>CLS</th>
            <th>Skeleton</th>
            <th>Transfer</th>
            <th>Slow API / Huge JSON</th>
          </tr>
        </thead>
        <tbody>${perfRows}</tbody>
      </table>
    </section>

    ${
      result.accessibility.violations.length > 0
        ? `<section>
            <h2>7. Temuan Aksesibilitas (axe-core)</h2>
            <table>
              <thead><tr><th>Viewport</th><th>Impact</th><th>Rule ID</th><th>Nodes</th><th>Penjelasan</th></tr></thead>
              <tbody>${result.accessibility.violations
                .slice(0, 20)
                .map(
                  (v) =>
                    `<tr><td>${escapeHtml(v.viewport)}</td><td><strong>${escapeHtml(v.impact)}</strong></td><td><code>${escapeHtml(v.id)}</code></td><td>${v.nodesCount}</td><td>${escapeHtml(v.help)}</td></tr>`,
                )
                .join('\n')}</tbody>
            </table>
          </section>`
        : ''
    }

    ${
      shotCards
        ? `<section><h2>8. Bukti Tangkapan Layar Simulasi</h2><div class="shot-grid">${shotCards}</div></section>`
        : ''
    }

    <section>
      <h2>9. Catatan Verifikasi UX Manual</h2>
      <ul>${narrative.manualVerificationNotes.map((n) => `<li>${escapeHtml(n)}</li>`).join('\n')}</ul>
    </section>

    <section>
      <h2>10. Rencana Aksi Prioritas UX &amp; Performa</h2>
      <ol>${narrative.prioritizedActionPlan.map((a) => `<li>${escapeHtml(a)}</li>`).join('\n')}</ol>
    </section>

    <footer class="footer">
      <span>SentinelUX User Experience &amp; Image Audit Report</span>
      <span>Dibuat: ${escapeHtml(result.finishedAt)}</span>
    </footer>
  </main>
</body>
</html>`;
}
