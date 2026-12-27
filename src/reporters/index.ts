import fs from 'node:fs';
import path from 'node:path';
import type { AiNarrative, RunArtifacts, SecurityAuditResult, UserAuditResult } from '../types/audit.js';
import { renderSecurityHtml, renderUserHtml } from './html-reporter.js';
import { renderSecurityMarkdown, renderUserMarkdown } from './markdown-reporter.js';
import { renderHtmlListToPdf, type PdfJob } from './pdf-exporter.js';

export async function exportSeparateReports(options: {
  runId: string;
  runDir: string;
  security?: { result: SecurityAuditResult; narrative: AiNarrative };
  user?: { result: UserAuditResult; narrative: AiNarrative };
  skipPdf?: boolean;
}): Promise<RunArtifacts> {
  const { runId, runDir, security, user, skipPdf } = options;
  const rawDir = path.join(runDir, 'raw');
  fs.mkdirSync(runDir, { recursive: true });
  fs.mkdirSync(rawDir, { recursive: true });

  const artifacts: RunArtifacts = { runId, runDir, rawDir };
  const pdfJobs: PdfJob[] = [];

  if (security) {
    const mdPath = path.join(runDir, 'security-report.md');
    const htmlPath = path.join(runDir, 'security-report.html');
    const pdfPath = path.join(runDir, 'security-report.pdf');

    const md = renderSecurityMarkdown(security.result, security.narrative);
    const html = renderSecurityHtml(security.result, security.narrative);

    fs.writeFileSync(mdPath, md, 'utf-8');
    fs.writeFileSync(htmlPath, html, 'utf-8');

    artifacts.securityReportPaths = { md: mdPath, html: htmlPath };
    if (!skipPdf) {
      pdfJobs.push({ html, outputPath: pdfPath });
      artifacts.securityReportPaths.pdf = pdfPath;
    }
  }

  if (user) {
    const mdPath = path.join(runDir, 'user-report.md');
    const htmlPath = path.join(runDir, 'user-report.html');
    const pdfPath = path.join(runDir, 'user-report.pdf');

    const md = renderUserMarkdown(user.result, user.narrative);
    const html = renderUserHtml(user.result, user.narrative);

    fs.writeFileSync(mdPath, md, 'utf-8');
    fs.writeFileSync(htmlPath, html, 'utf-8');

    artifacts.userReportPaths = { md: mdPath, html: htmlPath };
    if (!skipPdf) {
      pdfJobs.push({ html, outputPath: pdfPath });
      artifacts.userReportPaths.pdf = pdfPath;
    }
  }

  if (pdfJobs.length > 0) {
    await renderHtmlListToPdf(pdfJobs);
  }

  return artifacts;
}
