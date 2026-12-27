#!/usr/bin/env node
import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { Command } from 'commander';
import { executeAuditPipeline, renderExistingRun } from '../orchestrator/index.js';
import type { AiMode, AiProviderName, AuditMode } from '../types/audit.js';
import { resolveAuditConfig } from '../utils/config-schema.js';

const program = new Command();

program
  .name('sentinel-ux')
  .description(
    'SentinelUX — Defensive 28-Point Security Audit & Playwright User/UX/Image Audit Engine with Separate Dual Reports',
  )
  .version('1.0.0');

program
  .command('audit')
  .description('Jalankan audit keamanan defensif 28 poin dan/atau simulasi user, UX & gambar berat')
  .option('-u, --url <targetUrl>', 'URL website atau API target yang akan diaudit')
  .option('-c, --config <path>', 'Path file konfigurasi JSON (contoh: ./config/audit.config.example.json)')
  .option('-s, --source <dir>', 'Opsional: path direktori source code lokal untuk SAST & npm audit')
  .option('-m, --mode <mode>', 'Mode audit: all | security | user')
  .option('--ai-mode <aiMode>', 'Mode analisis AI: agent | api | none')
  .option('--ai-provider <provider>', 'Provider AI saat --ai-mode api: gemini | openai | anthropic | ollama')
  .option('--ai-model <model>', 'Override nama model AI')
  .option('--allow-local', 'Izinkan target localhost / IP privat (hanya untuk server dev lokal Anda)')
  .option('-o, --reports-dir <dir>', 'Direktori penyimpanan output laporan (default: ./reports)')
  .option('--fail-on-critical', 'Keluar dengan exit code 1 jika ada temuan FAIL kritis/tinggi (untuk CI/CD)')
  .option('--skip-pdf', 'Lewati render PDF (hanya hasilkan .md dan .html)')
  .action(async (opts) => {
    try {
      let rawFileConfig: unknown;
      if (opts.config) {
        const configPath = path.resolve(String(opts.config));
        if (!fs.existsSync(configPath)) {
          throw new Error(`File konfigurasi tidak ditemukan: ${configPath}`);
        }
        const stat = fs.statSync(configPath);
        if (stat.size > 512 * 1024) {
          throw new Error('Ukuran file konfigurasi melebihi batas maksimal 512 KB.');
        }
        rawFileConfig = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
      }

      const config = resolveAuditConfig(rawFileConfig, {
        targetUrl: opts.url ? String(opts.url) : undefined,
        sourceDir: opts.source ? String(opts.source) : undefined,
        mode: opts.mode as AuditMode | undefined,
        aiMode: opts.aiMode as AiMode | undefined,
        aiProvider: opts.aiProvider as AiProviderName | undefined,
        aiModel: opts.aiModel ? String(opts.aiModel) : undefined,
        allowLocalTargets: opts.allowLocal ? true : undefined,
        reportsDir: opts.reportsDir ? String(opts.reportsDir) : undefined,
        failOnCritical: opts.failOnCritical ? true : undefined,
        skipPdf: opts.skipPdf ? true : undefined,
      });

      console.log('====================================================================');
      console.log(' SentinelUX — Defensive Security & User Experience Audit Engine');
      console.log('====================================================================');
      console.log(` Target URL  : ${config.targetUrl}`);
      console.log(` Audit Mode  : ${config.mode}`);
      console.log(` AI Mode     : ${config.aiMode}${config.aiMode === 'api' ? ` (${config.aiProvider})` : ''}`);
      if (config.sourceDir) {
        console.log(` SAST Source : ${path.resolve(config.sourceDir)}`);
      }
      console.log('--------------------------------------------------------------------');
      console.log(' Menjalankan audit...');

      const outcome = await executeAuditPipeline(config);

      console.log('');
      console.log(` Audit selesai! Run ID: ${outcome.runId}`);

      if (outcome.securityResult) {
        const s = outcome.securityResult;
        console.log(
          ` [Track 1 - Security] Skor: ${s.score}/100 | PASS: ${s.counts.pass} | WARN: ${s.counts.warn} | FAIL: ${s.counts.fail} | MANUAL: ${s.counts.manual}`,
        );
      }

      if (outcome.userResult) {
        const u = outcome.userResult;
        const img = u.imageAudit;
        console.log(
          ` [Track 2 - User/UX ] Skor: ${u.score}/100 | Gambar: ${img.totalImages} (Berat: ${img.heavyImagesCount}, Non-WebP: ${img.nonModernFormatCount}, Oversized: ${img.oversizedCount}, Broken: ${img.brokenCount}) | Console Err: ${u.consoleErrors.length} | A11y: ${u.accessibility.totalViolations}`,
        );
      }

      if (outcome.warnings.length > 0) {
        console.log('');
        console.log(' Catatan:');
        for (const w of outcome.warnings) {
          console.log(`  - ${w}`);
        }
      }

      console.log('');
      console.log(' Dokumen Laporan Terpisah Dihasilkan:');
      if (outcome.artifacts.securityReportPaths) {
        const p = outcome.artifacts.securityReportPaths;
        console.log('  [Dokumen 1 - Security Report]');
        console.log(`   - Markdown : ${p.md}`);
        console.log(`   - HTML     : ${p.html}`);
        if (p.pdf) console.log(`   - PDF      : ${p.pdf}`);
      }
      if (outcome.artifacts.userReportPaths) {
        const p = outcome.artifacts.userReportPaths;
        console.log('  [Dokumen 2 - User, UX & Image Report]');
        console.log(`   - Markdown : ${p.md}`);
        console.log(`   - HTML     : ${p.html}`);
        if (p.pdf) console.log(`   - PDF      : ${p.pdf}`);
      }

      if (config.aiMode === 'agent' && outcome.artifacts.agentPromptPaths) {
        console.log('');
        console.log(' [AI Mode = agent] Instruksi untuk AI Coding Agent (misal Antigravity):');
        console.log(`  1. Baca raw findings di: ${outcome.artifacts.rawDir}`);
        if (outcome.artifacts.agentPromptPaths.securityPrompt) {
          console.log(`  2. Brief Security : ${outcome.artifacts.agentPromptPaths.securityPrompt}`);
        }
        if (outcome.artifacts.agentPromptPaths.userPrompt) {
          console.log(`  3. Brief User/UX  : ${outcome.artifacts.agentPromptPaths.userPrompt}`);
        }
        console.log(`  4. Setelah menulis JSON analisis, render ulang dokumen final:`);
        console.log(`     npm run render -- --run-id ${outcome.runId}`);
      }

      if (config.failOnCritical && outcome.securityResult) {
        const hasCriticalFail = outcome.securityResult.findings.some(
          (f) => f.status === 'FAIL' && (f.severity === 'critical' || f.severity === 'high'),
        );
        if (hasCriticalFail) {
          console.error('\n [CI Gate] Ditemukan temuan FAIL berseverity critical/high (--fail-on-critical).');
          process.exit(1);
        }
      }
    } catch (err) {
      console.error(`\n[SentinelUX Error] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

program
  .command('render')
  .description('Render ulang 2 dokumen laporan terpisah (.md, .html, .pdf) dari raw findings & analisis AI Agent')
  .requiredOption('--run-id <uuid>', 'UUID runId dari eksekusi audit sebelumnya')
  .option('-o, --reports-dir <dir>', 'Direktori laporan (default: ./reports)', './reports')
  .option('--skip-pdf', 'Lewati render PDF')
  .action(async (opts) => {
    try {
      const artifacts = await renderExistingRun({
        runId: String(opts.runId),
        reportsDir: String(opts.reportsDir),
        skipPdf: Boolean(opts.skipPdf),
      });

      console.log(`Laporan terpisah untuk runId ${artifacts.runId} berhasil dirender ulang:`);
      if (artifacts.securityReportPaths) {
        console.log(` - Security MD   : ${artifacts.securityReportPaths.md}`);
        console.log(` - Security HTML : ${artifacts.securityReportPaths.html}`);
        if (artifacts.securityReportPaths.pdf) {
          console.log(` - Security PDF  : ${artifacts.securityReportPaths.pdf}`);
        }
      }
      if (artifacts.userReportPaths) {
        console.log(` - User/UX MD    : ${artifacts.userReportPaths.md}`);
        console.log(` - User/UX HTML  : ${artifacts.userReportPaths.html}`);
        if (artifacts.userReportPaths.pdf) {
          console.log(` - User/UX PDF   : ${artifacts.userReportPaths.pdf}`);
        }
      }
    } catch (err) {
      console.error(`\n[SentinelUX Render Error] ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  });

program.parseAsync(process.argv);
