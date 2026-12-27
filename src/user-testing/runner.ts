import path from 'node:path';
import { chromium, type Browser, type Page, type Request, type Response } from 'playwright';
import { CHECKLIST_28_CATALOG } from '../security/checklist-28.js';
import type {
  A11yViolation,
  AuditConfig,
  ChecklistFinding,
  ImageFinding,
  LargeJsonPayloadFinding,
  PagePerformanceMetrics,
  ScreenshotEvidence,
  SlowRequestFinding,
  StepExecutionLog,
  UserAuditResult,
  UserScenarioConfig,
  ViewportName,
} from '../types/audit.js';
import { redactDeep, redactText } from '../utils/redact.js';
import { validateTargetUrl } from '../utils/ssrf-guard.js';
import { runAccessibilityAudit } from './a11y-auditor.js';
import { auditPageImages, type ImageNetworkInfo } from './image-auditor.js';
import { CWV_INIT_SCRIPT, collectPagePerformance } from './perf-auditor.js';
import { captureCompressedScreenshot } from './screenshot-helper.js';

const VIEWPORT_SIZES: Record<ViewportName, { width: number; height: number }> = {
  desktop: { width: 1280, height: 800 },
  mobile: { width: 390, height: 844 },
};

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

function collectExtraSecrets(scenarios: UserScenarioConfig[]): string[] {
  const secrets: string[] = [];
  for (const sc of scenarios) {
    for (const step of sc.steps) {
      if (
        step.action === 'fill' &&
        (step.sensitive || /pass|pwd|secret|token|otp/i.test(step.selector))
      ) {
        secrets.push(step.value);
      }
    }
  }
  return secrets;
}

async function discoverExploratoryLinks(page: Page, baseOrigin: string): Promise<string[]> {
  const hrefs = await page.evaluate(() => {
    return Array.from(document.querySelectorAll('a[href]'))
      .map((a) => (a as HTMLAnchorElement).href)
      .filter(Boolean);
  });

  const unique: string[] = [];
  const currentNorm = page.url().split('#')[0];

  for (const href of hrefs) {
    try {
      const parsed = new URL(href);
      if (parsed.origin !== baseOrigin) continue;
      if (/(?:logout|signout|delete|remove|unsubscribe)/i.test(parsed.pathname)) continue;
      const clean = `${parsed.origin}${parsed.pathname}${parsed.search}`;
      if (clean === currentNorm || unique.includes(clean)) continue;
      unique.push(clean);
      if (unique.length >= 2) break;
    } catch {
      // skip invalid URLs
    }
  }
  return unique;
}

export async function runUserAndImageAudit(
  runId: string,
  config: AuditConfig,
  runDir: string,
): Promise<UserAuditResult> {
  const startedAt = new Date();
  const screenshotsDir = path.join(runDir, 'raw', 'screenshots');
  const baseOrigin = new URL(config.targetUrl).origin;
  const extraSecrets = collectExtraSecrets(config.userScenarios);

  const steps: StepExecutionLog[] = [];
  const consoleErrors: UserAuditResult['consoleErrors'] = [];
  const failedRequests: UserAuditResult['failedRequests'] = [];
  const allImageFindings: ImageFinding[] = [];
  const allPerformance: PagePerformanceMetrics[] = [];
  const allA11yViolations: A11yViolation[] = [];
  const screenshots: ScreenshotEvidence[] = [];

  let screenshotCounter = 0;
  let browser: Browser | undefined;

  try {
    browser = await chromium.launch({ headless: true });

    for (const viewport of config.viewports) {
      const context = await browser.newContext({
        viewport: VIEWPORT_SIZES[viewport],
        userAgent:
          viewport === 'mobile'
            ? 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) SentinelUX-Mobile/1.0'
            : 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) SentinelUX-Desktop/1.0',
      });

      const page = await context.newPage();
      await page.addInitScript(CWV_INIT_SCRIPT);

      const imageNetworkMap = new Map<string, ImageNetworkInfo>();
      const requestStartTimes = new Map<Request, number>();
      let pageSlowRequests: SlowRequestFinding[] = [];
      let pageLargeJsonResponses: LargeJsonPayloadFinding[] = [];

      page.on('console', (msg) => {
        if (msg.type() === 'error') {
          consoleErrors.push({
            pageUrl: page.url(),
            viewport,
            type: 'console.error',
            text: redactText(msg.text(), extraSecrets).slice(0, 400),
          });
        }
      });

      page.on('pageerror', (err) => {
        consoleErrors.push({
          pageUrl: page.url(),
          viewport,
          type: 'pageerror',
          text: redactText(err.message, extraSecrets).slice(0, 400),
        });
      });

      page.on('request', (req) => {
        requestStartTimes.set(req, Date.now());
      });

      page.on('requestfailed', (req) => {
        failedRequests.push({
          pageUrl: page.url(),
          viewport,
          url: req.url().slice(0, 300),
          method: req.method(),
          status: req.failure()?.errorText ?? 'REQUEST_FAILED',
        });
      });

      page.on('response', async (res: Response) => {
        const req = res.request();
        const start = requestStartTimes.get(req);
        const durationMs = start ? Date.now() - start : 0;
        const headers = res.headers();
        const contentType = (headers['content-type'] ?? '').toLowerCase();
        const url = res.url();

        if (res.status() >= 400) {
          failedRequests.push({
            pageUrl: page.url(),
            viewport,
            url: url.slice(0, 300),
            method: req.method(),
            status: String(res.status()),
          });
        }

        // Capture image byte size & content-type
        if (req.resourceType() === 'image' || contentType.startsWith('image/')) {
          let sizeBytes = Number(headers['content-length'] ?? 0);
          if (!sizeBytes || Number.isNaN(sizeBytes)) {
            try {
              const body = await res.body();
              sizeBytes = body.byteLength;
            } catch {
              sizeBytes = 0;
            }
          }
          imageNetworkMap.set(url, { sizeBytes, contentType });
        }

        // Track slow API/XHR/fetch calls (Point #24 candidate)
        if (
          (req.resourceType() === 'xhr' || req.resourceType() === 'fetch' || contentType.includes('application/json')) &&
          durationMs > config.performanceThresholds.maxApiResponseMs
        ) {
          pageSlowRequests.push({
            url: url.slice(0, 300),
            method: req.method(),
            durationMs,
            status: res.status(),
          });
        }

        // Track huge unpaginated JSON list responses (Point #23 candidate)
        if (contentType.includes('application/json') && res.status() >= 200 && res.status() < 300) {
          try {
            const body = await res.body();
            const sizeKb = Math.round((body.byteLength / 1024) * 10) / 10;
            let arrayLength: number | undefined;
            if (body.byteLength <= 5 * 1024 * 1024) {
              const parsed: unknown = JSON.parse(body.toString('utf-8'));
              if (Array.isArray(parsed)) {
                arrayLength = parsed.length;
              } else if (
                parsed &&
                typeof parsed === 'object' &&
                Array.isArray((parsed as { data?: unknown }).data)
              ) {
                arrayLength = ((parsed as { data: unknown[] }).data).length;
              }
            }
            if (sizeKb > config.performanceThresholds.maxJsonPayloadKb || (arrayLength !== undefined && arrayLength > 100)) {
              pageLargeJsonResponses.push({
                url: url.slice(0, 300),
                method: req.method(),
                sizeKb,
                arrayLength,
              });
            }
          } catch {
            // ignore unparseable JSON
          }
        }
      });

      const auditedPagesForViewport = new Set<string>();

      const auditCurrentPage = async (label: string) => {
        const currentUrl = page.url();
        screenshotCounter += 1;
        const shot = await captureCompressedScreenshot(page, context, {
          screenshotsDir,
          runDir,
          viewport,
          label,
          index: screenshotCounter,
        });
        screenshots.push(shot);

        if (!auditedPagesForViewport.has(currentUrl)) {
          auditedPagesForViewport.add(currentUrl);
          const imgs = await auditPageImages(
            page,
            imageNetworkMap,
            viewport,
            config.imageThresholds,
          );
          allImageFindings.push(...imgs);

          const perf = await collectPagePerformance(
            page,
            viewport,
            pageSlowRequests,
            pageLargeJsonResponses,
          );
          allPerformance.push(perf);
          pageSlowRequests = [];
          pageLargeJsonResponses = [];

          const a11y = await runAccessibilityAudit(page, viewport);
          allA11yViolations.push(...a11y);
        }

        return shot.relativePath;
      };

      const scenariosToRun: UserScenarioConfig[] =
        config.userScenarios.length > 0
          ? config.userScenarios
          : [
              {
                name: 'Default Exploratory User Journey',
                steps: [
                  {
                    action: 'goto',
                    url: config.targetUrl,
                    description: 'Buka halaman utama aplikasi',
                  },
                  {
                    action: 'wait',
                    ms: 600,
                    description: 'Tunggu konten utama & gambar termuat',
                  },
                ],
              },
            ];

      try {
        for (const scenario of scenariosToRun) {
          for (let stepIdx = 0; stepIdx < scenario.steps.length; stepIdx += 1) {
            const step = scenario.steps[stepIdx]!;
            const stepStart = Date.now();
            const desc = step.description ?? `${step.action}`;

            try {
              if (step.action === 'goto') {
                const resolvedUrl = new URL(step.url, baseOrigin).toString();
                const ssrf = await validateTargetUrl(resolvedUrl, {
                  allowLocalTargets: config.allowLocalTargets,
                });
                if (!ssrf.valid) {
                  throw new Error(ssrf.reason ?? 'URL navigasi ditolak SSRF Guard');
                }
                await page.goto(resolvedUrl, {
                  waitUntil: 'networkidle',
                  timeout: 20_000,
                }).catch(async () => {
                  // Fallback to domcontentloaded for pages with persistent SSE/WebSocket connections
                  await page.goto(resolvedUrl, {
                    waitUntil: 'domcontentloaded',
                    timeout: 20_000,
                  });
                });
                const shotRel = await auditCurrentPage(`${scenario.name}-step-${stepIdx + 1}`);
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                  screenshotRelativePath: shotRel,
                });
              } else if (step.action === 'click') {
                await page.locator(step.selector).first().click({ timeout: 15_000 });
                await page.waitForLoadState('domcontentloaded', { timeout: 10_000 }).catch(() => {});
                const shotRel = await auditCurrentPage(`${scenario.name}-step-${stepIdx + 1}`);
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                  screenshotRelativePath: shotRel,
                });
              } else if (step.action === 'fill') {
                await page.locator(step.selector).first().fill(step.value, { timeout: 15_000 });
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                });
              } else if (step.action === 'press') {
                await page.locator(step.selector).first().press(step.key, { timeout: 15_000 });
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                });
              } else if (step.action === 'wait') {
                if (step.selector) {
                  await page.locator(step.selector).first().waitFor({ timeout: 15_000 });
                } else {
                  await page.waitForTimeout(step.ms ?? 500);
                }
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                });
              } else if (step.action === 'assertText') {
                const locator = step.selector ? page.locator(step.selector).first() : page.locator('body');
                const content = await locator.innerText({ timeout: 15_000 });
                if (!content.toLowerCase().includes(step.text.toLowerCase())) {
                  throw new Error(`Teks "${step.text}" tidak ditemukan pada elemen target.`);
                }
                steps.push({
                  scenarioName: scenario.name,
                  viewport,
                  stepIndex: stepIdx + 1,
                  action: step.action,
                  description: desc,
                  status: 'passed',
                  durationMs: Date.now() - stepStart,
                  url: page.url(),
                });
              }
            } catch (err) {
              let errShot: string | undefined;
              try {
                screenshotCounter += 1;
                const s = await captureCompressedScreenshot(page, context, {
                  screenshotsDir,
                  runDir,
                  viewport,
                  label: `error-${scenario.name}-step-${stepIdx + 1}`,
                  index: screenshotCounter,
                });
                screenshots.push(s);
                errShot = s.relativePath;
              } catch {
                // ignore screenshot error on crashed page
              }
              steps.push({
                scenarioName: scenario.name,
                viewport,
                stepIndex: stepIdx + 1,
                action: step.action,
                description: desc,
                status: 'failed',
                durationMs: Date.now() - stepStart,
                url: page.url(),
                error: redactText(err instanceof Error ? err.message : String(err), extraSecrets),
                screenshotRelativePath: errShot,
              });
            }
          }
        }

        // If user did not supply custom scenarios, explore up to 2 safe same-origin links
        if (config.userScenarios.length === 0) {
          const discoveredLinks = await discoverExploratoryLinks(page, baseOrigin);
          for (let idx = 0; idx < discoveredLinks.length; idx += 1) {
            const link = discoveredLinks[idx]!;
            const stepStart = Date.now();
            try {
              const ssrf = await validateTargetUrl(link, {
                allowLocalTargets: config.allowLocalTargets,
              });
              if (!ssrf.valid) continue;
              await page.goto(link, { waitUntil: 'domcontentloaded', timeout: 15_000 });
              await page.waitForTimeout(400);
              const shotRel = await auditCurrentPage(`explore-${idx + 1}`);
              steps.push({
                scenarioName: 'Default Exploratory User Journey',
                viewport,
                stepIndex: steps.length + 1,
                action: 'goto',
                description: `Eksplorasi tautan internal: ${new URL(link).pathname}`,
                status: 'passed',
                durationMs: Date.now() - stepStart,
                url: page.url(),
                screenshotRelativePath: shotRel,
              });
            } catch (err) {
              steps.push({
                scenarioName: 'Default Exploratory User Journey',
                viewport,
                stepIndex: steps.length + 1,
                action: 'goto',
                description: `Eksplorasi tautan internal: ${link}`,
                status: 'failed',
                durationMs: Date.now() - stepStart,
                url: link,
                error: redactText(err instanceof Error ? err.message : String(err), extraSecrets),
              });
            }
          }
        }
      } finally {
        await context.close();
      }
    }
  } finally {
    if (browser) {
      await browser.close();
    }
  }

  // Aggregate Image Audit metrics
  const heavyImagesCount = allImageFindings.filter(
    (img) => img.fileSizeKb !== null && img.fileSizeKb > config.imageThresholds.maxFileSizeKb,
  ).length;
  const nonModernFormatCount = allImageFindings.filter((img) =>
    img.issues.some((i) => i.includes('format lama')),
  ).length;
  const oversizedCount = allImageFindings.filter((img) =>
    img.issues.some((i) => i.includes('Resolusi gambar terlalu besar')),
  ).length;
  const missingLazyCount = allImageFindings.filter((img) =>
    img.issues.some((i) => i.includes('below-the-fold')),
  ).length;
  const heroLazyCount = allImageFindings.filter((img) =>
    img.issues.some((i) => i.includes('above-the-fold / hero')),
  ).length;
  const brokenCount = allImageFindings.filter((img) => img.isBroken).length;
  const missingAltCount = allImageFindings.filter((img) => !img.hasAlt).length;
  const totalImageTransferKb =
    Math.round(
      allImageFindings.reduce((acc, img) => acc + (img.fileSizeKb ?? 0), 0) * 10,
    ) / 10;

  // Build Checklist Points #20-#24 from real Playwright UX telemetry
  const uxChecklistFindings = buildUxChecklistFindings({
    allImageFindings,
    heavyImagesCount,
    nonModernFormatCount,
    oversizedCount,
    missingLazyCount,
    heroLazyCount,
    brokenCount,
    allPerformance,
  });

  // Compute UX & Performance Score (0..100)
  let score = 100;
  const failedStepsCount = steps.filter((s) => s.status === 'failed').length;
  score -= failedStepsCount * 15;
  score -= Math.min(20, consoleErrors.length * 4);
  score -= Math.min(15, failedRequests.length * 3);
  score -= Math.min(20, brokenCount * 8 + heavyImagesCount * 4 + nonModernFormatCount * 2 + oversizedCount * 3);
  score -= Math.min(10, heroLazyCount * 5 + missingLazyCount * 2);
  score -= Math.min(15, allA11yViolations.length * 3);
  score = Math.max(0, Math.min(100, Math.round(score)));

  const finishedAt = new Date();

  return redactDeep(
    {
      runId,
      targetUrl: config.targetUrl,
      startedAt: startedAt.toISOString(),
      finishedAt: finishedAt.toISOString(),
      durationMs: finishedAt.getTime() - startedAt.getTime(),
      score,
      viewportsTested: config.viewports,
      steps,
      consoleErrors,
      failedRequests,
      imageAudit: {
        totalImages: allImageFindings.length,
        heavyImagesCount,
        nonModernFormatCount,
        oversizedCount,
        missingLazyCount,
        heroLazyCount,
        brokenCount,
        missingAltCount,
        totalImageTransferKb,
        findings: allImageFindings,
      },
      performance: allPerformance,
      accessibility: {
        totalViolations: allA11yViolations.length,
        violations: allA11yViolations,
      },
      screenshots,
      uxChecklistFindings,
    },
    extraSecrets,
  );
}

function buildUxChecklistFindings(params: {
  allImageFindings: ImageFinding[];
  heavyImagesCount: number;
  nonModernFormatCount: number;
  oversizedCount: number;
  missingLazyCount: number;
  heroLazyCount: number;
  brokenCount: number;
  allPerformance: PagePerformanceMetrics[];
}): ChecklistFinding[] {
  const {
    allImageFindings,
    heavyImagesCount,
    nonModernFormatCount,
    oversizedCount,
    missingLazyCount,
    heroLazyCount,
    brokenCount,
    allPerformance,
  } = params;

  const def20 = getDef(20);
  const anySkeleton = allPerformance.some((p) => p.hasSkeletonIndicator);
  const maxCls = Math.max(0, ...allPerformance.map((p) => p.cls ?? 0));
  const p20: ChecklistFinding = {
    pointNumber: 20,
    id: def20.id,
    title: def20.title,
    category: def20.category,
    source: 'ux_runtime',
    status: anySkeleton ? 'PASS' : maxCls > 0.1 ? 'WARN' : 'MANUAL_CHECK',
    severity: maxCls > 0.1 ? 'medium' : 'info',
    summary: anySkeleton
      ? 'Indikasi elemen skeleton/loading state terdeteksi pada halaman.'
      : maxCls > 0.1
        ? `CLS cukup tinggi (${maxCls}); pertimbangkan menambahkan skeleton screen untuk mencegah pergeseran tata letak.`
        : 'Tidak terlihat skeleton screen saat halaman selesai dimuat (verifikasi manual pada state loading data asinkron).',
    evidence: [`CLS tertinggi: ${maxCls}`, `Indikator skeleton DOM: ${anySkeleton}`],
    remediation: def20.defaultRemediation,
  };

  const def21 = getDef(21);
  const imageWeightProblems = heavyImagesCount + nonModernFormatCount + oversizedCount + brokenCount;
  const p21: ChecklistFinding = {
    pointNumber: 21,
    id: def21.id,
    title: def21.title,
    category: def21.category,
    source: 'ux_runtime',
    status:
      brokenCount > 0 || heavyImagesCount > 0
        ? 'FAIL'
        : nonModernFormatCount > 0 || oversizedCount > 0
          ? 'WARN'
          : 'PASS',
    severity:
      brokenCount > 0 || heavyImagesCount > 0
        ? 'high'
        : nonModernFormatCount > 0 || oversizedCount > 0
          ? 'medium'
          : 'info',
    summary:
      allImageFindings.length === 0
        ? 'Tidak ada elemen <img> yang ditemukan pada halaman yang diaudit.'
        : imageWeightProblems === 0
          ? `Seluruh ${allImageFindings.length} gambar sudah optimal (format modern/ringan, dimensi sesuai, tidak ada gambar rusak).`
          : `Ditemukan masalah optimasi pada gambar: ${heavyImagesCount} gambar berat, ${nonModernFormatCount} format lama (non-WebP/AVIF), ${oversizedCount} resolusi oversized, ${brokenCount} gambar rusak.`,
    evidence: allImageFindings
      .filter((i) => i.issues.length > 0)
      .slice(0, 10)
      .map((i) => `${i.src} (${i.format}, ${i.fileSizeKb ?? '?'} KB, ${i.naturalWidth}x${i.naturalHeight}) -> ${i.issues.join(' ')}`),
    remediation: def21.defaultRemediation,
  };

  const def22 = getDef(22);
  const p22: ChecklistFinding = {
    pointNumber: 22,
    id: def22.id,
    title: def22.title,
    category: def22.category,
    source: 'ux_runtime',
    status: heroLazyCount > 0 ? 'FAIL' : missingLazyCount > 0 ? 'WARN' : 'PASS',
    severity: heroLazyCount > 0 ? 'medium' : missingLazyCount > 0 ? 'low' : 'info',
    summary:
      heroLazyCount > 0
        ? `${heroLazyCount} gambar utama (hero / above-the-fold) salah memakai loading="lazy" sehingga berpotensi memperlambat LCP.`
        : missingLazyCount > 0
          ? `${missingLazyCount} gambar di bawah layar (below-the-fold) belum memakai atribut loading="lazy".`
          : 'Penerapan lazy loading gambar (hero vs below-the-fold) sudah tepat.',
    evidence: [
      `Hero image memakai lazy (tidak disarankan): ${heroLazyCount}`,
      `Below-the-fold tanpa lazy: ${missingLazyCount}`,
    ],
    remediation: def22.defaultRemediation,
  };

  const def23 = getDef(23);
  const largeJsonHits = allPerformance.flatMap((p) => p.unpaginatedLargeResponses);
  const p23: ChecklistFinding = {
    pointNumber: 23,
    id: def23.id,
    title: def23.title,
    category: def23.category,
    source: 'ux_runtime',
    status: largeJsonHits.length > 0 ? 'WARN' : 'PASS',
    severity: largeJsonHits.length > 0 ? 'medium' : 'info',
    summary:
      largeJsonHits.length > 0
        ? `Ditemukan ${largeJsonHits.length} respons JSON berukuran besar/banyak item (>100 item) yang berpotensi belum dipaginasi.`
        : 'Tidak terdeteksi respons API JSON berukuran berlebihan tanpa paginasi pada halaman yang dikunjungi.',
    evidence: largeJsonHits.map(
      (r) => `${r.method} ${r.url} -> ${r.sizeKb} KB${r.arrayLength !== undefined ? ` (${r.arrayLength} items)` : ''}`,
    ),
    remediation: def23.defaultRemediation,
  };

  const def24 = getDef(24);
  const slowHits = allPerformance.flatMap((p) => p.slowRequests);
  const p24: ChecklistFinding = {
    pointNumber: 24,
    id: def24.id,
    title: def24.title,
    category: def24.category,
    source: 'ux_runtime',
    status: slowHits.length > 0 ? 'WARN' : 'PASS',
    severity: slowHits.length > 0 ? 'medium' : 'info',
    summary:
      slowHits.length > 0
        ? `Ditemukan ${slowHits.length} panggilan API lambat yang berpotensi perlu optimasi atau dipindahkan ke background job.`
        : 'Seluruh panggilan API/XHR selama pengujian selesai dalam batas waktu yang responsif.',
    evidence: slowHits.map((r) => `${r.method} ${r.url} -> ${r.durationMs}ms (HTTP ${r.status})`),
    remediation: def24.defaultRemediation,
  };

  return [p20, p21, p22, p23, p24];
}
