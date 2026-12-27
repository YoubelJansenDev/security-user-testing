import { chromium, type Browser } from 'playwright';

export interface PdfJob {
  html: string;
  outputPath: string;
}

/**
 * Renders one or more sanitized HTML reports into A4 PDF files using Playwright Chromium
 * with JavaScript disabled in the browser context for defense-in-depth.
 */
export async function renderHtmlListToPdf(jobs: PdfJob[]): Promise<void> {
  if (jobs.length === 0) return;

  let browser: Browser | undefined;
  try {
    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({ javaScriptEnabled: false });

    try {
      for (const job of jobs) {
        const page = await context.newPage();
        try {
          await page.setContent(job.html, { waitUntil: 'load', timeout: 20_000 });
          await page.pdf({
            path: job.outputPath,
            format: 'A4',
            printBackground: true,
            margin: {
              top: '16mm',
              bottom: '16mm',
              left: '16mm',
              right: '16mm',
            },
          });
        } finally {
          await page.close();
        }
      }
    } finally {
      await context.close();
    }
  } finally {
    if (browser) {
      await browser.close();
    }
  }
}
