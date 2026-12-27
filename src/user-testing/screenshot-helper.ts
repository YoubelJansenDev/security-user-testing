import fs from 'node:fs';
import path from 'node:path';
import type { BrowserContext, Page } from 'playwright';
import type { ScreenshotEvidence, ViewportName } from '../types/audit.js';

function sanitizeFileSlug(input: string): string {
  return input
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60) || 'screen';
}

/**
 * Captures a page screenshot and compresses it into WebP via an isolated Chromium canvas
 * (no native sharp binary needed), falling back cleanly to JPEG if WebP encoding fails.
 */
export async function captureCompressedScreenshot(
  page: Page,
  context: BrowserContext,
  options: {
    screenshotsDir: string;
    runDir: string;
    viewport: ViewportName;
    label: string;
    index: number;
  },
): Promise<ScreenshotEvidence> {
  fs.mkdirSync(options.screenshotsDir, { recursive: true });
  const slug = `${String(options.index).padStart(2, '0')}-${options.viewport}-${sanitizeFileSlug(options.label)}`;

  const pngBuffer = await page.screenshot({
    type: 'png',
    fullPage: false,
    timeout: 15_000,
  });

  // Convert PNG buffer to compressed WebP via a blank helper page's Canvas API
  let webpBuffer: Buffer | null = null;
  const helperPage = await context.newPage();
  try {
    const base64Png = pngBuffer.toString('base64');
    const dataUrl = await helperPage.evaluate(async (pngB64: string) => {
      const img = new Image();
      img.src = `data:image/png;base64,${pngB64}`;
      await img.decode();
      const canvas = document.createElement('canvas');
      canvas.width = img.naturalWidth;
      canvas.height = img.naturalHeight;
      const ctx = canvas.getContext('2d');
      if (!ctx) return null;
      ctx.drawImage(img, 0, 0);
      const out = canvas.toDataURL('image/webp', 0.8);
      return out.startsWith('data:image/webp;base64,') ? out : null;
    }, base64Png);

    if (dataUrl) {
      webpBuffer = Buffer.from(dataUrl.replace(/^data:image\/webp;base64,/, ''), 'base64');
    }
  } catch {
    webpBuffer = null;
  } finally {
    await helperPage.close();
  }

  if (webpBuffer && webpBuffer.length > 0) {
    const absolutePath = path.join(options.screenshotsDir, `${slug}.webp`);
    fs.writeFileSync(absolutePath, webpBuffer);
    return {
      absolutePath,
      relativePath: path.relative(options.runDir, absolutePath).replace(/\\/g, '/'),
      viewport: options.viewport,
      label: options.label,
      pageUrl: page.url(),
      mimeType: 'image/webp',
    };
  }

  // Fallback to compressed JPEG
  const jpegBuffer = await page.screenshot({
    type: 'jpeg',
    quality: 78,
    fullPage: false,
    timeout: 15_000,
  });
  const absolutePath = path.join(options.screenshotsDir, `${slug}.jpg`);
  fs.writeFileSync(absolutePath, jpegBuffer);
  return {
    absolutePath,
    relativePath: path.relative(options.runDir, absolutePath).replace(/\\/g, '/'),
    viewport: options.viewport,
    label: options.label,
    pageUrl: page.url(),
    mimeType: 'image/jpeg',
  };
}
