import type { Page } from 'playwright';
import type {
  ImageFinding,
  ImageThresholds,
  Severity,
  ViewportName,
} from '../types/audit.js';

export interface RawDomImage {
  src: string;
  naturalWidth: number;
  naturalHeight: number;
  renderedWidth: number;
  renderedHeight: number;
  isAboveTheFold: boolean;
  loadingAttr: string | null;
  hasAlt: boolean;
  altText: string;
  isBroken: boolean;
}

export interface ImageNetworkInfo {
  sizeBytes: number;
  contentType: string;
}

export function detectImageFormat(src: string, contentType?: string): string {
  const ct = (contentType ?? '').toLowerCase();
  if (ct.includes('image/avif')) return 'avif';
  if (ct.includes('image/webp')) return 'webp';
  if (ct.includes('image/svg')) return 'svg';
  if (ct.includes('image/png')) return 'png';
  if (ct.includes('image/jpeg') || ct.includes('image/jpg')) return 'jpeg';
  if (ct.includes('image/gif')) return 'gif';
  if (ct.includes('image/bmp')) return 'bmp';
  if (ct.includes('image/x-icon') || ct.includes('image/vnd.microsoft.icon')) return 'ico';

  if (src.startsWith('data:image/')) {
    const match = src.match(/^data:image\/([a-z0-9+.-]+)/i);
    return (match?.[1] ?? 'unknown').toLowerCase().replace('svg+xml', 'svg');
  }

  try {
    const pathname = new URL(src).pathname.toLowerCase();
    const ext = pathname.split('.').pop() ?? '';
    if (['webp', 'avif', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'bmp', 'ico'].includes(ext)) {
      return ext === 'jpg' ? 'jpeg' : ext;
    }
  } catch {
    // fallback below
  }
  return 'unknown';
}

export function evaluateImageMetrics(
  raw: RawDomImage,
  networkInfo: ImageNetworkInfo | undefined,
  context: {
    pageUrl: string;
    viewport: ViewportName;
    thresholds: ImageThresholds;
  },
): ImageFinding {
  const format = detectImageFormat(raw.src, networkInfo?.contentType);
  const fileSizeKb =
    networkInfo && networkInfo.sizeBytes > 0
      ? Math.round((networkInfo.sizeBytes / 1024) * 10) / 10
      : null;

  const widthRatio =
    raw.renderedWidth > 0 ? raw.naturalWidth / raw.renderedWidth : 1;
  const heightRatio =
    raw.renderedHeight > 0 ? raw.naturalHeight / raw.renderedHeight : 1;
  const oversizeRatio = Math.round(Math.max(widthRatio, heightRatio) * 100) / 100;

  const issues: string[] = [];
  let severity: Severity = 'info';

  const bumpSeverity = (next: Severity) => {
    const order: Record<Severity, number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4,
    };
    if (order[next] > order[severity]) {
      severity = next;
    }
  };

  if (raw.isBroken) {
    issues.push('Gambar rusak (broken image: gagal dimuat atau naturalWidth === 0).');
    bumpSeverity('high');
  }

  if (fileSizeKb !== null && fileSizeKb > context.thresholds.maxFileSizeKb) {
    issues.push(
      `Ukuran file terlalu berat (${fileSizeKb} KB > batas ${context.thresholds.maxFileSizeKb} KB) sehingga memperlambat waktu muat halaman.`,
    );
    bumpSeverity(fileSizeKb > context.thresholds.maxFileSizeKb * 2.5 ? 'high' : 'medium');
  }

  const isLegacyRaster = ['png', 'jpeg', 'bmp', 'gif'].includes(format);
  if (
    isLegacyRaster &&
    !raw.isBroken &&
    ((fileSizeKb !== null && fileSizeKb >= context.thresholds.requireModernFormatAboveKb) ||
      (fileSizeKb === null && raw.naturalWidth * raw.naturalHeight >= 300_000))
  ) {
    issues.push(
      `Menggunakan format lama (${format.toUpperCase()}${fileSizeKb !== null ? `, ${fileSizeKb} KB` : ''}); konversi ke WebP atau AVIF untuk memperkecil bobot halaman.`,
    );
    bumpSeverity('medium');
  }

  if (
    !raw.isBroken &&
    format !== 'svg' &&
    raw.renderedWidth >= 32 &&
    raw.renderedHeight >= 32 &&
    oversizeRatio > context.thresholds.maxOversizeRatio
  ) {
    issues.push(
      `Resolusi gambar terlalu besar dibanding tampilan (${raw.naturalWidth}x${raw.naturalHeight}px dirender hanya ${Math.round(raw.renderedWidth)}x${Math.round(raw.renderedHeight)}px, rasio ${oversizeRatio}x).`,
    );
    bumpSeverity('medium');
  }

  // Master Blueprint Point #22 + Technical Revision:
  // Hero (above-the-fold) MUST NOT use loading="lazy"; below-the-fold SHOULD use loading="lazy".
  if (raw.isAboveTheFold && raw.loadingAttr?.toLowerCase() === 'lazy') {
    issues.push(
      'Gambar utama di atas layar (above-the-fold / hero) memakai loading="lazy", yang dapat memperlambat Largest Contentful Paint (LCP).',
    );
    bumpSeverity('medium');
  } else if (
    !raw.isAboveTheFold &&
    !raw.isBroken &&
    raw.naturalWidth > 100 &&
    raw.naturalHeight > 100 &&
    raw.loadingAttr?.toLowerCase() !== 'lazy'
  ) {
    issues.push(
      'Gambar di bawah layar (below-the-fold) belum menerapkan atribut loading="lazy".',
    );
    bumpSeverity('low');
  }

  if (!raw.hasAlt) {
    issues.push('Atribut alt kosong atau tidak ada (berdampak pada aksesibilitas & SEO).');
    bumpSeverity('low');
  }

  return {
    src: raw.src.slice(0, 500),
    pageUrl: context.pageUrl,
    viewport: context.viewport,
    format,
    fileSizeKb,
    naturalWidth: raw.naturalWidth,
    naturalHeight: raw.naturalHeight,
    renderedWidth: Math.round(raw.renderedWidth),
    renderedHeight: Math.round(raw.renderedHeight),
    oversizeRatio,
    isAboveTheFold: raw.isAboveTheFold,
    loadingAttr: raw.loadingAttr,
    hasAlt: raw.hasAlt,
    altText: raw.altText.slice(0, 120),
    isBroken: raw.isBroken,
    issues,
    severity,
  };
}

export async function auditPageImages(
  page: Page,
  imageNetworkMap: Map<string, ImageNetworkInfo>,
  viewport: ViewportName,
  thresholds: ImageThresholds,
): Promise<ImageFinding[]> {
  const pageUrl = page.url();
  const rawImages = await page.evaluate((): RawDomImage[] => {
    const imgs = Array.from(document.querySelectorAll('img'));
    const viewportHeight = window.innerHeight || 800;

    return imgs.slice(0, 150).map((img) => {
      const rect = img.getBoundingClientRect();
      const src = img.currentSrc || img.src || img.getAttribute('src') || '';
      const isVisible = rect.width > 0 && rect.height > 0;
      const isAboveTheFold = isVisible && rect.top < viewportHeight && rect.bottom > 0;
      const alt = img.getAttribute('alt') ?? '';

      return {
        src,
        naturalWidth: img.naturalWidth || 0,
        naturalHeight: img.naturalHeight || 0,
        renderedWidth: rect.width || 0,
        renderedHeight: rect.height || 0,
        isAboveTheFold,
        loadingAttr: img.getAttribute('loading'),
        hasAlt: img.hasAttribute('alt') && alt.trim().length > 0,
        altText: alt,
        isBroken: !img.complete || img.naturalWidth === 0,
      };
    });
  });

  return rawImages
    .filter((img) => Boolean(img.src))
    .map((raw) =>
      evaluateImageMetrics(raw, imageNetworkMap.get(raw.src), {
        pageUrl,
        viewport,
        thresholds,
      }),
    );
}
