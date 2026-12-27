import { describe, expect, it } from 'vitest';
import { detectImageFormat, evaluateImageMetrics } from '../src/user-testing/image-auditor.js';

const DEFAULT_THRESHOLDS = {
  maxFileSizeKb: 200,
  maxOversizeRatio: 2.0,
  requireModernFormatAboveKb: 50,
};

describe('Image & Media Weight Auditor', () => {
  it('detects image formats from content-type and URL', () => {
    expect(detectImageFormat('https://cdn.example.com/hero.png', 'image/webp')).toBe('webp');
    expect(detectImageFormat('https://cdn.example.com/banner.jpg')).toBe('jpeg');
    expect(detectImageFormat('https://cdn.example.com/photo.avif')).toBe('avif');
    expect(detectImageFormat('data:image/svg+xml;base64,PHN2Zz4=')).toBe('svg');
  });

  it('flags heavy oversized PNG below the fold without lazy loading and missing alt', () => {
    const finding = evaluateImageMetrics(
      {
        src: 'https://example.com/heavy-photo.png',
        naturalWidth: 3200,
        naturalHeight: 2400,
        renderedWidth: 400,
        renderedHeight: 300,
        isAboveTheFold: false,
        loadingAttr: null,
        hasAlt: false,
        altText: '',
        isBroken: false,
      },
      { sizeBytes: 620 * 1024, contentType: 'image/png' },
      {
        pageUrl: 'https://example.com/',
        viewport: 'desktop',
        thresholds: DEFAULT_THRESHOLDS,
      },
    );

    expect(finding.format).toBe('png');
    expect(finding.fileSizeKb).toBe(620);
    expect(finding.oversizeRatio).toBe(8);
    expect(finding.severity).toBe('high');
    expect(finding.issues.some((i) => i.includes('terlalu berat'))).toBe(true);
    expect(finding.issues.some((i) => i.includes('format lama'))).toBe(true);
    expect(finding.issues.some((i) => i.includes('Resolusi gambar terlalu besar'))).toBe(true);
    expect(finding.issues.some((i) => i.includes('below-the-fold'))).toBe(true);
    expect(finding.issues.some((i) => i.includes('Atribut alt'))).toBe(true);
  });

  it('flags hero (above-the-fold) image that wrongly uses loading="lazy"', () => {
    const finding = evaluateImageMetrics(
      {
        src: 'https://example.com/hero.webp',
        naturalWidth: 1200,
        naturalHeight: 600,
        renderedWidth: 1200,
        renderedHeight: 600,
        isAboveTheFold: true,
        loadingAttr: 'lazy',
        hasAlt: true,
        altText: 'Hero Banner',
        isBroken: false,
      },
      { sizeBytes: 95 * 1024, contentType: 'image/webp' },
      {
        pageUrl: 'https://example.com/',
        viewport: 'desktop',
        thresholds: DEFAULT_THRESHOLDS,
      },
    );

    expect(finding.issues).toHaveLength(1);
    expect(finding.issues[0]).toContain('above-the-fold / hero');
  });

  it('passes an optimized WebP hero image with proper dimensions and alt text', () => {
    const finding = evaluateImageMetrics(
      {
        src: 'https://example.com/hero.webp',
        naturalWidth: 1200,
        naturalHeight: 600,
        renderedWidth: 1180,
        renderedHeight: 590,
        isAboveTheFold: true,
        loadingAttr: null,
        hasAlt: true,
        altText: 'Banner utama produk',
        isBroken: false,
      },
      { sizeBytes: 88 * 1024, contentType: 'image/webp' },
      {
        pageUrl: 'https://example.com/',
        viewport: 'desktop',
        thresholds: DEFAULT_THRESHOLDS,
      },
    );

    expect(finding.issues).toHaveLength(0);
    expect(finding.severity).toBe('info');
  });

  it('flags broken images with high severity', () => {
    const finding = evaluateImageMetrics(
      {
        src: 'https://example.com/missing.webp',
        naturalWidth: 0,
        naturalHeight: 0,
        renderedWidth: 200,
        renderedHeight: 200,
        isAboveTheFold: false,
        loadingAttr: 'lazy',
        hasAlt: true,
        altText: 'Broken image',
        isBroken: true,
      },
      undefined,
      {
        pageUrl: 'https://example.com/',
        viewport: 'mobile',
        thresholds: DEFAULT_THRESHOLDS,
      },
    );

    expect(finding.isBroken).toBe(true);
    expect(finding.severity).toBe('high');
    expect(finding.issues.some((i) => i.includes('broken image'))).toBe(true);
  });
});
