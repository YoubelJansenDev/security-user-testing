import type { Page } from 'playwright';
import type {
  LargeJsonPayloadFinding,
  PagePerformanceMetrics,
  SlowRequestFinding,
  ViewportName,
} from '../types/audit.js';

export const CWV_INIT_SCRIPT = `
(() => {
  window.__sentinelMetrics = { lcpMs: null, cls: 0 };
  try {
    new PerformanceObserver((entryList) => {
      const entries = entryList.getEntries();
      const last = entries[entries.length - 1];
      if (last) {
        window.__sentinelMetrics.lcpMs = Math.round(last.startTime);
      }
    }).observe({ type: 'largest-contentful-paint', buffered: true });
  } catch {}

  try {
    new PerformanceObserver((entryList) => {
      for (const entry of entryList.getEntries()) {
        if (!entry.hadRecentInput) {
          window.__sentinelMetrics.cls += entry.value || 0;
        }
      }
    }).observe({ type: 'layout-shift', buffered: true });
  } catch {}
})();
`;

export async function collectPagePerformance(
  page: Page,
  viewport: ViewportName,
  slowRequests: SlowRequestFinding[],
  unpaginatedLargeResponses: LargeJsonPayloadFinding[],
): Promise<PagePerformanceMetrics> {
  const pageUrl = page.url();

  const browserStats = await page.evaluate(() => {
    const navEntries = performance.getEntriesByType('navigation') as PerformanceNavigationTiming[];
    const nav = navEntries[0];
    const resources = performance.getEntriesByType('resource') as PerformanceResourceTiming[];

    let totalTransferBytes = 0;
    for (const r of resources) {
      totalTransferBytes += r.transferSize || r.encodedBodySize || 0;
    }

    const custom = (
      window as unknown as { __sentinelMetrics?: { lcpMs: number | null; cls: number } }
    ).__sentinelMetrics;

    const skeletonNode = document.querySelector(
      '[class*="skeleton" i], [class*="shimmer" i], [data-skeleton], [aria-busy="true"], .animate-pulse',
    );

    return {
      ttfbMs: nav ? Math.round(nav.responseStart - nav.requestStart) : null,
      domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
      loadMs: nav ? Math.round(nav.loadEventEnd) : null,
      lcpMs: custom?.lcpMs ?? null,
      cls: custom ? Math.round(custom.cls * 1000) / 1000 : null,
      hasSkeletonIndicator: Boolean(skeletonNode),
      totalTransferKb: Math.round((totalTransferBytes / 1024) * 10) / 10,
    };
  });

  return {
    pageUrl,
    viewport,
    ttfbMs: browserStats.ttfbMs,
    domContentLoadedMs: browserStats.domContentLoadedMs,
    loadMs: browserStats.loadMs,
    lcpMs: browserStats.lcpMs,
    cls: browserStats.cls,
    hasSkeletonIndicator: browserStats.hasSkeletonIndicator,
    totalTransferKb: browserStats.totalTransferKb,
    slowRequests: [...slowRequests],
    unpaginatedLargeResponses: [...unpaginatedLargeResponses],
  };
}
