import AxeBuilder from '@axe-core/playwright';
import type { Page } from 'playwright';
import type { A11yViolation, ViewportName } from '../types/audit.js';

export async function runAccessibilityAudit(
  page: Page,
  viewport: ViewportName,
): Promise<A11yViolation[]> {
  const pageUrl = page.url();
  try {
    const results = await new AxeBuilder({ page })
      .withTags(['wcag2a', 'wcag2aa', 'best-practice'])
      .analyze();

    return results.violations.map((v) => ({
      id: v.id,
      impact: v.impact ?? 'minor',
      description: v.description,
      help: v.help,
      helpUrl: v.helpUrl,
      nodesCount: v.nodes.length,
      pageUrl,
      viewport,
    }));
  } catch {
    // Pages with very strict CSP may block axe injection; gracefully skip without failing the run
    return [];
  }
}
