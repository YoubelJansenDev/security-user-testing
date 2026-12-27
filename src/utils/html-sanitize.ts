const HTML_ESCAPE_MAP: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

export function escapeHtml(input: string): string {
  return input.replace(/[&<>"'`]/g, (char) => HTML_ESCAPE_MAP[char] ?? char);
}

/**
 * Allows only safe http/https URLs or clean relative paths (for local report assets).
 * Blocks javascript:, data:text/html, vbscript:, etc.
 */
export function safeHref(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '#';

  if (trimmed.startsWith('./') || trimmed.startsWith('raw/')) {
    if (trimmed.includes('..') || /[\s"'<>]/.test(trimmed)) {
      return '#';
    }
    return escapeHtml(trimmed);
  }

  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return escapeHtml(parsed.toString());
    }
  } catch {
    return '#';
  }

  return '#';
}
