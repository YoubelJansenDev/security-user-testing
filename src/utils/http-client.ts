import { validateTargetUrl } from './ssrf-guard.js';

export interface SafeFetchOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxRedirects?: number;
  maxBodyBytes?: number;
  allowLocalTargets: boolean;
}

export interface SafeFetchResponse {
  url: string;
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  bodyText: string;
  redirectChain: string[];
  durationMs: number;
}

export async function safeFetch(
  initialUrl: string,
  options: SafeFetchOptions,
): Promise<SafeFetchResponse> {
  const timeoutMs = options.timeoutMs ?? 8000;
  const maxRedirects = options.maxRedirects ?? 5;
  const maxBodyBytes = options.maxBodyBytes ?? 1_500_000; // 1.5 MB cap

  let currentUrl = initialUrl;
  const redirectChain: string[] = [];
  const startedAt = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const check = await validateTargetUrl(currentUrl, {
      allowLocalTargets: options.allowLocalTargets,
    });
    if (!check.valid || !check.normalizedUrl) {
      throw new Error(check.reason ?? 'URL ditolak oleh SSRF Guard.');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let response: Response;
    try {
      response = await fetch(check.normalizedUrl.toString(), {
        method: options.method ?? 'GET',
        headers: {
          'User-Agent': 'SentinelUX-DefensiveAuditor/1.0',
          ...(options.headers ?? {}),
        },
        body: options.body,
        redirect: 'manual',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (location && hop < maxRedirects) {
        const nextUrl = new URL(location, currentUrl).toString();
        redirectChain.push(currentUrl);
        currentUrl = nextUrl;
        continue;
      }
    }

    const headersObj: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      headersObj[key.toLowerCase()] = value;
    });

    const setCookies =
      typeof response.headers.getSetCookie === 'function'
        ? response.headers.getSetCookie()
        : headersObj['set-cookie']
          ? [headersObj['set-cookie']]
          : [];

    const bodyText = await readLimitedText(response, maxBodyBytes);

    return {
      url: currentUrl,
      status: response.status,
      headers: headersObj,
      setCookies,
      bodyText,
      redirectChain,
      durationMs: Date.now() - startedAt,
    };
  }

  throw new Error(`Terlalu banyak redirect (> ${maxRedirects}) pada ${initialUrl}`);
}

async function readLimitedText(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) {
    return '';
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
        }
        await reader.cancel();
        break;
      }

      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // Return what we safely collected
  }

  const combined = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder('utf-8', { fatal: false }).decode(combined);
}
