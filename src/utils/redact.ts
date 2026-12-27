const SECRET_PATTERNS: Array<{ name: string; regex: RegExp; replacement: string }> = [
  {
    name: 'Google/Gemini API Key',
    regex: /AIza[0-9A-Za-z\-_]{35}/g,
    replacement: '[REDACTED_GOOGLE_API_KEY]',
  },
  {
    name: 'OpenAI / Anthropic Secret Key',
    regex: /\bsk-(?:proj-|ant-)?[A-Za-z0-9\-_]{20,}/g,
    replacement: '[REDACTED_API_KEY]',
  },
  {
    name: 'AWS Access Key ID',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED_AWS_KEY]',
  },
  {
    name: 'GitHub Token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    name: 'Stripe Live/Test Secret Key',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    replacement: '[REDACTED_STRIPE_KEY]',
  },
  {
    name: 'JWT Token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED_JWT]',
  },
  {
    name: 'Bearer Token',
    regex: /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi,
    replacement: '$1[REDACTED_TOKEN]',
  },
  {
    name: 'Private Key Block',
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    name: 'Sensitive Key-Value Pair',
    regex: /((?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*["']?)([^"'\s,;}{]{4,})/gi,
    replacement: '$1[REDACTED]',
  },
];

const SENSITIVE_HEADER_KEYS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
]);

export function redactText(input: string, extraSecrets: string[] = []): string {
  let output = input;

  for (const secret of extraSecrets) {
    if (secret && secret.length >= 4) {
      output = output.split(secret).join('[REDACTED_CREDENTIAL]');
    }
  }

  for (const pattern of SECRET_PATTERNS) {
    output = output.replace(pattern.regex, pattern.replacement);
  }

  return output;
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (SENSITIVE_HEADER_KEYS.has(lower)) {
      if (lower === 'set-cookie') {
        // Keep cookie attributes (HttpOnly, Secure, SameSite) while redacting the actual cookie value
        result[key] = value.replace(/^([^=]+)=([^;]*)/, '$1=[REDACTED_COOKIE_VALUE]');
      } else {
        result[key] = '[REDACTED_HEADER]';
      }
    } else {
      result[key] = redactText(value);
    }
  }
  return result;
}

export function redactDeep<T>(value: T, extraSecrets: string[] = []): T {
  if (typeof value === 'string') {
    return redactText(value, extraSecrets) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactDeep(item, extraSecrets)) as T;
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(password|secret|token|apiKey|api_key|authorization|cookie)$/i.test(k)) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = redactDeep(v, extraSecrets);
      }
    }
    return out as T;
  }
  return value;
}
