import dns from 'node:dns/promises';
import net from 'node:net';

const CLOUD_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'fd00:ec2::254',
]);

function normalizeHost(hostname: string): string {
  return hostname.replace(/^\[|\]$/g, '').toLowerCase();
}

export function isCloudMetadataIpOrHost(hostOrIp: string): boolean {
  const clean = normalizeHost(hostOrIp);
  if (CLOUD_METADATA_HOSTS.has(clean)) {
    return true;
  }
  // Link-local 169.254.0.0/16 is commonly used for cloud metadata services
  if (clean.startsWith('169.254.')) {
    return true;
  }
  return false;
}

export function isPrivateOrLoopbackIp(ip: string): boolean {
  const clean = normalizeHost(ip);

  if (clean === 'localhost' || clean.endsWith('.localhost')) {
    return true;
  }

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  const ipv4Mapped = clean.startsWith('::ffff:') ? clean.slice(7) : clean;

  if (net.isIPv4(ipv4Mapped)) {
    const parts = ipv4Mapped.split('.').map(Number);
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;

    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }

  if (net.isIPv6(clean)) {
    if (clean === '::1' || clean === '::') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA
    if (clean.startsWith('fe8') || clean.startsWith('fe9') || clean.startsWith('fea') || clean.startsWith('feb')) {
      return true; // Link-local fe80::/10
    }
    return false;
  }

  return false;
}

export interface SsrfValidationResult {
  valid: boolean;
  normalizedUrl?: URL;
  reason?: string;
}

/**
 * Validates URL syntax, protocol, and host/IP policy (SSRF protection).
 * Cloud metadata endpoints are ALWAYS blocked even when allowLocalTargets is true.
 */
export async function validateTargetUrl(
  rawUrl: string,
  options: { allowLocalTargets: boolean; resolveDns?: boolean },
): Promise<SsrfValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { valid: false, reason: `URL tidak valid: "${rawUrl}"` };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      valid: false,
      reason: `Protokol "${parsed.protocol}" dilarang. Hanya http: dan https: yang diizinkan.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      reason: 'URL tidak boleh menyertakan kredensial (username:password) secara langsung.',
    };
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) {
    return { valid: false, reason: 'Hostname kosong pada URL target.' };
  }

  if (isCloudMetadataIpOrHost(host)) {
    return {
      valid: false,
      reason: `Akses ke host metadata cloud (${host}) diblokir secara permanen oleh SSRF Guard.`,
    };
  }

  if (!options.allowLocalTargets && isPrivateOrLoopbackIp(host)) {
    return {
      valid: false,
      reason: `Target lokal/privat (${host}) diblokir secara default oleh SSRF Guard. Gunakan --allow-local atau ALLOW_LOCAL_TARGETS=true hanya untuk menguji server lokal milik Anda.`,
    };
  }

  const shouldResolveDns = options.resolveDns ?? true;
  if (shouldResolveDns && !net.isIP(host) && host !== 'localhost') {
    try {
      const records = await dns.lookup(host, { all: true });
      for (const record of records) {
        if (isCloudMetadataIpOrHost(record.address)) {
          return {
            valid: false,
            reason: `Hostname ${host} mengarah ke alamat metadata cloud (${record.address}) dan diblokir oleh SSRF Guard.`,
          };
        }
        if (!options.allowLocalTargets && isPrivateOrLoopbackIp(record.address)) {
          return {
            valid: false,
            reason: `Hostname ${host} mengarah ke IP privat/loopback (${record.address}) dan diblokir oleh SSRF Guard.`,
          };
        }
      }
    } catch {
      // Allow downstream fetch/Playwright to surface clean reachability error if DNS fails
    }
  }

  return { valid: true, normalizedUrl: parsed };
}
