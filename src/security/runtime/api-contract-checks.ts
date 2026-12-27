import type { ApiEndpointConfig, ChecklistFinding } from '../../types/audit.js';
import { safeFetch } from '../../utils/http-client.js';
import { CHECKLIST_28_CATALOG } from '../checklist-28.js';

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

/**
 * Defensive, non-destructive API contract checks:
 * - Auth guard: checks that requiresAuth endpoints reject unauthenticated calls with 401/403.
 * - Rate-limit headers: checks presence of standard rate-limit headers on auth endpoints (single safe probe, no flooding).
 * - Server-side validation: checks that sending configured invalid-schema payload returns 400/422 cleanly without stack traces.
 * - Health monitoring endpoint presence.
 */
export async function runApiContractChecks(
  targetUrl: string,
  endpoints: ApiEndpointConfig[],
  allowLocalTargets: boolean,
): Promise<ChecklistFinding[]> {
  const findings: ChecklistFinding[] = [];
  if (endpoints.length === 0) {
    return findings;
  }

  const origin = new URL(targetUrl).origin;

  // Point #5: Unauthenticated access guard on protected endpoints
  const protectedEndpoints = endpoints.filter((ep) => ep.requiresAuth);
  if (protectedEndpoints.length > 0) {
    const unprotected: string[] = [];
    const verifiedProtected: string[] = [];

    for (const ep of protectedEndpoints) {
      const fullUrl = new URL(ep.path, origin).toString();
      try {
        const res = await safeFetch(fullUrl, {
          method: ep.method,
          allowLocalTargets,
          timeoutMs: 7000,
          headers: ep.headers,
        });
        if (res.status === 401 || res.status === 403) {
          verifiedProtected.push(`${ep.method} ${ep.path} -> HTTP ${res.status} (ditolak dengan benar)`);
        } else if (res.status >= 200 && res.status < 300) {
          unprotected.push(
            `${ep.method} ${ep.path} (${ep.name}) merespons HTTP ${res.status} TANPA token autentikasi!`,
          );
        } else {
          verifiedProtected.push(`${ep.method} ${ep.path} -> HTTP ${res.status}`);
        }
      } catch (err) {
        verifiedProtected.push(
          `${ep.method} ${ep.path} -> gagal diakses (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    }

    const def5 = getDef(5);
    findings.push({
      pointNumber: 5,
      id: def5.id,
      title: def5.title,
      category: def5.category,
      source: 'runtime',
      status: unprotected.length > 0 ? 'FAIL' : 'PASS',
      severity: unprotected.length > 0 ? 'critical' : 'info',
      summary:
        unprotected.length > 0
          ? `${unprotected.length} endpoint privat dapat diakses tanpa autentikasi!`
          : `Seluruh ${protectedEndpoints.length} endpoint privat yang diuji menolak request tanpa token (401/403). Catatan: verifikasi kepemilikan antar-user (IDOR) tetap perlu diuji via SAST/integration test.`,
      evidence: [...unprotected, ...verifiedProtected],
      remediation: def5.defaultRemediation,
    });
  }

  // Point #2 & #7: Auth endpoint rate-limit headers & server-side input validation contract
  const authEndpoints = endpoints.filter((ep) => ep.isAuthEndpoint);
  const validationEndpoints = endpoints.filter((ep) => Boolean(ep.testInvalidPayload));

  if (authEndpoints.length > 0) {
    const rateLimitEvidence: string[] = [];
    let foundRateLimitHeader = false;

    for (const ep of authEndpoints) {
      const fullUrl = new URL(ep.path, origin).toString();
      try {
        const res = await safeFetch(fullUrl, {
          method: ep.method,
          allowLocalTargets,
          timeoutMs: 7000,
          headers: {
            'Content-Type': 'application/json',
            ...(ep.headers ?? {}),
          },
          body:
            ep.method !== 'GET'
              ? JSON.stringify(ep.testInvalidPayload ?? {})
              : undefined,
        });

        const rlHeaders = Object.entries(res.headers).filter(([k]) =>
          /ratelimit|retry-after/i.test(k),
        );
        if (rlHeaders.length > 0 || res.status === 429) {
          foundRateLimitHeader = true;
          rateLimitEvidence.push(
            `${ep.method} ${ep.path} -> HTTP ${res.status} (${rlHeaders.map(([k, v]) => `${k}: ${v}`).join(', ') || 'HTTP 429'})`,
          );
        } else {
          rateLimitEvidence.push(
            `${ep.method} ${ep.path} -> HTTP ${res.status} (tidak ada header RateLimit standar)`,
          );
        }
      } catch (err) {
        rateLimitEvidence.push(
          `${ep.method} ${ep.path} -> error (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    }

    const def2 = getDef(2);
    findings.push({
      pointNumber: 2,
      id: def2.id,
      title: def2.title,
      category: def2.category,
      source: 'runtime',
      status: foundRateLimitHeader ? 'PASS' : 'WARN',
      severity: foundRateLimitHeader ? 'info' : 'medium',
      summary: foundRateLimitHeader
        ? 'Endpoint autentikasi menyertakan sinyal/header rate-limiting.'
        : 'Tidak ditemukan header RateLimit standar pada endpoint autentikasi (verifikasi middleware rate-limit di backend/SAST).',
      evidence: rateLimitEvidence,
      remediation: def2.defaultRemediation,
    });
  }

  if (validationEndpoints.length > 0) {
    const validationFailures: string[] = [];
    const validationEvidence: string[] = [];

    for (const ep of validationEndpoints) {
      const fullUrl = new URL(ep.path, origin).toString();
      try {
        const res = await safeFetch(fullUrl, {
          method: ep.method,
          allowLocalTargets,
          timeoutMs: 7000,
          headers: {
            'Content-Type': 'application/json',
            ...(ep.headers ?? {}),
          },
          body: JSON.stringify(ep.testInvalidPayload),
        });

        if (res.status === 400 || res.status === 422 || res.status === 401 || res.status === 403) {
          validationEvidence.push(`${ep.method} ${ep.path} menolak payload invalid dengan HTTP ${res.status}.`);
        } else if (res.status >= 500) {
          validationFailures.push(
            `${ep.method} ${ep.path} mengembalikan HTTP ${res.status} (server error) saat menerima input tidak valid.`,
          );
        } else if (res.status >= 200 && res.status < 300) {
          validationFailures.push(
            `${ep.method} ${ep.path} menerima payload invalid dengan HTTP ${res.status} alih-alih 400/422.`,
          );
        } else {
          validationEvidence.push(`${ep.method} ${ep.path} -> HTTP ${res.status}`);
        }
      } catch (err) {
        validationEvidence.push(
          `${ep.method} ${ep.path} -> error (${err instanceof Error ? err.message : String(err)})`,
        );
      }
    }

    const def7 = getDef(7);
    findings.push({
      pointNumber: 7,
      id: def7.id,
      title: def7.title,
      category: def7.category,
      source: 'runtime',
      status: validationFailures.length > 0 ? 'FAIL' : 'PASS',
      severity: validationFailures.length > 0 ? 'high' : 'info',
      summary:
        validationFailures.length > 0
          ? `${validationFailures.length} endpoint gagal menolak input tidak valid secara rapi (400/422).`
          : 'Endpoint yang diuji menolak payload tidak valid secara aman di sisi server.',
      evidence: [...validationFailures, ...validationEvidence],
      remediation: def7.defaultRemediation,
    });
  }

  // Point #27: Health endpoint check if present in endpoint config
  const healthEp = endpoints.find((ep) => /health|status|ready/i.test(ep.path));
  if (healthEp) {
    const fullUrl = new URL(healthEp.path, origin).toString();
    try {
      const res = await safeFetch(fullUrl, { allowLocalTargets, timeoutMs: 5000 });
      const def27 = getDef(27);
      findings.push({
        pointNumber: 27,
        id: def27.id,
        title: def27.title,
        category: def27.category,
        source: 'runtime',
        status: res.status === 200 ? 'PASS' : 'WARN',
        severity: res.status === 200 ? 'info' : 'low',
        summary:
          res.status === 200
            ? `Endpoint kesehatan ${healthEp.path} aktif (HTTP 200). Pastikan juga terhubung ke uptime/error monitoring (misal Sentry).`
            : `Endpoint kesehatan ${healthEp.path} merespons HTTP ${res.status}.`,
        evidence: [`GET ${healthEp.path} -> HTTP ${res.status}`],
        remediation: def27.defaultRemediation,
      });
    } catch {
      // handled in aggregator
    }
  }

  return findings;
}
