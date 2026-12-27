import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { promisify } from 'node:util';
import type { ChecklistFinding } from '../../types/audit.js';
import { CHECKLIST_28_CATALOG } from '../checklist-28.js';

const execFileAsync = promisify(execFile);

function getDef(pointNumber: number) {
  const def = CHECKLIST_28_CATALOG.find((item) => item.pointNumber === pointNumber);
  if (!def) throw new Error(`Missing checklist definition #${pointNumber}`);
  return def;
}

interface NpmAuditSummary {
  info?: number;
  low?: number;
  moderate?: number;
  high?: number;
  critical?: number;
  total?: number;
}

export async function runDependencyAudit(sourceDir: string): Promise<{
  executed: boolean;
  finding: ChecklistFinding;
}> {
  const def25 = getDef(25);
  const pkgJsonPath = path.join(sourceDir, 'package.json');
  const lockPath = path.join(sourceDir, 'package-lock.json');

  if (!fs.existsSync(pkgJsonPath)) {
    return {
      executed: false,
      finding: {
        pointNumber: 25,
        id: def25.id,
        title: def25.title,
        category: def25.category,
        source: 'sca',
        status: 'MANUAL_CHECK',
        severity: 'info',
        summary: 'File package.json tidak ditemukan di direktori --source (jalankan composer audit / pip-audit sesuai stack).',
        evidence: [],
        remediation: def25.defaultRemediation,
      },
    };
  }

  if (!fs.existsSync(lockPath)) {
    return {
      executed: false,
      finding: {
        pointNumber: 25,
        id: def25.id,
        title: def25.title,
        category: def25.category,
        source: 'sca',
        status: 'WARN',
        severity: 'low',
        summary: 'package.json ditemukan, tetapi package-lock.json tidak ada sehingga npm audit otomatis dilewati.',
        evidence: ['Tidak ditemukan package-lock.json di root --source.'],
        remediation: 'Commit lockfile (package-lock.json) dan jalankan npm audit secara rutin.',
      },
    };
  }

  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  let stdout = '';

  try {
    const result = await execFileAsync(npmCmd, ['audit', '--json', '--omit=dev'], {
      cwd: sourceDir,
      timeout: 20_000,
      maxBuffer: 2 * 1024 * 1024,
      windowsHide: true,
    });
    stdout = result.stdout;
  } catch (err: unknown) {
    // npm audit exits with code 1 when vulnerabilities exist while still outputting valid JSON to stdout
    const execErr = err as { stdout?: string; message?: string };
    if (execErr.stdout && execErr.stdout.trim().startsWith('{')) {
      stdout = execErr.stdout;
    } else {
      return {
        executed: false,
        finding: {
          pointNumber: 25,
          id: def25.id,
          title: def25.title,
          category: def25.category,
          source: 'sca',
          status: 'MANUAL_CHECK',
          severity: 'info',
          summary: 'npm audit tidak dapat menjangkau registry (mode offline/sandbox). Jalankan `npm audit` manual saat online.',
          evidence: [execErr.message ? execErr.message.slice(0, 180) : 'npm audit failed'],
          remediation: def25.defaultRemediation,
        },
      };
    }
  }

  try {
    const parsed = JSON.parse(stdout) as { metadata?: { vulnerabilities?: NpmAuditSummary } };
    const vulns = parsed.metadata?.vulnerabilities;
    const critical = vulns?.critical ?? 0;
    const high = vulns?.high ?? 0;
    const moderate = vulns?.moderate ?? 0;
    const low = vulns?.low ?? 0;

    const status = critical > 0 || high > 0 ? 'FAIL' : moderate > 0 ? 'WARN' : 'PASS';
    const severity =
      critical > 0 ? 'critical' : high > 0 ? 'high' : moderate > 0 ? 'medium' : 'info';

    return {
      executed: true,
      finding: {
        pointNumber: 25,
        id: def25.id,
        title: def25.title,
        category: def25.category,
        source: 'sca',
        status,
        severity,
        summary:
          critical + high + moderate + low === 0
            ? 'npm audit (production dependencies): 0 kerentanan ditemukan.'
            : `npm audit menemukan kerentanan — Critical: ${critical}, High: ${high}, Moderate: ${moderate}, Low: ${low}.`,
        evidence: [
          `Critical: ${critical}, High: ${high}, Moderate: ${moderate}, Low: ${low}`,
        ],
        remediation: def25.defaultRemediation,
      },
    };
  } catch {
    return {
      executed: false,
      finding: {
        pointNumber: 25,
        id: def25.id,
        title: def25.title,
        category: def25.category,
        source: 'sca',
        status: 'MANUAL_CHECK',
        severity: 'info',
        summary: 'Output JSON npm audit tidak dapat diparse; jalankan `npm audit` secara manual.',
        evidence: [],
        remediation: def25.defaultRemediation,
      },
    };
  }
}
