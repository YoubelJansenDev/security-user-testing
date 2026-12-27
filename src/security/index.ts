import type { AuditConfig, ChecklistFinding, SecurityAuditResult } from '../types/audit.js';
import { redactDeep } from '../utils/redact.js';
import {
  CHECKLIST_28_CATALOG,
  calculateSecurityScore,
  createManualPlaceholder,
} from './checklist-28.js';
import { runApiContractChecks } from './runtime/api-contract-checks.js';
import { runNetworkAndHeaderChecks } from './runtime/network-checks.js';
import { runSessionAndExposureChecks } from './runtime/session-exposure-checks.js';
import { runStaticSecurityAudit } from './sast/static-analyzer.js';
import { runDependencyAudit } from './sca/dependency-auditor.js';

const STATUS_PRIORITY: Record<ChecklistFinding['status'], number> = {
  FAIL: 4,
  WARN: 3,
  PASS: 2,
  MANUAL_CHECK: 1,
};

function mergeFinding(existing: ChecklistFinding | undefined, incoming: ChecklistFinding): ChecklistFinding {
  if (!existing) return incoming;

  const existingPrio = STATUS_PRIORITY[existing.status];
  const incomingPrio = STATUS_PRIORITY[incoming.status];
  const primary = incomingPrio >= existingPrio ? incoming : existing;
  const secondary = primary === incoming ? existing : incoming;

  const mergedEvidence = Array.from(new Set([...primary.evidence, ...secondary.evidence]));
  const combinedSummary =
    primary.summary === secondary.summary || secondary.status === 'MANUAL_CHECK'
      ? primary.summary
      : `${primary.summary} (${secondary.source.toUpperCase()}: ${secondary.summary})`;

  return {
    ...primary,
    summary: combinedSummary,
    evidence: mergedEvidence,
  };
}

export async function runSecurityAudit(
  runId: string,
  config: AuditConfig,
  resolvedSourceDir?: string,
  uxChecklistFindings: ChecklistFinding[] = [],
): Promise<SecurityAuditResult> {
  const startedAt = new Date();

  const { baseResponse, runtimeMetadata, findings: networkFindings } =
    await runNetworkAndHeaderChecks(config.targetUrl, config.allowLocalTargets);

  const [sessionExposureFindings, apiContractFindings] = await Promise.all([
    runSessionAndExposureChecks(baseResponse, config.allowLocalTargets),
    runApiContractChecks(config.targetUrl, config.apiEndpoints, config.allowLocalTargets),
  ]);

  let sastFindings: ChecklistFinding[] = [];
  let scaExecuted = false;
  let scaFinding: ChecklistFinding | undefined;

  if (resolvedSourceDir) {
    sastFindings = runStaticSecurityAudit(resolvedSourceDir);
    const sca = await runDependencyAudit(resolvedSourceDir);
    scaExecuted = sca.executed;
    scaFinding = sca.finding;
  }

  const findingMap = new Map<number, ChecklistFinding>();

  const allIncoming: ChecklistFinding[] = [
    ...networkFindings,
    ...sessionExposureFindings,
    ...apiContractFindings,
    ...sastFindings,
    ...(scaFinding ? [scaFinding] : []),
    ...uxChecklistFindings,
  ];

  for (const item of allIncoming) {
    findingMap.set(item.pointNumber, mergeFinding(findingMap.get(item.pointNumber), item));
  }

  // Ensure all 28 points are transparently accounted for
  for (const def of CHECKLIST_28_CATALOG) {
    if (def.pointNumber === 28) continue;
    if (!findingMap.has(def.pointNumber)) {
      const isUxPoint = def.pointNumber >= 20 && def.pointNumber <= 24;
      const reason = isUxPoint
        ? 'Poin performa/UX dievaluasi pada Track 2 (User & Image Audit). Jalankan dengan --mode all atau --mode user.'
        : resolvedSourceDir
          ? 'Memerlukan verifikasi manual pada arsitektur/lingkungan produksi.'
          : 'Memerlukan akses kode sumber (--source) atau verifikasi manual di sisi server.';
      findingMap.set(def.pointNumber, createManualPlaceholder(def.pointNumber, reason));
    }
  }

  const prelimFindings = [...findingMap.values()].sort((a, b) => a.pointNumber - b.pointNumber);
  const openFails = prelimFindings.filter((f) => f.status === 'FAIL').map((f) => `#${f.pointNumber} ${f.title}`);
  const openWarns = prelimFindings.filter((f) => f.status === 'WARN').map((f) => `#${f.pointNumber} ${f.title}`);
  const openManuals = prelimFindings
    .filter((f) => f.status === 'MANUAL_CHECK')
    .map((f) => `#${f.pointNumber} ${f.title}`);

  const def28 = CHECKLIST_28_CATALOG.find((d) => d.pointNumber === 28)!;
  findingMap.set(28, {
    pointNumber: 28,
    id: def28.id,
    title: def28.title,
    category: def28.category,
    source: 'runtime',
    status: openFails.length === 0 ? 'PASS' : 'WARN',
    severity: openFails.length > 0 ? 'medium' : 'info',
    summary: `Audit selesai: ${openFails.length} FAIL, ${openWarns.length} WARN, dan ${openManuals.length} item MANUAL_CHECK dilaporkan secara transparan.`,
    evidence: [
      openFails.length > 0 ? `FAIL: ${openFails.join('; ')}` : 'FAIL: Tidak ada',
      openWarns.length > 0 ? `WARN: ${openWarns.join('; ')}` : 'WARN: Tidak ada',
      openManuals.length > 0 ? `MANUAL_CHECK: ${openManuals.join('; ')}` : 'MANUAL_CHECK: Tidak ada',
    ],
    remediation: def28.defaultRemediation,
  });

  const sortedFindings = [...findingMap.values()].sort((a, b) => a.pointNumber - b.pointNumber);
  const { score, counts } = calculateSecurityScore(sortedFindings);
  const finishedAt = new Date();

  return redactDeep({
    runId,
    targetUrl: config.targetUrl,
    sourceDir: resolvedSourceDir,
    startedAt: startedAt.toISOString(),
    finishedAt: finishedAt.toISOString(),
    durationMs: finishedAt.getTime() - startedAt.getTime(),
    score,
    counts,
    sastEnabled: Boolean(resolvedSourceDir),
    scaExecuted,
    runtimeMetadata,
    findings: sortedFindings,
  });
}
