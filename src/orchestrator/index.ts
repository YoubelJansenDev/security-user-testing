import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  buildDeterministicSecurityNarrative,
  buildDeterministicUserNarrative,
} from '../ai/fallback.js';
import {
  buildAgentModeInstructions,
  buildSecurityAiPrompt,
  buildUserUxAiPrompt,
} from '../ai/prompts.js';
import {
  generateSecurityAiNarrative,
  generateUserAiNarrative,
} from '../ai/provider-adapter.js';
import { exportSeparateReports } from '../reporters/index.js';
import { runSecurityAudit } from '../security/index.js';
import type {
  AiNarrative,
  AuditConfig,
  RunArtifacts,
  SecurityAuditResult,
  UserAuditResult,
} from '../types/audit.js';
import { runUserAndImageAudit } from '../user-testing/runner.js';
import { AiNarrativeSchema } from '../utils/config-schema.js';
import { resolveSafeRunDir, resolveSafeSourceDir } from '../utils/path-guard.js';
import { validateTargetUrl } from '../utils/ssrf-guard.js';

export interface PipelineExecutionResult {
  runId: string;
  artifacts: RunArtifacts;
  securityResult?: SecurityAuditResult;
  userResult?: UserAuditResult;
  securityNarrative?: AiNarrative;
  userNarrative?: AiNarrative;
  warnings: string[];
}

export async function executeAuditPipeline(
  config: AuditConfig,
): Promise<PipelineExecutionResult> {
  const warnings: string[] = [];

  // Stage 2: Pre-Flight Security Guards
  const urlValidation = await validateTargetUrl(config.targetUrl, {
    allowLocalTargets: config.allowLocalTargets,
  });
  if (!urlValidation.valid || !urlValidation.normalizedUrl) {
    throw new Error(urlValidation.reason ?? 'URL target tidak lolos validasi SSRF Guard.');
  }

  let resolvedSourceDir: string | undefined;
  if (config.sourceDir) {
    resolvedSourceDir = resolveSafeSourceDir(
      config.sourceDir,
      process.env.ALLOWED_SAST_ROOT,
    );
  }

  const runId = crypto.randomUUID();
  const runDir = resolveSafeRunDir(config.reportsDir, runId);
  const rawDir = path.join(runDir, 'raw');
  fs.mkdirSync(rawDir, { recursive: true });

  const runSecurity = config.mode === 'all' || config.mode === 'security';
  const runUser = config.mode === 'all' || config.mode === 'user';

  // Stage 3: Execute Track 2 (User/UX/Image) and Track 1 (Security 28-Point)
  let userResult: UserAuditResult | undefined;
  let securityResult: SecurityAuditResult | undefined;

  if (runUser && runSecurity) {
    // Run Playwright UX track & Security checks concurrently; then merge UX points #20-#24 into Security 28-point summary
    const [uxOut, secOut] = await Promise.all([
      runUserAndImageAudit(runId, config, runDir),
      runSecurityAudit(runId, config, resolvedSourceDir),
    ]);
    userResult = uxOut;
    // Integrate Track 2 UX checklist findings (#20-#24) cleanly into the 28-point matrix
    securityResult = await mergeUxPointsIntoSecurityResult(secOut, uxOut);
  } else if (runSecurity) {
    securityResult = await runSecurityAudit(runId, config, resolvedSourceDir);
  } else if (runUser) {
    userResult = await runUserAndImageAudit(runId, config, runDir);
  }

  // Persist redacted raw findings JSON
  if (securityResult) {
    fs.writeFileSync(
      path.join(rawDir, 'security-findings.json'),
      JSON.stringify(securityResult, null, 2),
      'utf-8',
    );
  }
  if (userResult) {
    fs.writeFileSync(
      path.join(rawDir, 'user-findings.json'),
      JSON.stringify(userResult, null, 2),
      'utf-8',
    );
  }

  // Stage 4: AI Analysis (3 Modes: agent | api | none)
  let securityNarrative: AiNarrative | undefined;
  let userNarrative: AiNarrative | undefined;
  let agentPromptPaths: RunArtifacts['agentPromptPaths'];

  if (config.aiMode === 'agent') {
    const promptsDir = path.join(rawDir, 'agent-prompts');
    fs.mkdirSync(promptsDir, { recursive: true });
    agentPromptPaths = {};

    if (securityResult) {
      const promptPath = path.join(promptsDir, 'security-prompt.md');
      const brief = buildAgentModeInstructions({
        runId,
        docType: 'security',
        rawJsonRelativePath: `reports/${runId}/raw/security-findings.json`,
        outputJsonRelativePath: `reports/${runId}/raw/security-ai-analysis.json`,
        promptBody: buildSecurityAiPrompt(securityResult),
      });
      fs.writeFileSync(promptPath, brief, 'utf-8');
      agentPromptPaths.securityPrompt = promptPath;
      // Baseline deterministic report so files are immediately readable even before agent enrichment
      securityNarrative = buildDeterministicSecurityNarrative(securityResult);
    }

    if (userResult) {
      const promptPath = path.join(promptsDir, 'user-prompt.md');
      const brief = buildAgentModeInstructions({
        runId,
        docType: 'user',
        rawJsonRelativePath: `reports/${runId}/raw/user-findings.json`,
        outputJsonRelativePath: `reports/${runId}/raw/user-ai-analysis.json`,
        promptBody: buildUserUxAiPrompt(userResult),
        screenshotRelativePaths: userResult.screenshots.map(
          (s) => `reports/${runId}/${s.relativePath}`,
        ),
      });
      fs.writeFileSync(promptPath, brief, 'utf-8');
      agentPromptPaths.userPrompt = promptPath;
      userNarrative = buildDeterministicUserNarrative(userResult);
    }
  } else if (config.aiMode === 'api') {
    const aiOpts = {
      provider: config.aiProvider,
      model: config.aiModel,
    };

    const [secAi, uxAi] = await Promise.all([
      securityResult ? generateSecurityAiNarrative(securityResult, aiOpts) : Promise.resolve(undefined),
      userResult ? generateUserAiNarrative(userResult, aiOpts) : Promise.resolve(undefined),
    ]);

    if (secAi) {
      securityNarrative = secAi.narrative;
      if (secAi.fallbackReason) {
        warnings.push(`Security AI fallback aktif (${secAi.fallbackReason}).`);
      }
      fs.writeFileSync(
        path.join(rawDir, 'security-ai-analysis.json'),
        JSON.stringify(secAi.narrative, null, 2),
        'utf-8',
      );
    }

    if (uxAi) {
      userNarrative = uxAi.narrative;
      if (uxAi.fallbackReason) {
        warnings.push(`User/UX AI fallback aktif (${uxAi.fallbackReason}).`);
      }
      fs.writeFileSync(
        path.join(rawDir, 'user-ai-analysis.json'),
        JSON.stringify(uxAi.narrative, null, 2),
        'utf-8',
      );
    }
  } else {
    if (securityResult) {
      securityNarrative = buildDeterministicSecurityNarrative(securityResult);
    }
    if (userResult) {
      userNarrative = buildDeterministicUserNarrative(userResult);
    }
  }

  // Stage 5: Separate Dual Report Export (.md, .html, .pdf)
  const artifacts = await exportSeparateReports({
    runId,
    runDir,
    security:
      securityResult && securityNarrative
        ? { result: securityResult, narrative: securityNarrative }
        : undefined,
    user:
      userResult && userNarrative
        ? { result: userResult, narrative: userNarrative }
        : undefined,
    skipPdf: config.skipPdf,
  });

  if (agentPromptPaths) {
    artifacts.agentPromptPaths = agentPromptPaths;
  }

  return {
    runId,
    artifacts,
    securityResult,
    userResult,
    securityNarrative,
    userNarrative,
    warnings,
  };
}

async function mergeUxPointsIntoSecurityResult(
  sec: SecurityAuditResult,
  ux: UserAuditResult,
): Promise<SecurityAuditResult> {
  const { calculateSecurityScore } = await import('../security/checklist-28.js');
  const map = new Map(sec.findings.map((f) => [f.pointNumber, f]));

  for (const uxFinding of ux.uxChecklistFindings) {
    map.set(uxFinding.pointNumber, uxFinding);
  }

  const prelim = [...map.values()]
    .filter((f) => f.pointNumber !== 28)
    .sort((a, b) => a.pointNumber - b.pointNumber);
  const openFails = prelim.filter((f) => f.status === 'FAIL').map((f) => `#${f.pointNumber} ${f.title}`);
  const openWarns = prelim.filter((f) => f.status === 'WARN').map((f) => `#${f.pointNumber} ${f.title}`);
  const openManuals = prelim
    .filter((f) => f.status === 'MANUAL_CHECK')
    .map((f) => `#${f.pointNumber} ${f.title}`);

  const p28 = map.get(28);
  if (p28) {
    map.set(28, {
      ...p28,
      status: openFails.length === 0 ? 'PASS' : 'WARN',
      severity: openFails.length > 0 ? 'medium' : 'info',
      summary: `Audit lengkap (Security + UX/Image) selesai: ${openFails.length} FAIL, ${openWarns.length} WARN, dan ${openManuals.length} MANUAL_CHECK.`,
      evidence: [
        openFails.length > 0 ? `FAIL: ${openFails.join('; ')}` : 'FAIL: Tidak ada',
        openWarns.length > 0 ? `WARN: ${openWarns.join('; ')}` : 'WARN: Tidak ada',
        openManuals.length > 0 ? `MANUAL_CHECK: ${openManuals.join('; ')}` : 'MANUAL_CHECK: Tidak ada',
      ],
    });
  }

  const mergedFindings = [...map.values()].sort((a, b) => a.pointNumber - b.pointNumber);
  const { score, counts } = calculateSecurityScore(mergedFindings);

  return {
    ...sec,
    score,
    counts,
    findings: mergedFindings,
  };
}

/**
 * Re-renders separate .md, .html, and .pdf reports for an existing runId.
 * Designed for `--ai-mode agent`: after a host AI Agent (like Antigravity) writes
 * raw/security-ai-analysis.json and raw/user-ai-analysis.json, calling this command
 * compiles the final sanitized dual documents.
 */
export async function renderExistingRun(options: {
  runId: string;
  reportsDir: string;
  skipPdf?: boolean;
}): Promise<RunArtifacts> {
  const runDir = resolveSafeRunDir(options.reportsDir, options.runId);
  const rawDir = path.join(runDir, 'raw');

  if (!fs.existsSync(rawDir)) {
    throw new Error(`Direktori raw findings tidak ditemukan untuk runId ${options.runId}: ${rawDir}`);
  }

  const secRawPath = path.join(rawDir, 'security-findings.json');
  const uxRawPath = path.join(rawDir, 'user-findings.json');
  const secAiPath = path.join(rawDir, 'security-ai-analysis.json');
  const uxAiPath = path.join(rawDir, 'user-ai-analysis.json');

  let securityPayload: { result: SecurityAuditResult; narrative: AiNarrative } | undefined;
  let userPayload: { result: UserAuditResult; narrative: AiNarrative } | undefined;

  if (fs.existsSync(secRawPath)) {
    const result = JSON.parse(fs.readFileSync(secRawPath, 'utf-8')) as SecurityAuditResult;
    const narrative = fs.existsSync(secAiPath)
      ? AiNarrativeSchema.parse(JSON.parse(fs.readFileSync(secAiPath, 'utf-8')))
      : buildDeterministicSecurityNarrative(result);
    securityPayload = { result, narrative };
  }

  if (fs.existsSync(uxRawPath)) {
    const result = JSON.parse(fs.readFileSync(uxRawPath, 'utf-8')) as UserAuditResult;
    const narrative = fs.existsSync(uxAiPath)
      ? AiNarrativeSchema.parse(JSON.parse(fs.readFileSync(uxAiPath, 'utf-8')))
      : buildDeterministicUserNarrative(result);
    userPayload = { result, narrative };
  }

  if (!securityPayload && !userPayload) {
    throw new Error(`Tidak ada file findings yang ditemukan di ${rawDir}.`);
  }

  return exportSeparateReports({
    runId: options.runId,
    runDir,
    security: securityPayload,
    user: userPayload,
    skipPdf: options.skipPdf,
  });
}
