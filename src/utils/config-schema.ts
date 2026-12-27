import { z } from 'zod';
import type { AuditConfig } from '../types/audit.js';

const ApiEndpointSchema = z.object({
  name: z.string().min(1).max(120),
  path: z.string().min(1).max(500),
  method: z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']).default('GET'),
  requiresAuth: z.boolean().default(false),
  isAuthEndpoint: z.boolean().optional(),
  headers: z.record(z.string().max(100), z.string().max(500)).optional(),
  testInvalidPayload: z.record(z.string(), z.unknown()).optional(),
});

const UserStepSchema = z.discriminatedUnion('action', [
  z.object({
    action: z.literal('goto'),
    url: z.string().min(1).max(1000),
    description: z.string().max(300).optional(),
  }),
  z.object({
    action: z.literal('click'),
    selector: z.string().min(1).max(300),
    description: z.string().max(300).optional(),
  }),
  z.object({
    action: z.literal('fill'),
    selector: z.string().min(1).max(300),
    value: z.string().max(1000),
    sensitive: z.boolean().optional(),
    description: z.string().max(300).optional(),
  }),
  z.object({
    action: z.literal('press'),
    selector: z.string().min(1).max(300),
    key: z.string().min(1).max(50),
    description: z.string().max(300).optional(),
  }),
  z.object({
    action: z.literal('wait'),
    ms: z.number().int().min(50).max(15000).optional(),
    selector: z.string().min(1).max(300).optional(),
    description: z.string().max(300).optional(),
  }),
  z.object({
    action: z.literal('assertText'),
    selector: z.string().min(1).max(300).optional(),
    text: z.string().min(1).max(500),
    description: z.string().max(300).optional(),
  }),
]);

const UserScenarioSchema = z.object({
  name: z.string().min(1).max(150),
  steps: z.array(UserStepSchema).min(1).max(40),
});

export const ImageThresholdsSchema = z.object({
  maxFileSizeKb: z.number().min(10).max(10000).default(200),
  maxOversizeRatio: z.number().min(1.1).max(10).default(2.0),
  requireModernFormatAboveKb: z.number().min(1).max(5000).default(50),
});

export const PerformanceThresholdsSchema = z.object({
  maxLcpMs: z.number().min(500).max(20000).default(2500),
  maxCls: z.number().min(0.01).max(2).default(0.1),
  maxApiResponseMs: z.number().min(100).max(30000).default(1500),
  maxJsonPayloadKb: z.number().min(10).max(10000).default(250),
});

export const AuditConfigFileSchema = z.object({
  targetUrl: z.string().url().max(2048).optional(),
  sourceDir: z.string().min(1).max(1000).optional(),
  mode: z.enum(['all', 'security', 'user']).optional(),
  aiMode: z.enum(['agent', 'api', 'none']).optional(),
  aiProvider: z.enum(['gemini', 'openai', 'anthropic', 'ollama']).optional(),
  aiModel: z.string().min(1).max(120).optional(),
  allowLocalTargets: z.boolean().optional(),
  viewports: z.array(z.enum(['desktop', 'mobile'])).min(1).max(2).optional(),
  apiEndpoints: z.array(ApiEndpointSchema).max(50).optional(),
  userScenarios: z.array(UserScenarioSchema).max(15).optional(),
  imageThresholds: ImageThresholdsSchema.partial().optional(),
  performanceThresholds: PerformanceThresholdsSchema.partial().optional(),
  reportsDir: z.string().min(1).max(500).optional(),
  failOnCritical: z.boolean().optional(),
  skipPdf: z.boolean().optional(),
});

export const AiNarrativeSchema = z.object({
  generatedBy: z.string().min(1).max(120),
  executiveSummary: z.string().min(1).max(5000),
  whatIsGood: z.array(z.string().min(1).max(1000)).max(30),
  whatIsLackingOrRisky: z
    .array(
      z.object({
        title: z.string().min(1).max(250),
        severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
        detail: z.string().min(1).max(2000),
        recommendation: z.string().min(1).max(2000),
      }),
    )
    .max(50),
  manualVerificationNotes: z.array(z.string().min(1).max(1000)).max(30),
  prioritizedActionPlan: z.array(z.string().min(1).max(1000)).max(20),
});

export const ResolvedAuditConfigSchema = z.object({
  targetUrl: z.string().url().max(2048),
  sourceDir: z.string().min(1).max(1000).optional(),
  mode: z.enum(['all', 'security', 'user']).default('all'),
  aiMode: z.enum(['agent', 'api', 'none']).default('api'),
  aiProvider: z.enum(['gemini', 'openai', 'anthropic', 'ollama']).default('gemini'),
  aiModel: z.string().min(1).max(120).optional(),
  allowLocalTargets: z.boolean().default(false),
  viewports: z.array(z.enum(['desktop', 'mobile'])).min(1).max(2).default(['desktop', 'mobile']),
  apiEndpoints: z.array(ApiEndpointSchema).max(50).default([]),
  userScenarios: z.array(UserScenarioSchema).max(15).default([]),
  imageThresholds: ImageThresholdsSchema.default({
    maxFileSizeKb: 200,
    maxOversizeRatio: 2.0,
    requireModernFormatAboveKb: 50,
  }),
  performanceThresholds: PerformanceThresholdsSchema.default({
    maxLcpMs: 2500,
    maxCls: 0.1,
    maxApiResponseMs: 1500,
    maxJsonPayloadKb: 250,
  }),
  reportsDir: z.string().min(1).max(500).default('./reports'),
  failOnCritical: z.boolean().default(false),
  skipPdf: z.boolean().default(false),
});

export function resolveAuditConfig(
  rawFileConfig: unknown,
  overrides: Partial<AuditConfig>,
  env: NodeJS.ProcessEnv = process.env,
): AuditConfig {
  const parsedFile = rawFileConfig ? AuditConfigFileSchema.parse(rawFileConfig) : {};

  const envAiMode = env.AI_MODE as AuditConfig['aiMode'] | undefined;
  const envAiProvider = env.AI_PROVIDER as AuditConfig['aiProvider'] | undefined;
  const envAllowLocal = env.ALLOW_LOCAL_TARGETS === 'true';

  const merged = {
    targetUrl: overrides.targetUrl ?? parsedFile.targetUrl,
    sourceDir: overrides.sourceDir ?? parsedFile.sourceDir,
    mode: overrides.mode ?? parsedFile.mode ?? 'all',
    aiMode: overrides.aiMode ?? parsedFile.aiMode ?? envAiMode ?? 'api',
    aiProvider: overrides.aiProvider ?? parsedFile.aiProvider ?? envAiProvider ?? 'gemini',
    aiModel: overrides.aiModel ?? parsedFile.aiModel ?? (env.AI_MODEL || undefined),
    allowLocalTargets: overrides.allowLocalTargets ?? parsedFile.allowLocalTargets ?? envAllowLocal,
    viewports: overrides.viewports ?? parsedFile.viewports ?? ['desktop', 'mobile'],
    apiEndpoints: overrides.apiEndpoints ?? parsedFile.apiEndpoints ?? [],
    userScenarios: overrides.userScenarios ?? parsedFile.userScenarios ?? [],
    imageThresholds: {
      maxFileSizeKb: parsedFile.imageThresholds?.maxFileSizeKb ?? 200,
      maxOversizeRatio: parsedFile.imageThresholds?.maxOversizeRatio ?? 2.0,
      requireModernFormatAboveKb: parsedFile.imageThresholds?.requireModernFormatAboveKb ?? 50,
      ...overrides.imageThresholds,
    },
    performanceThresholds: {
      maxLcpMs: parsedFile.performanceThresholds?.maxLcpMs ?? 2500,
      maxCls: parsedFile.performanceThresholds?.maxCls ?? 0.1,
      maxApiResponseMs: parsedFile.performanceThresholds?.maxApiResponseMs ?? 1500,
      maxJsonPayloadKb: parsedFile.performanceThresholds?.maxJsonPayloadKb ?? 250,
      ...overrides.performanceThresholds,
    },
    reportsDir: overrides.reportsDir ?? parsedFile.reportsDir ?? env.REPORTS_DIR ?? './reports',
    failOnCritical: overrides.failOnCritical ?? parsedFile.failOnCritical ?? false,
    skipPdf: overrides.skipPdf ?? parsedFile.skipPdf ?? false,
  };

  return ResolvedAuditConfigSchema.parse(merged);
}
